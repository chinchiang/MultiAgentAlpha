"""L0 deterministic tools. Each wrapper runs the pinned binary from .mara-tools/bin and emits SARIF.
A tool that is not installed, is installed at another version than tools/versions.lock pins
(mara.tools.pins), writes no SARIF, exits with an unexpected code or reports an incomplete
scan is recorded as ran=False; the pipeline then marks the review incomplete
(required_tool_incomplete) and the gate fails closed. Tool output is ground truth: a model
finding that coincides with a tool result is corroborated (tier A); a tool result no
model reproduced is still kept, attributed to the TOOL family.

Tools are executed only from the directory populated by scripts/install_tools.py (version,
SHA-256 and publisher signature checked against tools/versions.lock); whatever happens to be on
PATH is ignored. Override the directory with MARA_TOOLS_DIR; a relative one, like the default
.mara-tools, resolves against the MARA workspace (mara.workspace), never inside the review target.

Tools are never executed against code they could run: they parse, they do not build.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ..context.repo_map import git_safe_env
from . import pins
from .sarif import NotShapedAsSarif, ToolResult, bounded_bytes, bounded_document, results_from, scan_complete

if TYPE_CHECKING:
    from ..workspace import Workspace

_log = logging.getLogger("mara.tools")
NOT_INSTALLED = "not installed under {bin_dir}; run `python scripts/install_tools.py`"

# The only parent environment variables a tool subprocess sees. The tools scan an untrusted target and some
# reach the network (osv-scanner queries api.osv.dev), so the review's own secrets - provider keys, AWS
# credentials, GH_TOKEN, HF_TOKEN, the PSIRT token - must not be in their environment; neither may a TRIVY_*,
# GITLEAKS_* or SEMGREP_* setting change what the pinned, explicitly configured scan does. What remains is what
# a process needs to run and to reach the network: the search path, home and temp directories, locale and time
# zone, proxies and CA bundles, and the Windows system variables.
TOOL_ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TZ",
    "TMPDIR", "TMP", "TEMP",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "PROGRAMDATA", "PROGRAMFILES",
)


def tool_env(*extra: str, **set_vars: str) -> dict[str, str]:
    """The environment for a tool subprocess: the allowlisted parent variables, plus the named `extra` ones a
    particular call needs (zizmor's online audits: GH_TOKEN), plus the git settings a tool that calls git in the
    target must run under (mara.context.repo_map.GIT_SAFE_CONFIG and GIT_SAFE_VARS), plus `set_vars` set
    explicitly."""
    keep = set(TOOL_ENV_ALLOWLIST) | set(extra)
    env = {k: v for k, v in os.environ.items() if k in keep}
    env.update(git_safe_env())
    env.update(set_vars)
    return env


def tools_dir(*, workspace: Workspace) -> Path:
    """The tool directory `workspace` holds, resolved."""
    return workspace.tools_dir.resolve()


def tool_path(tool: str, *, workspace: Workspace) -> Path | None:
    """The pinned, verified binary for `tool` in the tool directory of `workspace`, or None. Never consults PATH."""
    base = tools_dir(workspace=workspace) / "bin" / tool
    candidates = [base.with_suffix(".cmd"), base.with_suffix(".bat"), base.with_suffix(".exe"), base] if sys.platform == "win32" else [base]
    for p in candidates:
        if p.is_file() and os.access(p, os.X_OK):
            return p
    return None


def installed_manifest_entry(tool: str, *, workspace: Workspace) -> dict | None:
    """The manifest entry of `tool` in the tool directory of `workspace`, or None."""
    manifest = tools_dir(workspace=workspace) / "manifest.json"
    if not manifest.is_file():
        return None
    try:
        entry = json.loads(manifest.read_text(encoding="utf-8")).get("tools", {}).get(tool)
    except (OSError, ValueError):
        return None
    return entry if isinstance(entry, dict) else None


def installed_version(tool: str, *, workspace: Workspace) -> str | None:
    entry = installed_manifest_entry(tool, workspace=workspace)
    return entry.get("version") if entry else None

_HASHED: dict[tuple[str, int, int], str] = {}  # a binary's SHA-256 by its path, modification time and size: read once
_HASHED_LOCK = threading.Lock()


def _sha256(path: Path) -> str:
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    with _HASHED_LOCK:
        cached = _HASHED.get(key)
    if cached is not None:
        return cached
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    digest = h.hexdigest()
    with _HASHED_LOCK:
        _HASHED[key] = digest
    return digest


def installed_file_problem(tool: str, exe: Path, entry: dict | None, kind: str) -> str | None:
    """Why the binary `exe` of `tool`, which the lock installs as `kind`, is not the one its manifest `entry` records,
    or None when it is, or when `kind` is not one file (pins.SINGLE_FILE_KINDS). The kind is the lock's, never the
    manifest's own word: an entry that names none, or another, is still held to it. The installer checks what it
    downloads against the lock; this checks, each time before the tool runs, that the file in the tool directory is
    still the one it installed. It is one more thing to get past, not a boundary: whoever can write the tool directory
    can write its manifest too."""
    if kind not in pins.SINGLE_FILE_KINDS:
        return None
    recorded = (entry or {}).get("installed_sha256")
    if not isinstance(recorded, str) or not recorded:
        return (f"{tool} was installed before the installer recorded its binary's SHA-256; "
                f"run scripts/install_tools.py --only {tool}")
    try:
        actual = _sha256(exe)
    except OSError as e:
        return f"{tool}: the installed binary cannot be read ({type(e).__name__})"
    if actual != recorded:
        return (f"{tool}: the installed binary is not the one the installer recorded (SHA-256 {actual[:16]}…, recorded "
                f"{recorded[:16]}…); run scripts/install_tools.py --only {tool}")
    return None


TOOL_DIMENSIONS = {
    "semgrep": ["vulnerabilities", "xss", "input_validation", "error_handling", "authn_authz"],
    "gitleaks": ["secrets"],
    "osv-scanner": ["dependencies", "supply_chain"],
    "zizmor": ["github_actions"],
    "trivy": ["dependencies", "supply_chain"],
    "csp-evaluator": ["csp"],
}


@dataclass
class ToolRun:
    tool: str
    ran: bool
    results: list[ToolResult] = field(default_factory=list)
    note: str = ""


def limited_command(cmd: list[str], seconds: int) -> list[str]:
    """Optional Linux resource profile for the real scanner and its descendants. Refuse unsupported hosts."""
    if os.environ.get("MARA_LIMIT_SCANNERS") != "1":
        return cmd
    limit = "/usr/bin/prlimit"
    if not sys.platform.startswith("linux") or not Path(limit).is_file():
        raise OSError("MARA_LIMIT_SCANNERS requires Linux prlimit")
    return [limit, f"--cpu={seconds}", "--core=0", "--nofile=1024", "--fsize=536870912", "--as=8589934592", "--", *cmd]


def _run(cmd: list[str], cwd: Path, timeout: int = 600, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a tool; without an explicit `env`, with tool_env() - never the full parent environment."""
    env = tool_env() if env is None else env
    from .. import deadline

    cmd = limited_command(cmd, timeout)
    if (remaining := deadline.remaining()) is not None:

        from ..process_group import run_child

        left = min(timeout, remaining)
        if left <= 0:
            raise SystemExit("review deadline expired")
        return run_child(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                         timeout=left, env=env, stdin=subprocess.DEVNULL, close_fds=True)
    isolation: dict = {"stdin": subprocess.DEVNULL, "close_fds": True, "start_new_session": os.name == "posix"}
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, check=False, env=env, **isolation)
    except OSError as e:
        # WinError 193: not a Windows executable (a shell-script tool). Only an interpreter named explicitly by
        # MARA_WINDOWS_SH may run it - the test suite sets it for its shell-script fakes. PATH is never searched for
        # one: a `sh` earlier on PATH would otherwise run with every tool's arguments over the target.
        sh = os.environ.get("MARA_WINDOWS_SH", "")
        if sys.platform == "win32" and getattr(e, "winerror", None) == 193 and sh and Path(sh).is_file():
            return subprocess.run([sh, *cmd], cwd=cwd, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=timeout, check=False, env=env, **isolation)
        raise


def _offline_zizmor() -> bool:
    """zizmor's online audits (impostor-commit, known-vulnerable-actions) call the GitHub API and abort the
    whole run when the token or the network is missing, so the pipeline runs zizmor offline unless
    MARA_ZIZMOR_ONLINE=1 is set and a token is present. CI runs the online audits separately, through
    scripts/zizmor_ci.py with GH_TOKEN."""
    online = os.environ.get("MARA_ZIZMOR_ONLINE") == "1" and bool(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    return not online


def neutral_configs(out_dir: Path) -> dict[str, Path]:
    """Empty configuration files handed to the tools explicitly, so none of them loads the reviewed
    repository's own: the target is untrusted, and a pull request that adds `.trivyignore`, an
    `osv-scanner.toml` with `ignore = true` overrides, a `zizmor.yml` or a `.semgrepignore` listing
    `*` would otherwise make the tool report "ran, nothing found" and clear the gate. They live in
    the run's output directory, never in the target."""
    d = out_dir / "neutral-tool-config"
    d.mkdir(parents=True, exist_ok=True)
    files = {"osv-scanner": d / "osv-scanner.toml", "trivyignore": d / "trivyignore", "trivy": d / "trivy.yaml"}
    files["osv-scanner"].write_text("", encoding="utf-8")
    files["trivyignore"].write_text("", encoding="utf-8")
    files["trivy"].write_text("{}\n", encoding="utf-8")
    return files


# Flags that stop each tool from honouring suppressions the reviewed repository controls (verified
# against the pinned versions: semgrep 1.179.0, osv-scanner 2.5.1, zizmor 1.30.1, trivy 0.74.0).
# semgrep's `# nosemgrep` needs nothing: its SARIF keeps those results, marked kind inSource, and
# read_sarif only drops status "accepted". gitleaks gets an explicit config and no allowlist below.
SEMGREP_TARGET_FLAGS = ["--x-ignore-semgrepignore-files"]
ZIZMOR_TARGET_FLAGS = ["--no-config", "--no-ignores", "--collect=all"]  # all: also what .gitignore hides
# also the lockfiles the target's .gitignore names: a committed lockfile listed there was otherwise not scanned
OSV_TARGET_FLAGS = ["--no-ignore"]


def has_actions_inputs(target: Path) -> bool:
    """Whether the target holds anything zizmor --collect=all audits: a workflow under .github/workflows/, an
    action.yml / action.yaml anywhere, or .github/dependabot.yml. Walked without following symlinks."""
    for dirpath, _dirs, files in os.walk(target, followlinks=False):
        d = Path(dirpath)
        for f in files:
            if f in ("action.yml", "action.yaml"):
                return True
            if f.endswith((".yml", ".yaml")) and d.name == "workflows" and d.parent.name == ".github":
                return True
            if f in ("dependabot.yml", "dependabot.yaml") and d.name == ".github":
                return True
    return False


@dataclass(frozen=True)
class InstallCheck:
    """What `install_check` finds of a tool: the binary and its installed version `run_all` runs and records, or, in
    `problem`, why it does not run it (exe and version then None)."""
    exe: Path | None
    version: str | None
    problem: str | None


def install_check(tool: str, *, workspace: Workspace) -> InstallCheck:
    """The install checks `run_all` makes of `tool` in the tool directory of `workspace` before it runs it, in this
    order: it is installed there (else NOT_INSTALLED), at the version the workspace's lock pins (else pins.mismatch; a
    workspace without tools/versions.lock pins none), and, for a tool the lock installs as one file
    (pins.SINGLE_FILE_KINDS), its binary is the one the installer recorded (else installed_file_problem). A tool that
    passes them may still not run: semgrep with no pinned rules, trivy with no usable offline database, osv-scanner in
    country with none, or a run that fails or leaves no complete SARIF. It reads the workspace's lock and the tool
    directory's manifest."""
    exe = tool_path(tool, workspace=workspace)
    if exe is None:
        return InstallCheck(None, None, NOT_INSTALLED.format(bin_dir=tools_dir(workspace=workspace) / "bin"))
    # a tool runs only at the version the workspace's lock pins, as the CI scripts require
    lock = workspace.root / pins.LOCK
    version = installed_version(tool, workspace=workspace)
    problem = pins.mismatch(tool, pins.locked_version(tool, lock), version) or installed_file_problem(
        tool, exe, installed_manifest_entry(tool, workspace=workspace), pins.locked_kinds(lock).get(tool, ""))
    return InstallCheck(None, None, problem) if problem else InstallCheck(exe, version, None)


def run_all(target: Path, out_dir: Path, enabled: list[str] | None = None, *, workspace: Workspace,
            in_country: bool = False, _neutral: dict[str, Path] | None = None) -> list[ToolRun]:
    """Run the deterministic tools over `target`, from the tool directory of `workspace`. `in_country` (a site other
    than global, policy P9) runs osv-scanner against the workspace's offline OSV database (osv_db), zizmor offline, and
    semgrep with the pinned local rulesets only (setting aside MARA_SEMGREP_CONFIG), so that no tool sends anything of
    the target out of the country. Multiple tools run concurrently and their runs are returned in the order of
    `wanted`."""
    # tools run with cwd=target, so the report path must be absolute or it lands inside the target
    out_dir = out_dir.resolve()
    target = target.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    neutral = _neutral if _neutral is not None else neutral_configs(out_dir)
    wanted = enabled or list(TOOL_DIMENSIONS)
    if len(wanted) > 1:
        with ThreadPoolExecutor(max_workers=len(wanted)) as pool:
            futures = [pool.submit(run_all, target, out_dir, [tool], workspace=workspace, in_country=in_country, _neutral=neutral)
                       for tool in wanted]
            return [f.result()[0] for f in futures]
    runs: list[ToolRun] = []
    for tool in wanted:
        install = install_check(tool, workspace=workspace)
        if install.exe is None:
            runs.append(ToolRun(tool=tool, ran=False, note=install.problem or ""))
            continue
        exe, version = str(install.exe), install.version
        sarif = out_dir / f"{tool}.sarif"
        sarif.unlink(missing_ok=True)
        try:
            if tool == "semgrep":
                # Pinned local rulesets (tools/versions.lock `semgrep-rules`) unless MARA_SEMGREP_CONFIG says
                # otherwise; never `--config auto`, which turns metrics on and sends project identity to
                # semgrep.dev (data-residency policy P5). Rule ids are normalised to the registry form.
                from .semgrep_rules import installed_rule_paths, normalize_sarif, override_configs, scan_env
                from .semgrep_rules import scan_args as semgrep_args

                override = override_configs()
                if in_country and override:
                    _log.warning("semgrep: MARA_SEMGREP_CONFIG set aside, an in-country review uses the pinned local rules (P9)")
                    override = []
                configs = override or [str(p) for p in installed_rule_paths(workspace=workspace)]
                if override:
                    # MARA_SEMGREP_CONFIG replaced the pinned rules: the run is still recorded, but never as pinned
                    from .semgrep_rules import unpinned_note

                    rules_note = unpinned_note(override)
                    _log.warning("semgrep: %s", rules_note)
                    version = f"{version}; {rules_note}" if version else rules_note
                if not configs:
                    runs.append(ToolRun(tool=tool, ran=False, note="pinned semgrep-rules not installed under "
                                        f"{tools_dir(workspace=workspace) / 'semgrep-rules'} (scripts/install_tools.py); no registry fallback"))
                    continue
                cp = _run(semgrep_args(exe, configs, sarif) + SEMGREP_TARGET_FLAGS + ["."], target, env=scan_env())
                if sarif.exists() and bounded_bytes(sarif).strip():
                    normalize_sarif(sarif)
            elif tool == "gitleaks":
                secret_config = out_dir / "gitleaks-preflight.toml"
                secret_config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
                (out_dir / "no-allowlist").write_text("", encoding="utf-8")
                cp = _run(
                    [exe, "dir", "--config", str(secret_config), "--redact", "--ignore-gitleaks-allow", "--gitleaks-ignore-path",
                     str(out_dir / "no-allowlist"), "--report-format", "sarif", "--report-path", str(sarif), "."],
                    target,
                )
            elif tool == "osv-scanner":
                scan = [exe, "scan", "source", "--config", str(neutral["osv-scanner"]), *OSV_TARGET_FLAGS]
                if in_country:
                    # neither the packages to api.osv.dev nor a manifest to api.deps.dev: the database scripts/osv_db.py
                    # fetched, and only the packages the target lists (--offline resolves no transitive dependency)
                    from . import osv_db

                    cache = osv_db.cache_dir(workspace=workspace)
                    db_ok, db_lines = osv_db.check(cache, osv_db.max_age_hours(workspace=workspace))
                    if not db_ok:
                        note = (f"in-country: no usable offline OSV database under {cache} ({'; '.join(db_lines)[:240]}); "
                                "run scripts/osv_db.py download (or import a bundle)")
                        runs.append(ToolRun(tool=tool, ran=False, note=note))
                        continue
                    cp = _run([*scan, *osv_db.OFFLINE_FLAGS, "--format", "sarif", "--output-file", str(sarif), "-r", "."],
                              target, env=tool_env(**{osv_db.SCANNER_CACHE_ENV: str(cache)}))
                else:
                    cp = _run([*scan, "--format", "sarif", "--output-file", str(sarif), "-r", "."], target)
                if cp.returncode not in (0, 1):
                    # 127 no packages, 128 general error (e.g. api.osv.dev unreachable): osv-scanner may still write an
                    # empty SARIF, which must not be read as "ran, nothing found"
                    sarif.unlink(missing_ok=True)
            elif tool == "zizmor":
                offline = in_country or _offline_zizmor()
                if in_country and os.environ.get("MARA_ZIZMOR_ONLINE") == "1":
                    _log.warning("zizmor: MARA_ZIZMOR_ONLINE=1 set aside, an in-country review runs zizmor offline (P9)")
                # the token reaches zizmor only for the online audits it is needed for
                cp = _run([exe, "--no-progress", "--format", "sarif", *ZIZMOR_TARGET_FLAGS] + (["--offline"] if offline else []) + ["."],
                          target, env=tool_env() if offline else tool_env("GH_TOKEN", "GITHUB_TOKEN"))
                if cp.stdout.strip():
                    sarif.write_text(cp.stdout, encoding="utf-8")
                elif cp.returncode == 3 and "no inputs collected" in cp.stderr and not has_actions_inputs(target):
                    # zizmor exits 3 when there is nothing to audit. A target without workflows, actions or a
                    # dependabot file (checked here, not taken from zizmor's word) has been fully covered.
                    runs.append(ToolRun(tool=tool, ran=True, note=f"pinned {version}; the target has no GitHub Actions inputs"
                                        if version else "pinned; the target has no GitHub Actions inputs"))
                    continue
            elif tool == "trivy":
                # Offline only: the database recorded by scripts/trivy_db.py (never downloaded during a review)
                from . import trivy_db as tdb
                from .trivy_db import read_metadata
                from .trivy_db import scan_args as trivy_args

                cache = tdb.cache_dir(workspace=workspace)
                if not tdb.db_path(cache).is_file():
                    note = f"no offline database under {cache}; run scripts/trivy_db.py download (or import a bundle)"
                    runs.append(ToolRun(tool=tool, ran=False, note=note))
                    continue
                # the same check as `scripts/trivy_db.py status`: a database that no longer matches its record
                # or is past the freshness bound must not count as dependency coverage
                db_ok, db_lines = tdb.check(cache, tdb.max_age_hours())
                if not db_ok:
                    problems = [line for line in db_lines if not line.startswith("source ")]
                    runs.append(ToolRun(tool=tool, ran=False, note="offline database not usable: " + "; ".join(problems)[:300]))
                    continue
                cp = _run(trivy_args(exe, cache, sarif) + ["--ignorefile", str(neutral["trivyignore"]), "--config", str(neutral["trivy"]), "."],
                          target)
                updated = (read_metadata(cache) or {}).get("UpdatedAt", "?")
                version = f"{version}, db {str(updated)[:10]}" if version else f"db {str(updated)[:10]}"
            elif tool == "csp-evaluator":
                # Parses CSPs out of the target and grades them with the pinned npm package; the
                # SARIF is written by the wrapper itself (node runs the driver inside the package dir).
                from .csp_eval import run_csp_eval
                cp = run_csp_eval(target, sarif, version=version, workspace=workspace)
            if not sarif.exists() or not bounded_bytes(sarif).strip():
                tail = " ".join((cp.stderr or cp.stdout).strip().splitlines()[-2:])[:300]
                note = f"exit {cp.returncode}, no SARIF produced" + (f": {tail}" if tail else "")
                runs.append(ToolRun(tool=tool, ran=False, note=note))
                continue
            doc = bounded_document(sarif)
            allowed = {"semgrep": {0}, "gitleaks": {0, 1}, "osv-scanner": {0, 1}, "zizmor": {0, 11, 12, 13, 14},
                       "trivy": {0}, "csp-evaluator": {0}}
            if cp.returncode not in allowed[tool] or not scan_complete(doc):
                runs.append(ToolRun(tool=tool, ran=False, results=results_from(doc, sarif, tool), note="scanner_incomplete"))
                continue
            runs.append(ToolRun(tool=tool, ran=True, results=results_from(doc, sarif, tool), note=f"pinned {version}" if version else "pinned"))
        except (subprocess.TimeoutExpired, UnicodeDecodeError, json.JSONDecodeError, NotShapedAsSarif, OSError) as e:
            runs.append(ToolRun(tool=tool, ran=False, note=f"failed: {e}"))
    return runs


def load_prerecorded(sarif_dir: Path) -> list[ToolRun]:
    """Ingest SARIF files produced elsewhere (CI job, another runner). Used by tests and by
    the GitHub Actions workflow where the tool step runs in an isolated job."""
    runs = []
    for p in sorted(sarif_dir.glob("*.sarif")):
        try:
            doc = bounded_document(p)
            results = results_from(doc, p, p.stem)
        except (NotShapedAsSarif, json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
            # a scan that did not complete, or a file that is not JSON or cannot be read: the review goes on without
            # its results and the tool did not run, as run_all treats the same failures of a scan it started
            runs.append(ToolRun(tool=p.stem, ran=False, note=f"prerecorded, {e}"))
            continue
        runs.append(ToolRun(tool=p.stem, ran=scan_complete(doc), results=results, note="prerecorded"))
    return runs
