"""L0 CSP review with Google's csp-evaluator (pinned npm package, driven via node).

The scanner extracts every Content-Security-Policy string it can find in the target —
HTML <meta> tags, CSP header assignments in source (dict/object literals, framework
set_header calls), and web-server configs (nginx/apache) — and asks the pinned evaluator
to grade each policy. Every reported weakness becomes a SARIF result attached to the file
and line where the policy was declared; a policy the evaluator could not parse is recorded
as a note-level notification, never silently dropped.

Like every L0 tool this parses source, it does not execute it, and it runs only the pinned
package installed under MARA_TOOLS_DIR (node >= 18 is the only interpreter used, from PATH,
because it is a platform runtime — the package and the driver always come from the pinned
install directory).
"""

from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .runner import limited_command, tool_env, tools_dir
from .sarif import ToolResult

if TYPE_CHECKING:
    from ..workspace import Workspace

DRIVER_NAME = "mara_driver.js"
PACKAGE_DIR = "csp-evaluator"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
MAX_POLICIES = 400
# A file over this is not read, and the scan then did not complete (build_sarif). High enough for a built page or a
# bundled script (this repository's own docs/workbench/index.html is over 512 KiB, the limit before): a limit that
# ordinary files reach would leave every such target without its CSP tool.
MAX_FILE_BYTES = 8 * 1024 * 1024

SCAN_EXTS = {".html", ".htm", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".conf", ".cfg", ".htaccess"}
SKIP_DIRS = {".git", ".mara-tools", "node_modules", "out", "__pycache__", ".venv", "venv",
             ".pytest_cache", ".ruff_cache", ".mypy_cache"}

# A page is untrusted input, so each pattern below runs in time linear in the page. _META_TAG_RE is searched only up to
# the page's last `>`, past which no tag ends (extract_policies): without that bound, the search from each `<meta` after
# it would run to the end of the page. In _HTTP_EQUIV_RE, `\s*(?:["']\s*)?` takes the strings `\s*["']?\s*` would, and
# has no two `\s*` side by side for a run of spaces to be split between.
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.I)
_HTTP_EQUIV_RE = re.compile(r"""http-equiv\s*=\s*(?:["']\s*)?content-security-policy\s*["']?""", re.I)
_CONTENT_ATTR_RE = re.compile(r"""content\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
# The value alternation ("..."|'...') keeps the *other* quote character legal inside the policy,
# so a double-quoted value may itself contain single quotes (as CSP keyword sources always do).
_ASSIGN_RE = re.compile(r"""["']content-security-policy["']\s*[:=]\s*(?:"([^"]{3,})"|'([^']{3,})')""", re.I)
_SET_HEADER_RE = re.compile(r"""set_header\s*\(\s*["']content-security-policy["']\s*,\s*(?:"([^"]{3,})"|'([^']{3,})')""", re.I)
# Quoted values may contain ';' (multi-directive policies); an unquoted value runs to the ';'.
_NGINX_RE = re.compile(r"""(?im)^[ \t]*add_header[ \t]+Content-Security-Policy[ \t]+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^;"'\r\n]+))""")
_APACHE_RE = re.compile(r"""(?im)^[ \t]*Header[ \t]+(?:always[ \t]+)?set[ \t]+Content-Security-Policy[ \t]+"?([^"\r\n]+)""")
_DIRECTIVE_RE = re.compile(
    r"""\b(?:default-src|script-src(?:-attr|-elem)?|style-src(?:-attr|-elem)?|img-src|connect-src|font-src|object-src|"""
    r"""media-src|frame-src|child-src|worker-src|manifest-src|prefetch-src|form-action|frame-ancestors|base-uri|"""
    r"""report-uri|report-to|upgrade-insecure-requests|block-all-mixed-content|sandbox|require-trusted-types-for|"""
    r"""trusted-types|plugin-types|referrer|disown-opener|navigate-to|reflected-xss|require-sri-for|webrtc)\b""", re.I)

# csp-evaluator Severity -> SARIF level. NONE findings (affirmations that a hardening is in
# place) are dropped by the driver already; anything unknown lands at note level.
SEVERITY_LEVELS = {
    "HIGH": "error",
    "SYNTAX": "warning",
    "MEDIUM": "warning",
    "HIGH_MAYBE": "warning",
    "STRICT_CSP": "warning",
    "MEDIUM_MAYBE": "warning",
    "INFO": "note",
}


@dataclass(frozen=True)
class CspPolicy:
    file: str      # POSIX path relative to the target root
    line: int
    policy: str


def _line_finder(text: str):
    """A function from a position in `text` to its 1-based line: it bisects the positions of the text's newlines, listed
    once, so placing a hit does not count them from the start."""
    newlines = [m.start() for m in re.finditer("\n", text)]
    return lambda pos: bisect.bisect_left(newlines, pos) + 1


def _iter_source_files(root: Path):
    # only the tool and VCS directories in SKIP_DIRS: every other dot-directory (.well-known, .config, ...) is part of
    # the target, and skipping all of them silently left a CSP served from one unread
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if name in SCAN_EXTS or p.suffix.lower() in SCAN_EXTS:
                yield p


def extract_policies(root: Path, skipped: list[str] | None = None) -> tuple[list[CspPolicy], bool]:
    """Every CSP string in the target, in deterministic (file, line) order. `truncated` reports
    that MAX_POLICIES was hit: the remaining files were not read, so the scan is incomplete. A symlink, a path escaping
    the root, a file that is not a regular file (a FIFO, whose open would wait for a writer), one over MAX_FILE_BYTES
    and one that cannot be read are appended to `skipped` (relative path and why), never dropped silently."""
    policies: list[CspPolicy] = []
    truncated = False
    root_resolved = root.resolve()
    for path in _iter_source_files(root):
        if truncated:
            break
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            if skipped is not None:
                skipped.append(f"{rel}: symlink, not read")
            continue
        try:
            resolved = path.resolve()
            if root_resolved != resolved and root_resolved not in resolved.parents:
                if skipped is not None:
                    skipped.append(f"{rel}: escapes root, not read")
                continue
            # opened without waiting (a FIFO's open waits for a writer) or following a symlink put there since the check
            # above, then read only if it is a regular file
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
            with open(fd, encoding="utf-8", errors="replace") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    if skipped is not None:
                        skipped.append(f"{rel}: not a regular file, not read")
                    continue
                if st.st_size > MAX_FILE_BYTES:
                    if skipped is not None:
                        skipped.append(f"{rel}: over {MAX_FILE_BYTES // 1024} KiB, not read")
                    continue
                text = f.read()
        except OSError:
            if skipped is not None:
                skipped.append(f"{rel}: unreadable")
            continue
        hits: list[tuple[int, str]] = []
        line_of = _line_finder(text)
        for tag in _META_TAG_RE.finditer(text, 0, text.rfind(">") + 1):
            if _HTTP_EQUIV_RE.search(tag.group(0)):
                m = _CONTENT_ATTR_RE.search(tag.group(0))
                if m:
                    hits.append((line_of(tag.start()), m.group(1) or m.group(2) or ""))
        for m in _SET_HEADER_RE.finditer(text):
            hits.append((line_of(m.start()), m.group(1) or m.group(2) or ""))
        for m in _ASSIGN_RE.finditer(text):
            hits.append((line_of(m.start()), m.group(1) or m.group(2) or ""))
        for m in _NGINX_RE.finditer(text):
            hits.append((line_of(m.start()), m.group(1) or m.group(2) or m.group(3) or ""))
        for m in _APACHE_RE.finditer(text):
            hits.append((line_of(m.start()), m.group(1)))
        seen: set[tuple[int, str]] = set()
        for line, raw in hits:
            policy = re.sub(r"\s+", " ", raw.strip())
            key = (line, policy.lower())
            if not policy or key in seen or not _DIRECTIVE_RE.search(policy):
                continue
            seen.add(key)
            policies.append(CspPolicy(file=rel, line=line, policy=policy))
            if len(policies) >= MAX_POLICIES:
                truncated = True
                break
    return policies, truncated


def driver_path(*, workspace: Workspace) -> Path | None:
    """The pinned evaluator's driver in the tool directory of `workspace`, or None."""
    p = tools_dir(workspace=workspace) / PACKAGE_DIR / DRIVER_NAME
    return p if p.is_file() else None


def node_exe() -> str | None:
    return os.environ.get("MARA_NODE") or shutil.which("node")


def evaluate(policies: list[CspPolicy], *, driver: Path, node: str,
             timeout: int = 120) -> tuple[dict[int, dict] | None, str]:
    """Ask the pinned evaluator to grade every policy. Returns {policy index: driver result},
    or (None, note) when the driver could not be run or its output was unusable."""
    request = json.dumps({"policies": [{"id": i, "policy": p.policy} for i, p in enumerate(policies)]})
    try:
        cmd = limited_command([node, str(driver), "-"], timeout)
        cp = subprocess.run(cmd, input=request, capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=timeout, check=False, cwd=str(driver.parent), env=tool_env())
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"failed: {e}"
    if cp.returncode != 0:
        return None, f"driver exit {cp.returncode}: {(cp.stderr or cp.stdout).strip()[-300:]}"
    try:
        doc = json.loads(cp.stdout)
        results = {int(r["id"]): r for r in doc["results"]}
    except (ValueError, KeyError, TypeError) as e:
        return None, f"driver output unusable: {e}"
    return results, ""


def to_results(policies: list[CspPolicy], results: dict[int, dict]) -> list[ToolResult]:
    out: list[ToolResult] = []
    for i, p in enumerate(policies):
        r = results.get(i)
        if not r:
            continue
        for f in r.get("findings", []):
            sev = str(f.get("severity", ""))
            out.append(ToolResult(
                tool="csp-evaluator",
                rule_id=str(f.get("type", "CSP_FINDING")),
                level=SEVERITY_LEVELS.get(sev, "note"),
                message=f"[{sev or 'UNKNOWN'}] {f.get('description', '')}"
                        + (f" (value: {f['value']})" if f.get("value") else ""),
                file=p.file,
                line=p.line,
                cwe=None,
                cwes=[],
            ))
    return out


def build_sarif(policies: list[CspPolicy], results: list[ToolResult], *, version: str | None,
                note: str = "", truncated: bool = False, parse_errors: list[str] | None = None,
                skipped: list[str] | None = None) -> dict:
    """A truncated extraction is a failed invocation (executionSuccessful false, an error notification): a target could
    otherwise flood the cap with dummy policies and have its real ones go unread behind a complete-looking run. So is
    one that skipped a file (a symlink, a path escaping the root, one not a regular file, over MAX_FILE_BYTES, or
    unreadable): a policy in a file padded past the limit went unread while the scan counted as the CSP dimension's
    required tool having run."""
    notifications = [{"level": "note", "descriptor": {"id": "CSP_PARSE_ERROR"}, "message": {"text": m}}
                     for m in (parse_errors or [])]
    notifications += [{"level": "error", "descriptor": {"id": "CSP_FILE_SKIPPED"}, "message": {"text": m}} for m in (skipped or [])]
    if truncated:
        notifications.append({"level": "error", "descriptor": {"id": "CSP_POLICY_CAP"},
                              "message": {"text": f"policy extraction stopped at {MAX_POLICIES} policies; later files were not read"}})
    props: dict[str, str | int | bool] = {"policies": len(policies), "truncated": truncated}
    if note:
        props["note"] = note
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "csp-evaluator",
                "informationUri": "https://github.com/google/csp-evaluator",
                "version": version or "0",
                "rules": [],
            }},
            "invocations": [{
                "executionSuccessful": not truncated and not skipped,
                "properties": props,
                "toolExecutionNotifications": notifications,
            }],
            "results": [{
                "ruleId": r.rule_id,
                "level": r.level,
                "message": {"text": r.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": r.file, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": r.line},
                }}],
            } for r in results],
        }],
    }


def run_csp_eval(target: Path, sarif_path: Path, *, version: str | None = None,
                 node: str | None = None, workspace: Workspace) -> subprocess.CompletedProcess:
    """Extract the CSPs in `target`, evaluate them with the driver in the tool directory of `workspace`, write `sarif_path`.
    Returns a synthetic CompletedProcess so the runner's shared exit-code/SARIF handling applies unchanged: 0 ok (SARIF
    written), 66 package missing, 127 no node interpreter, 1 evaluation failed."""
    driver = driver_path(workspace=workspace)
    if driver is None:
        return subprocess.CompletedProcess([], 66, "", f"{PACKAGE_DIR}/{DRIVER_NAME} missing under {tools_dir(workspace=workspace)}")
    node = node or node_exe()
    if not node:
        return subprocess.CompletedProcess([], 127, "", "node interpreter not found on PATH (node >= 18 required)")

    skipped: list[str] = []

    def _done(rc: int, stderr: str = "", note: str = "", truncated: bool = False,
              parse_errors: list[str] | None = None, results: list[ToolResult] | None = None,
              policies: list[CspPolicy] | None = None) -> subprocess.CompletedProcess:
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(build_sarif(
            policies or [], results or [], version=version, note=note, truncated=truncated,
            parse_errors=parse_errors, skipped=skipped), indent=2) + "\n", encoding="utf-8")
        return subprocess.CompletedProcess([], rc, "", stderr)

    policies, truncated = extract_policies(target, skipped)
    if not policies:
        return _done(0, note="no Content-Security-Policy found in the target", truncated=truncated)
    evaluated, err = evaluate(policies, driver=driver, node=node)
    if evaluated is None:
        return _done(1, stderr=err)
    parse_errors = [f"{p.file}:{p.line}: the evaluator could not parse this policy: {evaluated[i].get('error', '?')}"
                    for i, p in enumerate(policies) if not evaluated.get(i, {}).get("parse_ok", True)]
    results = to_results(policies, evaluated)
    note = f"{len(policies)} policy(ies) evaluated"
    if truncated:
        note += "; policy extraction stopped at the MAX_POLICIES cap, later files were not read"
    return _done(0, note=note, truncated=truncated, parse_errors=parse_errors,
                 results=results, policies=policies)
