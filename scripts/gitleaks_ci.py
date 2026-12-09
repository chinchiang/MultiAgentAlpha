"""Secret scan of a change's commits, or of what the working tree adds, with the gitleaks pinned in tools/versions.lock.

  python3 scripts/gitleaks_ci.py --base <sha> --head <sha> --event pull_request|push [--report gitleaks.sarif] [--source .]
  python3 scripts/gitleaks_ci.py --worktree --base <ref> [--source .]      # check_local.py's gitleaks-worktree

It replaces gitleaks-action for the commits. With --worktree it scans what the working tree adds over the merge base of
--base and HEAD instead: each file's added lines through gitleaks stdin, with the source root's .gitleaks.toml and no
.gitleaksignore (scan_worktree says why and what a hit asks).

The binary comes only from MARA_TOOLS_DIR/bin (scripts/install_tools.py: SHA-256 and publisher
checksum verified), never from PATH, and its manifest version must equal the lock. Range rules:
  pull_request  <merge-base(base,head)>..<head>             (all introduced commits, including merges)
  push          <base>..<head>                              (every commit the push brought in)
  no usable base (empty, all zeros, or not an ancestor of head: new branch, force push)
                -> all history reachable from head; an invalid head fails the scan.
Over the commits, gitleaks reads .gitleaks.toml and .gitleaksignore from the source root itself. Findings are redacted.
Exit 0 clean, 2 leaks found (job fails), 1 gitleaks crashed (job fails).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from change_lines import git_error, read_change  # noqa: E402  (scripts/, this script's own directory)

from mara.tools import pins  # noqa: E402
from mara.tools.runner import installed_version, tool_path, tools_dir  # noqa: E402
from mara.workspace import Workspace  # noqa: E402

ZERO_SHA = re.compile(r"^0{7,40}$")


def locked_version(lock: Path = ROOT / pins.LOCK) -> str:
    return pins.locked_version("gitleaks", lock)


def git(args: list[str], cwd: Path) -> tuple[int, str]:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout or r.stderr).strip()


def scan_range(base: str, head: str, event: str, source: Path) -> tuple[str | None, str]:
    """(log-opts for gitleaks git, reason). None means: scan the working tree instead."""
    head = head or "HEAD"
    rc, head_sha = git(["rev-parse", "--verify", f"{head}^{{commit}}"], source)
    if rc != 0:
        raise SystemExit(f"ERROR: head {head!r} is not a commit in {source}: {head_sha}")
    if base and not ZERO_SHA.match(base):
        rc, base_sha = git(["rev-parse", "--verify", f"{base}^{{commit}}"], source)
        if rc == 0:
            if event == "pull_request":
                rc, common = git(["merge-base", base_sha, head_sha], source)
                if rc == 0:
                    return f"{common}..{head_sha}", "pull_request: all commits since merge-base"
            elif git(["merge-base", "--is-ancestor", base_sha, head_sha], source)[0] == 0:
                return f"{base_sha}..{head_sha}", f"{event}: every introduced commit"
    # New branch, force push or unavailable base: scan all history reachable from head.
    # Do not omit secrets added and removed in an earlier commit or merged side branch.
    return head_sha, "no trustworthy range: all history reachable from head"


def summarize(report: Path) -> list[str]:
    try:
        d = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for run in d.get("runs", []):
        for r in run.get("results", []):
            loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "?")
            line = loc.get("region", {}).get("startLine", "?")
            commit = str(r.get("partialFingerprints", {}).get("commitSha", ""))[:7]
            out.append(f"{r.get('ruleId', '?')}  {uri}:{line}" + (f"  commit {commit}" if commit else ""))
    return out


def _hits_of(report: Path, path: str, numbers: list[int]) -> list[str]:
    """The hits of gitleaks's JSON report of one file's added lines, each named by its rule and its line in the file:
    `StartLine` counts the lines sent, `numbers[k]` is the file's line the k-th of them came from. A report that is not
    a list of objects, or a hit whose StartLine is not among the lines sent, raises ValueError naming what is wrong; a
    hit with no RuleID is named ?."""
    try:
        hits = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValueError(f"gitleaks's report for {path} cannot be read: {e}") from e
    if not isinstance(hits, list) or not all(isinstance(h, dict) for h in hits):
        raise ValueError(f"gitleaks's report for {path} is not a list of hits")
    out = []
    for h in hits:
        line = h.get("StartLine")
        if not (isinstance(line, int) and not isinstance(line, bool) and 1 <= line <= len(numbers)):
            raise ValueError(f"gitleaks's report for {path} gives a hit the StartLine {line!r}, not one of the {len(numbers)} lines sent")
        out.append(f"{h.get('RuleID', '?')}  {path}:{numbers[line - 1]}")
    return out


def scan_worktree(exe: Path, base: str, source: Path) -> int:
    """gitleaks over what the working tree adds over the merge base of `base` and HEAD, as scripts/change_lines.py reads it
    for control_chars.py --worktree: tracked files, committed or not, and untracked ones git does not ignore, the added lines
    only. Each file's added lines go, joined, to one `gitleaks stdin` with the repository's .gitleaks.toml; a hit is named
    by its rule, its file and its line there. No .gitleaksignore is read (gitleaks runs in a directory of its own), as its
    entries name a commit: a hit of the working tree is fixed where it is, and a false positive that cannot be reworded is
    committed and ignored by the commit scan. Exit 0 clean, 2 hits found or a git error (git_error says it), 1 gitleaks
    crashed or wrote a report this cannot read."""
    ns = argparse.Namespace(repo=source, base=base, head="HEAD", worktree=True)
    try:
        change = read_change(ns)
    except subprocess.CalledProcessError as e:
        return git_error(e, ns)
    print(f"worktree: what the working tree adds over the merge base {change.base[:12]}")
    added: dict[str, list[tuple[int, str]]] = {}
    for path, number, text in change.lines:
        added.setdefault(path, []).append((number, text))
    config = source / ".gitleaks.toml"
    hits = []
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        for path, lines in added.items():
            report.unlink(missing_ok=True)  # a report another file's scan left is not this one's
            argv = [str(exe), "stdin", "--no-banner", "--redact", "--exit-code=2", "--report-format=json", f"--report-path={report}",
                    *((f"--config={config}",) if config.is_file() else ())]
            r = subprocess.run(argv, input="".join(text + "\n" for _, text in lines), capture_output=True, text=True,
                               encoding="utf-8", errors="replace", cwd=tmp)
            if r.returncode not in (0, 2):
                for line in (r.stdout + r.stderr).strip().splitlines():
                    print("  " + line)
                print(f"ERROR: gitleaks exited {r.returncode} on {path} (crash, not a clean scan)", file=sys.stderr)
                return 1
            if r.returncode == 2:
                try:
                    hits += _hits_of(report, path, [number for number, _ in lines])
                except ValueError as e:
                    print(f"ERROR: {e}", file=sys.stderr)
                    return 1
    for path in change.not_utf8:
        print(f"not scanned, its added lines are not UTF-8: {path}")
    if hits:
        print(f"LEAKS: {len(hits)} finding(s) (secrets redacted; fix the line where it is: .gitleaksignore is for committed lines)")
        for h in hits:
            print("  " + h)
        return 2
    print("no leaks found")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--event", default="push", choices=["pull_request", "push", "workflow_dispatch", "schedule"])
    ap.add_argument("--report", type=Path, default=Path("gitleaks.sarif"))
    ap.add_argument("--source", type=Path, default=Path("."))
    ap.add_argument("--worktree", action="store_true",
                    help="scan what the working tree adds over the merge base of --base and HEAD instead of a range of commits")
    a = ap.parse_args()

    ws = Workspace.from_env()
    exe = tool_path("gitleaks", workspace=ws)
    if exe is None:
        print(f"ERROR: gitleaks is not installed under {tools_dir(workspace=ws) / 'bin'}; run scripts/install_tools.py (PATH is never used)",
              file=sys.stderr)
        return 2
    want, have = locked_version(), installed_version("gitleaks", workspace=ws)
    not_pinned = pins.mismatch("gitleaks", want, have)
    if not_pinned:
        print(f"ERROR: {not_pinned}", file=sys.stderr)
        return 2
    ver = subprocess.run([str(exe), "version"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    print(f"gitleaks {ver.stdout.strip() or ver.stderr.strip()} from {exe} (lock {want})")

    source = a.source.resolve()
    if a.worktree:
        return scan_worktree(exe, a.base or "origin/main", source)
    log_opts, reason = scan_range(a.base, a.head, a.event, source)
    print(f"range: {reason}")
    report = a.report.resolve()
    if log_opts is None:
        argv = [str(exe), "dir", "--no-banner", "--redact", "--exit-code=2", "--report-format=sarif", f"--report-path={report}", str(source)]
    else:
        argv = [str(exe), "git", "--no-banner", "--redact", "--exit-code=2", "--report-format=sarif", f"--report-path={report}",
                f"--log-opts={log_opts}", str(source)]
    print("+ " + " ".join(argv))
    r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace")
    # gitleaks ends with its summary: a crash prints every line it said, for the cause is earlier; a completed scan
    # (exit 0, or 2 for leaks found), its last lines
    said = (r.stdout + r.stderr).strip().splitlines()
    for line in said if r.returncode not in (0, 2) else said[-6:]:
        print("  " + line)
    if r.returncode == 2:
        hits = summarize(report)
        print(f"LEAKS: {len(hits)} finding(s) (secrets redacted; .gitleaksignore fingerprints are commit:file:rule:line)")
        for h in hits:
            print("  " + h)
        return 2
    if r.returncode != 0:
        print(f"ERROR: gitleaks exited {r.returncode} (crash, not a clean scan)", file=sys.stderr)
        return 1
    print("no leaks found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
