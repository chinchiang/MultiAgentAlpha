"""semgrep scan with the CLI and rules pinned in tools/versions.lock, for CI (L0 job) and local use.

  python3 scripts/semgrep_ci.py --target . --report semgrep.sarif --triage tools/semgrep-triage.yaml --timeout 30
      scan the repository (minus the triage file's `exclude` directories: the seeded fixtures); every
      finding must be covered by a triage entry (rule + path glob + reason), otherwise exit 2. Covered
      findings stay in the SARIF with a `suppressions` entry carrying the reason. A clean scan ends on
      "clean: <n> accepted finding(s), 0 untriaged", followed, when semgrep gave up on a rule for a file, by
      "; <n> timeout(s) (<files>)", a timeout being a rule semgrep gave up on for a file, each named on a line
      above it as its rule and file: that rule's findings in that file are missing.
  python3 scripts/semgrep_ci.py --target fixtures/vuln-sample --report fixture-semgrep.sarif --expect fixtures/vuln-sample-sarif/semgrep.sarif
      scan the seeded fixture and require exactly the pre-recorded (rule, file, line) set: exit 2 on drift.
      Regenerate the recording by copying --report over the --expect file after reviewing the diff.

semgrep comes only from MARA_TOOLS_DIR/bin (version must equal the lock); the rules only from
MARA_TOOLS_DIR/semgrep-rules (checkout commit must equal the lock's `semgrep-rules.commit`), restricted
to the `paths` the lock names. --metrics=off, --disable-version-check, never --config auto: nothing is
sent to semgrep.dev. Rule ids are normalised to the registry form (mara.tools.semgrep_rules).
--timeout <seconds>, in either use, gives semgrep that time limit on a rule for one file (semgrep's own --timeout);
without it semgrep keeps its default. scripts/check_local.py's docstring says which scans give one.
Exit 0 clean, 2 untriaged findings or drift (job fails), 1 semgrep crashed (job fails).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.tools import pins  # noqa: E402
from mara.tools.runner import installed_manifest_entry, installed_version, tool_path, tools_dir  # noqa: E402
from mara.tools.sarif import error_notifications, scan_complete  # noqa: E402
from mara.tools.semgrep_rules import RULES_DIR_NAME, normalize_sarif, result_keys, rules_dir, scan_args, scan_env, timeouts  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def locked(lock: Path = ROOT / pins.LOCK) -> tuple[str, str, list[str]]:
    """(semgrep version, rules commit, rule paths) from the lock."""
    rules = pins.locked_tools(pins.read_lock(lock)).get(RULES_DIR_NAME, {})
    return pins.locked_version("semgrep", lock), str(rules.get("commit", "")), [str(p) for p in rules.get("paths", [])]


def check_pins(workspace: Workspace) -> tuple[Path, list[str]] | str:
    """The semgrep binary and rules checkout, or an error string when either is missing or off-lock."""
    want_ver, want_commit, paths = locked()
    exe = tool_path("semgrep", workspace=workspace)
    if exe is None:
        return f"semgrep is not installed under {tools_dir(workspace=workspace) / 'bin'}; run scripts/install_tools.py (PATH is never used)"
    have = installed_version("semgrep", workspace=workspace)
    not_pinned = pins.mismatch("semgrep", want_ver, have)
    if not_pinned:
        return not_pinned
    rdir = rules_dir(workspace=workspace)
    entry = installed_manifest_entry(RULES_DIR_NAME, workspace=workspace) or {}
    if not rdir.is_dir() or not entry:
        return f"{RULES_DIR_NAME} is not installed under {tools_dir(workspace=workspace)}; run scripts/install_tools.py --only {RULES_DIR_NAME}"
    head = subprocess.run(["git", "-C", str(rdir), "rev-parse", "HEAD"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout.strip()
    if not want_commit or head != want_commit or entry.get("commit") != want_commit:
        return f"{RULES_DIR_NAME} checkout {head[:12]} / manifest {str(entry.get('commit'))[:12]} does not match the lock {want_commit[:12]}; re-run scripts/install_tools.py"
    configs = [str(rdir / p) for p in paths]
    missing = [c for c in configs if not Path(c).is_dir()]
    if missing:
        return f"pinned rule paths missing from the checkout: {missing}"
    return exe, configs


def load_triage(path: Path) -> tuple[list[dict], list[str]]:
    """(accepted entries, directories to pass as --exclude)."""
    d = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = d.get("accepted") or []
    for i, e in enumerate(entries):
        if not e.get("rule") or not e.get("paths") or not str(e.get("reason", "")).strip():
            raise SystemExit(f"ERROR: {path} entry {i + 1} needs rule, paths and a non-empty reason")
    return entries, [str(x) for x in (d.get("exclude") or [])]


def match_triage(rule_id: str, uri: str, entries: list[dict], snippet: str = "") -> dict | None:
    for e in entries:
        if e["rule"] == rule_id and any(fnmatch.fnmatchcase(uri, str(g)) for g in e["paths"]):
            if e.get("snippet_sha256") and hashlib.sha256(snippet.strip().encode()).hexdigest() != e["snippet_sha256"]:
                continue
            return e
    return None


def apply_triage(doc: dict, entries: list[dict]) -> tuple[list[str], list[str], list[dict]]:
    """Tag covered results with a SARIF suppression. Returns (accepted lines, untriaged lines, stale entries)."""
    accepted, untriaged, used = [], [], set()
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine", "?")
            rid = res.get("ruleId", "")
            e = match_triage(rid, uri, entries, loc.get("region", {}).get("snippet", {}).get("text", ""))
            if e is None:
                untriaged.append(f"{rid}  {uri}:{line}")
                continue
            used.add(id(e))
            res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": " ".join(str(e["reason"]).split())}]
            accepted.append(f"{rid}  {uri}:{line}")
    return accepted, untriaged, [e for e in entries if id(e) not in used]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", type=Path, default=Path("."))
    ap.add_argument("--report", type=Path, default=Path("semgrep.sarif"))
    ap.add_argument("--triage", type=Path, help="YAML of accepted findings; anything not covered fails")
    ap.add_argument("--expect", type=Path, help="pre-recorded SARIF whose (rule, file, line) set must match exactly")
    ap.add_argument("--timeout", type=float, help="semgrep's time limit in seconds on a rule for one file (default: semgrep's)")
    a = ap.parse_args()
    if bool(a.triage) == bool(a.expect):
        print("ERROR: give exactly one of --triage or --expect", file=sys.stderr)
        return 2

    ws = Workspace.from_env()
    pins = check_pins(ws)
    if isinstance(pins, str):
        print(f"ERROR: {pins}", file=sys.stderr)
        return 2
    exe, configs = pins
    want_ver, want_commit, _ = locked()
    ver = subprocess.run([str(exe), "--disable-version-check", "--version"], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", env=scan_env()).stdout.strip()
    print(f"semgrep {ver} from {exe} (lock {want_ver}); rules {RULES_DIR_NAME}@{want_commit[:12]}, {len(configs)} pinned rulesets")

    entries, excludes = load_triage(a.triage) if a.triage else ([], [])
    target, report = a.target.resolve(), a.report.resolve()
    report.unlink(missing_ok=True)
    argv = scan_args(str(exe), configs, report)
    if a.expect and target == (ROOT / "fixtures/vuln-sample").resolve():
        argv += ["--project-root", "."]
    if a.timeout is not None:
        argv += ["--timeout", f"{a.timeout:g}"]
    for x in excludes:
        argv += ["--exclude", x]
    argv.append(".")
    rules, tools = str(rules_dir(workspace=ws)), str(tools_dir(workspace=ws))
    print("+ (cd " + str(target) + " && " + " ".join(x if not x.startswith(rules) else x.replace(tools, "$MARA_TOOLS_DIR") for x in argv) + ")")
    r = subprocess.run(argv, cwd=target, capture_output=True, text=True, encoding="utf-8", errors="replace", env=scan_env())
    said = (r.stderr or r.stdout).strip().splitlines()
    # semgrep ends with its summary table and its warnings: a failed scan prints every line, for its error is earlier,
    # and the errors its SARIF records
    failed = r.returncode != 0
    for line in said if failed else said[-4:]:
        print("  " + line)
    for note in error_notifications(report) if failed else []:
        print("  semgrep error: " + note)
    if not report.is_file() or not report.read_text(encoding="utf-8").strip():
        print(f"ERROR: semgrep exited {r.returncode} and produced no SARIF", file=sys.stderr)
        return 1
    # scan_args does not use --error: findings are exit 0; every nonzero code is failure.
    if r.returncode != 0:
        print(f"ERROR: semgrep exited {r.returncode}; partial results cannot pass", file=sys.stderr)
        return 1
    doc = normalize_sarif(report)
    if not scan_complete(doc):
        print("ERROR: semgrep SARIF reports an incomplete scan", file=sys.stderr)
        return 1
    keys = result_keys(doc)
    print(f"{len(keys)} finding(s)")

    if a.expect:
        recorded = result_keys(json.loads(a.expect.read_text(encoding="utf-8")))
        missing, extra = sorted(set(recorded) - set(keys)), sorted(set(keys) - set(recorded))
        for k in recorded:
            print(f"  recorded  {k[0]}  {k[1]}:{k[2]}")
        if missing or extra:
            for k in missing:
                print(f"  MISSING   {k[0]}  {k[1]}:{k[2]}")
            for k in extra:
                print(f"  EXTRA     {k[0]}  {k[1]}:{k[2]}")
            print(f"DRIFT: live semgrep output differs from {a.expect}; review and copy {a.report} over it to re-record")
            return 2
        if len(keys) < 3:
            print("ERROR: fewer than 3 findings on the seeded fixture; the rules did not load", file=sys.stderr)
            return 2
        print(f"matches the recording {a.expect}")
        return 0

    accepted, untriaged, stale = apply_triage(doc, entries)
    report.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for h in accepted:
        print(f"  accepted   {h}")
    for e in stale:
        print(f"  STALE triage entry matches nothing: {e['rule']} {e['paths']}")
    if untriaged:
        print(f"UNTRIAGED: {len(untriaged)} finding(s) not covered by {a.triage} (fix the code, or add an entry with a reason)")
        for h in untriaged:
            print("  " + h)
        return 2
    # a rule semgrep gave up on drops its findings in that file, so the accepted count moves from one scan to the next:
    # the last line says how many timeouts there were and on which files, and the scan still passes
    gave_up = timeouts(report)
    for rule, file in gave_up:
        print(f"  timed out  {rule}  {file}")
    where = f"; {len(gave_up)} timeout(s) ({', '.join(dict.fromkeys(f for _, f in gave_up))})" if gave_up else ""
    print(f"clean: {len(accepted)} accepted finding(s), 0 untriaged{where}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
