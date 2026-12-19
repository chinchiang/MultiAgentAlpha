"""Early warning for scanner exceptions that are about to expire.

tools/osv-*.toml (IgnoredVulns: id + ignoreUntil) and tools/trivyignore.yaml (vulnerabilities/misconfigurations:
id + expired_at) let a finding that cannot be relocked away pass until a date; after it the scan fails again.
scripts/osv_ci.py and scripts/trivy_ci.py call warn() so the job shows a GitHub annotation WARN_DAYS ahead
instead of the first notice being a red L0 job. Standard library plus PyYAML (already in the CI closure).
"""

from __future__ import annotations

import datetime as dt
import tomllib
from pathlib import Path

WARN_DAYS = 30


def _as_date(v: object) -> dt.date | None:
    if isinstance(v, dt.datetime):
        return v.date()
    if isinstance(v, dt.date):
        return v
    if isinstance(v, str):
        try:
            return dt.date.fromisoformat(v[:10])
        except ValueError:
            return None
    return None


def osv_entries(path: Path) -> list[tuple[str, dt.date | None]]:
    d = tomllib.loads(path.read_text(encoding="utf-8"))
    return [(str(e.get("id", "")), _as_date(e.get("ignoreUntil"))) for e in d.get("IgnoredVulns", []) or []]


def trivy_entries(path: Path) -> list[tuple[str, dt.date | None]]:
    import yaml

    d = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = []
    for section in ("vulnerabilities", "misconfigurations", "secrets", "licenses"):
        for e in d.get(section) or []:
            out.append((str(e.get("id", "")), _as_date(e.get("expired_at"))))
    return out


def expiring(entries: list[tuple[str, dt.date | None]], today: dt.date, days: int = WARN_DAYS) -> list[str]:
    """One message per entry that has expired, expires within `days`, or has no readable expiry."""
    msgs = []
    for vid, until in entries:
        if until is None:
            msgs.append(f"{vid}: exception has no readable expiry date")
        elif until < today:
            msgs.append(f"{vid}: exception expired on {until}")
        elif (until - today).days <= days:
            msgs.append(f"{vid}: exception expires on {until} ({(until - today).days} days); re-check for a fixed release and relock, or renew it with a new statement")
    return msgs


def warn(path: Path, entries: list[tuple[str, dt.date | None]], today: dt.date | None = None) -> int:
    msgs = expiring(entries, today or dt.date.today())
    for m in msgs:
        print(f"::warning file={path.as_posix()}::{m}")
    return len(msgs)


def review(root: Path, today: dt.date, *, require_approval: bool) -> list[str]:
    """Bind each approval to one scanner configuration and the exact dependency lock."""
    import hashlib

    import yaml

    tools = root / "tools"
    owners = tomllib.loads((tools / "exception-owners.toml").read_text())
    scope = (tools / "exception-scope.toml").read_bytes()
    pins = tomllib.loads(scope.decode())
    problems = []
    expected = {}
    if osv_entries(tools / "osv-scanner.toml"):
        problems.append("runtime exceptions are forbidden")
    for name in ("semgrep", "cyberseceval", "model-eval"):
        policy = tools / f"osv-{name}.toml"
        lock = tools / f"{name}-requirements.txt"
        rows = tomllib.loads(policy.read_text()).get("IgnoredVulns", [])
        owner = owners[name]
        locked = {line.split()[0] for line in lock.read_text().splitlines() if line and not line[0].isspace() and "==" in line}
        for row in rows:
            if pins.get(row["id"]) not in locked:
                problems.append(f"{name}: exception outside locked package scope {row['id']}")
            key = (row["id"], lock.relative_to(root).as_posix())
            until = _as_date(row.get("ignoreUntil"))
            if (key in expected or not key[0].strip() or not row.get("reason", "").strip()
                    or not until or until <= today or not owner["owner"].strip()):
                problems.append(f"{name}: invalid, duplicate or expired exception {key[0]}")
            expected[key] = until
        digest = hashlib.sha256(policy.read_bytes() + b"\0" + lock.read_bytes() + b"\0" + scope).hexdigest()
        if rows and (require_approval or owner["approval"] or owner["sha256"]):
            if not owner["approval"].strip() or owner["sha256"] != digest:
                problems.append(f"{name}: approval required for {len(rows)} exceptions sha256={digest}")
    if set(pins) != {vid for vid, _ in expected}:
        problems.append("exception scope differs from OSV policies")
    trivy = yaml.safe_load((tools / "trivyignore.yaml").read_text())
    if any(v for k, v in trivy.items() if k != "vulnerabilities"):
        problems.append("unexpected Trivy exceptions")
    actual = {}
    for item in trivy.get("vulnerabilities") or []:
        if not item.get("statement", "").strip() or not item.get("paths") or set(item) - {"id", "statement", "expired_at", "paths"}:
            problems.append(f"invalid Trivy exception {item['id']}")
        for path in item.get("paths", []):
            key = (item["id"], path)
            if key in actual:
                problems.append(f"duplicate Trivy exception {key}")
            actual[key] = _as_date(item.get("expired_at"))
    if expected != actual:
        problems.append("Trivy exception paths, IDs or dates differ from OSV")
    return problems


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--require-approval", action="store_true")
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    for path in sorted((root / "tools").glob("osv-*.toml")):
        warn(path, osv_entries(path))
    errors = review(root, dt.date.today(), require_approval=args.require_approval)
    for error in errors:
        print(error)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
