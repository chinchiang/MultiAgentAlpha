"""Inventory the locked software and reconcile dated exceptions. Reads locks and writes CycloneDX 1.6;
--audit also runs the locked OSV scanner without ignores and queries OSV for fix versions. See docs/tools-provenance.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))

GROUPS = ("semgrep", "model-eval", "cyberseceval")


def pins(path: Path) -> dict[str, tuple[str, list[str]]]:
    """Require every non-comment logical line to name a hashed, exact version."""
    packages = {}
    for line in path.read_text(encoding="utf-8").replace("\\\n", " ").splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([\w.-]+)==([\w.+!-]+)(?:\s*;[^\n]*?)?((?:\s+--hash=sha256:[0-9a-f]{64})+)", line)
        if not match or match[1] in packages:
            raise ValueError(f"{path}: expected a unique hash-locked version: {line[:80]}")
        packages[match[1]] = (match[2], sorted(set(re.findall(r"sha256:([a-f0-9]{64})", match[3]))))
    if not packages:
        raise ValueError(f"empty lock: {path}")
    return packages


def inventory(tools: Path) -> dict:
    """List the union of install candidates. Alternative wheels have distinct hashes, not one installed file hash."""
    sources: dict[tuple[str, str], set[str]] = {}
    hashes: dict[tuple[str, str], set[str]] = {}
    for lock in sorted(tools.glob("*requirements*.txt")):
        for name, (version, digests) in pins(lock).items():
            key = (re.sub(r"[-_.]+", "-", name.lower()), version)
            sources.setdefault(key, set()).add(lock.name)
            hashes.setdefault(key, set()).update(digests)
    components = []
    for (name, version), locks in sorted(sources.items()):
        ref = f"pkg:pypi/{name}@{version}"
        props = [{"name": "mara:lock", "value": lock} for lock in sorted(locks)]
        props.extend({"name": "mara:artifact:sha256", "value": digest} for digest in sorted(hashes[name, version]))
        components.append({"type": "library", "bom-ref": ref, "purl": ref, "name": name, "version": version, "properties": props})
    for name, spec in sorted(yaml.safe_load((tools / "versions.lock").read_text(encoding="utf-8"))["tools"].items()):
        if spec["kind"] == "pip":
            if (name, spec["version"]) not in sources:
                raise ValueError(f"missing tool pin: {name}")
            continue
        components.append({"type": "application", "bom-ref": f"tool:{name}", "name": name, "version": spec["version"],
                           "properties": [{"name": "mara:lock:sha256", "value": spec["sha256"]}]})
    from mara import __version__

    project = {"type": "application", "name": "mara", "version": __version__}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": project}, "components": components}


def installed(lock: Path, distributions) -> tuple[dict, dict]:
    """Compare Python distribution metadata with one environment lock. Never export local paths or source URLs."""
    expected = {}
    for raw, (version, _) in pins(lock).items():
        key = re.sub(r"[-_.]+", "-", raw.lower())
        if key in expected:
            raise ValueError(f"duplicate normalised package {key}")
        expected[key] = version
    actual = {}
    sources = []
    components = []
    for dist in distributions:
        name = re.sub(r"[-_.]+", "-", dist.metadata["Name"].lower())
        if name in actual:
            raise ValueError(f"duplicate distribution {name}")
        actual[name] = dist.version
        ref = f"pkg:pypi/{name}@{dist.version}"
        if dist.read_text("direct_url.json") is not None:
            sources.append(name)
        components.append({"type": "library", "name": name, "version": dist.version, "purl": ref, "bom-ref": ref})
    delta = {"missing": sorted(expected.keys() - actual.keys()), "extra": sorted(actual.keys() - expected.keys()),
             "direct_sources": sorted(sources), "changed": {n: {"expected": expected[n], "actual": actual[n]}
                                                           for n in sorted(expected.keys() & actual.keys()) if expected[n] != actual[n]}}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": sorted(components, key=lambda c: c["name"])}, delta


def changes(previous: dict, current: dict) -> dict:
    """Compare component references, including same-version changes to source locks or approved artifact hashes."""
    before, after = ({item["bom-ref"]: item for item in doc["components"]} for doc in (previous, current))
    return {"added": sorted(after.keys() - before.keys()), "removed": sorted(before.keys() - after.keys()),
            "changed": sorted(ref for ref in before.keys() & after.keys() if before[ref] != after[ref])}


def exceptions(tools: Path, today: dt.date) -> dict[str, list[str]]:
    """Check that both scanners grant the same scoped, dated vulnerability exceptions."""
    expected: dict[tuple[str, str], dt.date] = {}
    for config in sorted(tools.glob("osv-*.toml")):
        group = config.stem.removeprefix("osv-")
        for row in tomllib.loads(config.read_text(encoding="utf-8")).get("IgnoredVulns", []):
            key = (f"tools/{group}-requirements.txt", row["id"])
            until = row.get("ignoreUntil")
            if group not in GROUPS or key in expected or not row["reason"].strip() or type(until) is not dt.date or until < today:
                raise ValueError(f"invalid or expired exception: {key}")
            expected[key] = until
            days = (until - today).days
            for limit in (7, 14, 30):
                if days <= limit:
                    print(f"::warning file=tools/{config.name}::{row['id']} within {limit} days of expiry ({until})")
                    break
    actual = {}
    data = yaml.safe_load((tools / "trivyignore.yaml").read_text(encoding="utf-8"))
    for row in data.get("vulnerabilities") or []:
        paths = row.get("paths")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
            raise ValueError("Trivy paths must be a nonempty list of paths")
        if not isinstance(row.get("statement"), str) or not row["statement"].strip():
            raise ValueError("unscoped or unexplained Trivy exception")
        for path in row["paths"]:
            key = (path, row["id"])
            if key in actual:
                raise ValueError(f"duplicate exception: {key}")
            actual[key] = row["expired_at"]
    if expected != actual:
        raise ValueError(f"OSV/Trivy mismatch: {sorted(set(expected.items()) ^ set(actual.items()), key=str)}")
    return {g: sorted(i for path, i in expected if path == f"tools/{g}-requirements.txt") for g in GROUPS}


def audit(out: Path, ignored: dict[str, list[str]]) -> None:
    """Keep raw SARIF and report stale ignores and fixed releases, without applying any fixes."""
    import advisory_facts as facts
    import osv_ci
    from packaging.version import Version

    empty = out / "empty.toml"
    empty.write_text("IgnoredVulns = []\n", encoding="utf-8")
    register = []
    for group, ids in ignored.items():
        lock = ROOT / "tools" / f"{group}-requirements.txt"
        report = out / f"{group}.sarif"
        cp = subprocess.run([sys.executable, str(ROOT / "scripts/osv_ci.py"), "--lockfile", str(lock), "--config", str(empty),
                             "--report", str(report)], timeout=300)
        if cp.returncode not in (0, 2):
            raise RuntimeError(f"incomplete OSV scan for {group}")
        rows = osv_ci.summarize(json.loads(report.read_text(encoding="utf-8")))
        for stale in sorted(set(ids) - {r["id"] for r in rows}):
            print(f"::warning::{group} {stale} no longer reported, review removal")
        packages = sorted({item for row in rows for item in row["packages"]})
        deadlines = {}
        if ids:
            config = ROOT / "tools" / f"osv-{group}.toml"
            deadlines = {r["id"]: str(r["ignoreUntil"]) for r in tomllib.loads(config.read_text(encoding="utf-8"))["IgnoredVulns"]}
        fixes = []
        for name, version in packages:
            response = facts.fetch_json(facts.OSV_QUERY, {"package": {"name": name, "ecosystem": "PyPI"}, "version": version})
            for vuln in response.get("vulns", []):
                end = facts.first_fix(vuln, name, Version(version))
                names = {vuln["id"], *vuln.get("aliases", [])}
                register.append({"group": group, "package": name, "version": version, "advisory": vuln["id"],
                                 "aliases": sorted(names), "expires": {i: deadlines[i] for i in sorted(names & deadlines.keys())},
                                 "first_fix": end[1] if end and end[0] == "fixed" else None})
                if end and end[0] == "fixed":
                    line = f"{group} {name} {version} {vuln['id']} first fixed in {end[1]}"
                    fixes.append(line)
                    print(f"::warning::{line}")
        (out / f"{group}-fixes.txt").write_text("\n".join(fixes) + "\n", encoding="utf-8")

    (out / "advisories.json").write_text(json.dumps(register, indent=2) + "\n", encoding="utf-8")


def verify_records(distributions, prefix: Path) -> tuple[dict, list[str]]:
    """Read wheel RECORD entries, including installed scripts. Record paths relative to the interpreter prefix."""
    import base64
    import hashlib
    import os

    files: dict[str, str] = {}
    errors: list[str] = []
    root = prefix.resolve()
    for dist in distributions:
        entries = dist.files or []
        if not any(f.name == "RECORD" and f.parent.name.endswith(".dist-info") for f in entries):
            errors.append(f"{dist.metadata['Name']}: missing RECORD")
        for entry in entries:
            path = Path(os.path.abspath(entry.locate()))
            if not path.is_relative_to(root) or path.resolve() != path or not path.is_file():
                errors.append(f"{dist.metadata['Name']}: unsafe or missing file")
                continue
            name = path.relative_to(root).as_posix()
            if name in files:
                errors.append(f"{name}: duplicate")
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256")
            files[name] = digest.hexdigest()
            if entry.name == "RECORD" and entry.parent.name.endswith(".dist-info") and not entry.hash:
                continue
            if not entry.hash and entry.suffix == ".pyc":
                continue
            encoded = base64.urlsafe_b64encode(digest.digest()).decode().rstrip("=")
            if not entry.hash or entry.hash.mode != "sha256" or entry.hash.value != encoded or entry.size != path.stat().st_size:
                errors.append(f"{name}: RECORD mismatch")
    return dict(sorted(files.items())), sorted(errors)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--installed", type=Path, metavar="LOCK", help="compare this interpreter with one exact platform lock")
    mode.add_argument("--audit", action="store_true")
    mode.add_argument("--compare", type=Path, help="previous MARA software.cdx.json")
    parser.add_argument("--wheelhouse", type=Path, help="directory of original hash-locked wheels for this interpreter")
    parser.add_argument("--record-baseline", type=Path, help="approved file inventory from an identical installation")
    args = parser.parse_args()
    if (args.record_baseline or args.wheelhouse) and not args.installed:
        parser.error("file verification requires --installed")
    args.out.mkdir(parents=True, exist_ok=True)
    tools = ROOT / "tools"
    try:
        ignored = exceptions(tools, dt.datetime.now(dt.UTC).date())
    except (ValueError, KeyError, TypeError, AttributeError, OSError, yaml.YAMLError) as exc:
        problem = f"invalid exceptions: {exc}"
        print(problem, file=sys.stderr)
        ignored = {group: [] for group in GROUPS}
    else:
        problem = ""
    if args.installed:
        from importlib.metadata import distributions
        from sysconfig import get_paths

        from mara.mlbom import validate_schema

        roots = sorted({get_paths()[k] for k in ("purelib", "platlib")})
        packages = list(distributions(path=roots))
        bom, drift = installed(args.installed, packages)
        files, errors = verify_records(packages, Path(sys.prefix))
        for folder in roots:
            for path in Path(folder).rglob("*"):
                if path.is_symlink():
                    errors.append("unexpected symbolic link")
                elif path.is_file() and path.suffix != ".pyc":
                    name = path.relative_to(sys.prefix).as_posix()
                    if name not in files:
                        errors.append(f"{name}: outside RECORD")
        if args.wheelhouse:
            import wheel_inventory

            receipts = wheel_inventory.inventory(args.wheelhouse, pins(args.installed), roots)
            (args.out / "wheels.json").write_text(json.dumps(receipts, sort_keys=True) + "\n", encoding="utf-8")
        if args.record_baseline:
            if args.record_baseline.resolve() == (args.out / "files.json").resolve():
                parser.error("store the approved file inventory outside the output")
            approved = json.loads(args.record_baseline.read_text(encoding="utf-8"))
            if approved != files:
                errors.append("file inventory differs from approved baseline")
        (args.out / "files.json").write_text(json.dumps(files, sort_keys=True) + "\n", encoding="utf-8")
        drift["record_errors"] = errors
        if problems := validate_schema(bom):
            raise ValueError(problems[:3])
        (args.out / "installed.cdx.json").write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
        (args.out / "drift.json").write_text(json.dumps(drift, indent=2) + "\n", encoding="utf-8")
        if any(drift.values()):
            print("installed environment differs from lock, see drift.json", file=sys.stderr)
            raise SystemExit(1)
    elif args.audit:
        audit(args.out, ignored)
    else:
        from mara.mlbom import validate_schema

        bom = inventory(tools)
        if problems := validate_schema(bom):
            raise ValueError(problems[:3])
        if args.compare:
            previous = json.loads(args.compare.read_text(encoding="utf-8"))
            if previous.get("specVersion") != "1.6" or validate_schema(previous):
                raise ValueError("expected a CycloneDX 1.6 baseline")
            delta = changes(previous, bom)
            (args.out / "changes.json").write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        (args.out / "software.cdx.json").write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
        print(f"{len(bom['components'])} locked components")
    if problem:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
