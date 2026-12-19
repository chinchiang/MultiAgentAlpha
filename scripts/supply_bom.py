"""Produce a deterministic CycloneDX inventory of locked artifacts and verify their PyPI metadata."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]

from actions_inventory import inventory_workflow  # noqa: E402
from advisory_facts import fetch_json  # noqa: E402

from mara.mlbom import validate_schema  # noqa: E402

SHA = re.compile("[0-9a-f]{64}")
LOCKS = {"bootstrap", "build", "cyberseceval", "dev", "model-eval", "pip", "semgrep", "typecheck"}


def canonical(name: str) -> str:
    return re.sub("[-_.]+", "-", name).lower()


def packages(path: Path) -> dict[str, tuple[str, list[str]]]:
    """Accept only exact pins with one or more distinct SHA-256 hashes."""
    rows = {}
    text = path.read_text(encoding="utf-8").replace("\\\n", " ")
    for line in text.splitlines():
        tokens = line.split()
        if not tokens or tokens[0].startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.+_-]*)", tokens[0])
        if not match or len(tokens) < 2:
            raise ValueError(f"invalid pin in {path.name}")
        name, version = canonical(match[1]), match[2]
        hashes = [t.removeprefix("--hash=sha256:") for t in tokens[1:] if t.startswith("--hash=sha256:")]
        if name in rows or len(set(hashes)) != len(tokens) - 1 or not all(SHA.fullmatch(h) for h in hashes):
            raise ValueError(f"duplicate or invalid package/hash: {path.name} {name}")
        rows[name] = version, sorted(hashes)
    if not rows:
        raise ValueError(f"empty lock: {path.name}")
    return rows


def inventory(root: Path) -> dict:
    tools = root / "tools"
    paths = sorted(tools.glob("*-requirements*.txt"))
    required = {f"{n}-requirements.txt" for n in LOCKS} | {"dev-requirements-py312.txt", "dev-requirements-py313.txt"}
    if required - {p.name for p in paths}:
        raise ValueError("missing requirements file")
    rows = []
    for path in paths:
        for name, (version, hashes) in sorted(packages(path).items()):
            rows.append({"type": "library", "name": name, "version": version, "bom-ref": f"{path.name}/{name}",
                         "purl": f"pkg:pypi/{name}@{version}", "hashes": [{"alg": "SHA-256", "content": h} for h in hashes]})
    for name, spec in sorted(yaml.safe_load((tools / "versions.lock").read_text())["tools"].items()):
        kind = spec["kind"]
        digest = spec.get("sha256")
        url = spec.get("url")
        if kind == "pip":
            lock = root / spec["requirements"]
            version, _ = packages(lock)[name]
            if version != spec["version"]:
                raise ValueError(f"{name}: version mismatch")
            digest = hashlib.sha256(lock.read_bytes()).hexdigest()
            url = spec["homepage"]
        source = urlsplit(url)
        host = "registry.npmjs.org" if kind == "npm" else "github.com"
        if source.scheme != "https" or source.netloc != host or not SHA.fullmatch(digest or ""):
            raise ValueError(f"invalid source or digest: {name}")
        props = {"kind": kind, "verification": spec["verify"]["method"], "license": spec["license"],
                 "spec-sha256": hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()}
        if kind == "git":
            props["commit"] = spec["commit"]
        rows.append({"type": "application", "name": name, "version": str(spec["version"]), "bom-ref": f"versions.lock/{name}",
                     "hashes": [{"alg": "SHA-256", "content": digest}], "externalReferences": [{"type": "website", "url": url}],
                     "properties": [{"name": f"mara:{k}", "value": v} for k, v in sorted(props.items())]})
    actions = set()
    for workflow in sorted((root / ".github/workflows").glob("*.y*ml")):
        job = inventory_workflow(workflow, root)
        if job.parse_error:
            raise ValueError(job.parse_error)
        for use in job.uses:
            if use.kind != "sha":
                raise ValueError(f"unlocked workflow dependency: {use.action}")
            actions.add((use.action, use.ref))
    for action, ref in sorted(actions):
        rows.append({"type": "application", "name": action, "version": ref, "bom-ref": f"action/{action}@{ref}",
                     "externalReferences": [{"type": "vcs", "url": f"https://github.com/{action}/tree/{ref}"}]})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": rows}
    errors = validate_schema(bom)
    if errors:
        raise ValueError(errors[0])
    return bom


def compare(before: dict, after: dict) -> dict[str, list[str]]:
    def index(bom):
        rows = {r["bom-ref"]: r for r in bom["components"]}
        if len(rows) != len(bom["components"]):
            raise ValueError("duplicate component")
        return rows

    old, new = index(before), index(after)
    return {"added": sorted(new.keys() - old.keys()), "removed": sorted(old.keys() - new.keys()),
            "changed": sorted(k for k in old.keys() & new.keys() if old[k] != new[k])}


def check_files(name, version, hashes, metadata):
    info = metadata["info"]
    if canonical(info["name"]) != name or info["version"] != version:
        raise ValueError(f"identity mismatch: {name} {version}")
    trusted = {f["digests"]["sha256"] for f in metadata["urls"] if not f["yanked"]
               and urlsplit(f["url"]).netloc == "files.pythonhosted.org" and urlsplit(f["url"]).scheme == "https"}
    if not hashes <= trusted:
        raise ValueError(f"missing, withdrawn or mismatched release: {name} {version}")


def verify_index(bom):
    wanted = {}
    for row in bom["components"]:
        if row["type"] == "library":
            wanted.setdefault((row["name"], row["version"]), set()).update(h["content"] for h in row["hashes"])

    def check(key):
        name, version = key
        url = f"https://pypi.org/pypi/{name}/{version}/json"
        try:
            check_files(name, version, wanted[key], fetch_json(url))
        except (ValueError, OSError, KeyError) as exc:
            return f"{name} {version}: {exc}"
        return None

    with ThreadPoolExecutor(max_workers=5) as pool:
        failures = [error for error in pool.map(check, wanted) if error]
    print(f"PyPI metadata: {len(wanted) - len(failures)}/{len(wanted)}")
    if failures:
        raise ValueError("\n".join(failures))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--verify-index", action="store_true")
    args = parser.parse_args()
    bom = inventory(ROOT)
    print(f"{len(bom['components'])} components")
    if args.verify_index:
        verify_index(bom)
    drift = False
    if args.baseline:
        old = json.loads(args.baseline.read_bytes())
        if validate_schema(old):
            raise ValueError("invalid baseline")
        print(json.dumps(compare(old, bom), sort_keys=True))
        drift = old != bom
    if args.out:
        if args.baseline and args.out.resolve() == args.baseline.resolve():
            raise ValueError("cannot overwrite baseline")
        content = json.dumps(bom, sort_keys=True, separators=(",", ":"))
        args.out.write_text(content.replace("},{\"bom-ref\"", "},\n{\"bom-ref\"") + "\n", encoding="utf-8")
    return int(drift)


if __name__ == "__main__":
    sys.exit(main())
