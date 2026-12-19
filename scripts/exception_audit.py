"""Compare unfiltered OSV groups with dated exceptions, one exact PyPI pin per advisory and closure."""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import osv_ci as osv  # noqa: E402


def compare(report: dict, lock: Path, expected: dict[str, str]) -> None:
    seen = set()
    for result in report["results"]:
        if Path(result["source"]["path"]).resolve() != lock.resolve():
            raise ValueError("wrong dependency lock")
        for row in result["packages"]:
            package = row["package"]
            pin = package["name"] + "==" + package["version"]
            covered = set()
            for group in row["groups"]:
                ids = set(group["ids"])
                matches = (ids | set(group.get("aliases") or [])) & expected.keys()
                if len(matches) != 1 or not ids:
                    raise ValueError(f"{pin}: unmapped or ambiguous advisory {sorted(ids)}")
                vid = matches.pop()
                if package["ecosystem"] != "PyPI" or expected[vid] != pin or vid in seen:
                    raise ValueError(f"{pin}: unexpected exception scope for {vid}")
                seen.add(vid)
                covered.update(ids)
            if covered != {v["id"] for v in row["vulnerabilities"]}:
                raise ValueError(f"{pin}: incomplete advisory groups")
    if seen != expected.keys():
        raise ValueError(f"stale exceptions: {sorted(expected.keys() - seen)}")


def main() -> None:
    ws = osv.Workspace.from_env()
    exe = osv.tool_path("osv-scanner", workspace=ws)
    if not exe or osv.pins.mismatch("osv-scanner", osv.locked_version(), osv.installed_version("osv-scanner", workspace=ws)):
        raise ValueError("locked OSV scanner required")
    errors = osv.ignore_expiry.review(ROOT, dt.date.today(), require_approval=False)
    if errors:
        raise ValueError(errors)
    tools = ROOT / "tools"
    pins = tomllib.loads((tools / "exception-scope.toml").read_text())
    for name in ("semgrep", "cyberseceval", "model-eval"):
        lock = tools / f"{name}-requirements.txt"
        expected = {vid: pins[vid] for vid, _ in osv.ignore_expiry.osv_entries(tools / f"osv-{name}.toml")}
        if not expected:
            continue
        cmd = [str(exe), "scan", "source", "--no-resolve", "--config", str(tools / "osv-scanner.toml"),
               "--format", "json", "--lockfile", str(lock)]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, timeout=180)
        if result.returncode != 1:
            raise ValueError(f"{name}: expected vulnerabilities, scanner returned {result.returncode}")
        compare(json.loads(result.stdout), lock, expected)
        print(f"{name}: {len(expected)} exact matches, independent approval still required")


if __name__ == "__main__":
    main()
