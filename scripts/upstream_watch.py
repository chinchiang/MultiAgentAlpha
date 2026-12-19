"""Read public release metadata and flag changes to the dependencies blocking exception removal."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from advisory_facts import fetch_json  # noqa: E402

BENCHMARK = "https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/CybersecurityBenchmarks/benchmark/"


def blockers(requirements: list[str], sources: dict[str, str]) -> list[str]:
    changed = []
    for name, pin in (("mcp", "==1.29.0"), ("wcmatch", "~=8.3")):
        specs = [s.lower().replace(" ", "") for s in requirements if re.match(name + r"\b", s, re.I)]
        if specs != [name + pin]:
            changed.append(name)
    for module, text in sources.items():
        if not re.search(r"^\s*(?:import\s+pkg_resources\b|from\s+pkg_resources\s+import\b)", text, re.M):
            changed.append(module)
    return changed


def main() -> None:
    versions = {}
    for name in ("semgrep", "mcp", "wcmatch", "setuptools"):
        info = fetch_json(f"https://pypi.org/pypi/{name}/json")["info"]
        versions[name] = info["version"]
        if name == "semgrep":
            requirements = info["requires_dist"]
    sources = {}
    for module in ("arvo_utils", "autopatching_benchmark"):
        sources[module] = subprocess.check_output(
            ["curl", "--fail", "--silent", "--show-error", "--max-filesize", "2000000", BENCHMARK + module + ".py"],
            text=True, timeout=35)
    print("PyPI", repr(versions))
    changes = blockers(requirements, sources)
    if changes:
        print("::warning::Re-evaluate exception locks and run unfiltered OSV for " + ", ".join(changes))
    else:
        print("Semgrep pins and both CyberSecEval pkg_resources imports remain unchanged")


if __name__ == "__main__":
    main()
