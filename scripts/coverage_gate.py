"""Check branch-aware coverage of all project Python modules, including unimported files."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"core": 97, "scripts": 85, "total": 90, "branches": 85}


def rates(data: dict, root: Path) -> dict[str, tuple[int, int]]:
    if data["meta"]["branch_coverage"] is not True:
        raise ValueError("branch coverage required")
    counts = {"core": [0, 0], "scripts": [0, 0], "branches": [0, 0]}
    for group, folder in (("core", "src/mara"), ("scripts", "scripts")):
        for path in sorted((root / folder).rglob("*.py")):
            name = path.relative_to(root).as_posix()
            stats = data["files"][name]["summary"]
            for key, covered, total in ((group, "covered_lines", "num_statements"), ("branches", "covered_branches", "num_branches")):
                a, b = stats[covered], stats[total]
                if type(a) is not int or type(b) is not int or not 0 <= a <= b:
                    raise ValueError(f"invalid coverage: {name}")
                counts[key][0] += a
                counts[key][1] += b
    counts["total"] = [x + y for x, y in zip(counts["core"], counts["scripts"], strict=True)]
    if any(not total for _, total in counts.values()):
        raise ValueError("empty coverage")
    return {key: (a, b) for key, (a, b) in counts.items()}


def assess(result: dict[str, tuple[int, int]], floors: dict[str, int]) -> int:
    failed = False
    for key, minimum in floors.items():
        a, b = result[key]
        print(f"{key}: {a}/{b} = {100 * a / b:.3f}% (minimum {minimum}%)")
        failed |= 100 * a < minimum * b
    return int(failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    print("Coverage.py statement and branch metrics")
    raise SystemExit(assess(rates(json.loads(parser.parse_args().report.read_bytes()), ROOT), TARGETS))
