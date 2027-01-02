"""Measure one registered review partition without modifying calibration evidence. See docs/review-quality.md."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import get_args

from pydantic import TypeAdapter, ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mara import decisions  # noqa: E402
from mara import review_quality as quality  # noqa: E402
from mara.schemas import ReviewReport  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--split", choices=get_args(quality.Split), required=True)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--baseline-runs", type=Path, help="compare the same samples with a prior review cohort")
    parser.add_argument("--min-projects", type=int, default=10)
    args = parser.parse_args()
    root = Workspace.from_env().root
    training = decisions.TrainingRequirement.from_config_file(args.config or root / "config/mara.yaml", root)
    try:
        cases = quality.read_partitions(root / "calib/partitions.json")
        from mara.safe_input import loads, read

        labels = TypeAdapter(list[quality.Label]).validate_python(loads(read(args.labels, 8 << 20)))
        if any(label.sample not in cases or cases[label.sample].split != args.split for label in labels):
            raise ValueError("unknown sample or wrong split")
        records = decisions.load(root / "calib/decisions")

        def load(folder):
            pairs = [(label, ReviewReport.model_validate(loads(read(folder / label.sample / "report.json", 64 << 20)))) for label in labels]
            return pairs, quality.measure(cases, args.split, pairs, records, training)

        pairs, result = load(args.runs)
        if args.baseline_runs:
            before, baseline = load(args.baseline_runs)
            if any(result[k] != baseline[k] for k in ("provider_mode", "review_scope", "exchange_version")):
                raise ValueError("incompatible comparison cohorts")
            result["baseline_config_hash"] = baseline["config_hash"]
            result["comparison"] = quality.compare(cases, pairs, before, args.min_projects)
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    except ValidationError:
        parser.error("invalid manifest, labels or review report schema")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
