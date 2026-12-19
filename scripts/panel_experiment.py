"""Offline paired evaluation. Synthetic data exercises the protocol without supplying release evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Literal

from pydantic import Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import panel_benchmark as bench  # noqa: E402


class Label(bench.Input):
    project: str = Field(min_length=1)
    language: str = Field(min_length=1)
    truth: bool
    evidence: str = Field(min_length=1)


class Experiment(bench.Input):
    source: Literal["observed", "synthetic"]
    labels: dict[str, Label] = Field(min_length=500)
    baseline: str = Field(min_length=1)
    candidate: str = Field(min_length=1)
    runs: dict[str, list[list[bench.Case]]]


def holdout(labels: dict[str, Label]) -> set[str]:
    """Reserve entire projects in each language, never use predictions or labels to select them."""
    projects: dict[str, str] = {}
    groups: dict[str, list[str]] = defaultdict(list)
    for key, row in labels.items():
        if not all(v.strip() and v.strip() == v for v in (key, row.project, row.language, row.evidence)):
            raise ValueError("invalid case metadata")
        if projects.setdefault(row.project, row.language) != row.language:
            raise ValueError("one primary language per project required")
    for project, language in projects.items():
        groups[language].append(project)
    if len(projects) < 20 or len(groups) < 5 or any(len(g) < 2 for g in groups.values()):
        raise ValueError("need 20 projects and five languages, each with two or more projects")
    reserved = set()
    for names in groups.values():
        names.sort(key=lambda name: hashlib.sha256(name.encode()).digest())
        reserved.update(names[:math.ceil(len(names) / 5)])
    ids = {key for key, row in labels.items() if row.project in reserved}
    if 5 * len(ids) < len(labels) or {labels[k].truth for k in ids} != {False, True}:
        raise ValueError("holdout needs at least 20% of cases and both labels")
    return ids


def summarize(cases: list[bench.Case], source: str) -> dict:
    report = bench.compare(bench.Study.model_validate({"source": source, "cases": cases}))
    negatives = sum(not c.truth for c in cases)
    for arm in report["arms"].values():
        arm["false_positive_rate"] = arm["fp"] / negatives
        arm["pending_negative"] = arm["abstained"] - arm["pending_positive"]
        arm["usd_per_tp"] = arm["total_usd"] / arm["tp"] if arm["tp"] and arm["total_usd"] is not None else None
    return report


def evaluate(exp: Experiment) -> dict:
    selected = holdout(exp.labels)
    versions = [exp.baseline, exp.candidate]
    if len(set(versions)) != 2 or set(exp.runs) != set(versions):
        raise ValueError("two different versions required")
    repeats = len(exp.runs[exp.baseline])
    if repeats < 3 or repeats != len(exp.runs[exp.candidate]):
        raise ValueError("need at least three paired runs")
    families = set(exp.runs[exp.baseline][0][0].models) if exp.runs[exp.baseline][0] else set()
    results: dict[str, list[dict]] = {}
    for version in versions:
        results[version] = []
        for cases in exp.runs[version]:
            by_id = {case.id: case for case in cases}
            if len(by_id) != len(cases) or by_id.keys() != exp.labels.keys():
                raise ValueError("duplicate or unmatched case IDs")
            for case in cases:
                if case.truth != exp.labels[case.id].truth or set(case.models) != families:
                    raise ValueError("label or roster drift")
                if case.measurements.keys() != bench.predictions(case).keys():
                    raise ValueError("incomplete cost or latency data")
            results[version].append(summarize([by_id[k] for k in sorted(selected)], exp.source))
    changes = {}
    warnings = []
    for name in results[exp.baseline][0]["arms"]:
        changes[name] = {}
        for metric in ("precision", "recall", "f1", "false_positive_rate", "coverage", "total_usd", "p95_ms", "usd_per_tp"):
            values = [[r["arms"][name][metric] for r in results[v]] for v in versions]
            if any(x is None for row in values for x in row):
                changes[name][metric] = None
                warnings.append(f"{name}/{metric}: undefined")
                continue
            before, after = map(statistics.fmean, values)
            changes[name][metric] = {"baseline": before, "candidate": after, "delta": after - before}
            if (after < before if metric in ("precision", "recall", "f1", "coverage") else after > before):
                warnings.append(f"{name}/{metric}: worse")
    return {"source": exp.source, "holdout": sorted(selected), "runs": results, "changes": changes, "warnings": warnings}


def example() -> Experiment:
    rng = random.Random(647)
    labels = {str(i): Label(project=f"project-{i // 20}", language=["Python", "Go", "Java", "C", "Ruby"][i // 100],
                            truth=i % 2 == 0, evidence=f"synthetic-{i}") for i in range(500)}
    runs: dict[str, list] = {"before": [], "after": []}
    for _ in range(3):
        for rows in runs.values():
            rows.append([])
        for key, label in labels.items():
            truth = label.truth
            models = {k: (truth if rng.random() < .8 else not truth) for k in "abc"}
            static = truth if rng.random() < .7 else not truth
            for version in runs:
                votes = dict(models)
                if version == "after" and int(key) % 4 == 0:
                    votes["a"] = votes["b"] = False
                n = sum(votes.values())
                case = bench.Case(id=key, truth=truth, static=static, models=votes,
                                  panel="accepted" if n == 3 else "negative" if n == 0 else "needs_human",
                                  adjudicated=truth if n in (1, 2) else None)
                for name in bench.predictions(case):
                    cost = .001 if name == "static" else .08 if name == "panel+human" else .04 if name == "panel" else .01
                    case.measurements[name] = bench.Measurement(usd=cost, milliseconds=cost * 10000)
                runs[version][-1].append(case)
    return Experiment(source="synthetic", labels=labels, baseline="before", candidate="after", runs=runs)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--example", action="store_true")
    inputs.add_argument("--input", type=Path)
    parser.add_argument("--check", action="store_true", help="require observed data and no regression warnings")
    args = parser.parse_args()
    if args.example:
        if args.check:
            parser.error("--check requires --input")
        print(example().model_dump_json())
        return 0
    raw = args.input.read_bytes()
    result = evaluate(Experiment.model_validate_json(raw))
    result["sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return int(args.check and (result["source"] != "observed" or bool(result["warnings"])))


if __name__ == "__main__":
    sys.exit(main())
