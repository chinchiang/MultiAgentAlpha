"""Compare paired labels offline or replay the jury of one published review."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import sys
from collections import Counter
from itertools import combinations
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.ballot_round import Ballots  # noqa: E402
from mara.config import load_config  # noqa: E402
from mara.report.publication import read_publication  # noqa: E402
from mara.schemas import ReviewReport  # noqa: E402
from mara.scoring import jury  # noqa: E402
from mara.scoring.outcome import OutcomePolicy  # noqa: E402
from mara.tools.sarif import ToolResult  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


class Input(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class Measurement(Input):
    usd: float = Field(ge=0)
    milliseconds: float = Field(ge=0)


class Case(Input):
    id: str = Field(min_length=1)
    truth: bool
    static: bool
    models: dict[str, bool]
    panel: Literal["accepted", "negative", "needs_human"]
    adjudicated: bool | None = None
    measurements: dict[str, Measurement] = Field(default_factory=dict)


class Study(Input):
    source: Literal["synthetic", "observed"]
    cases: list[Case] = Field(min_length=1)


def interval(k: int, n: int):
    """Wilson score interval, two-sided 95%."""
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    center = p + z * z / (2 * n)
    radius = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)
    return [max(0, (center - radius) / (1 + z * z / n)), min(1, (center + radius) / (1 + z * z / n))]


def predictions(case: Case):
    panel = {"accepted": True, "negative": False, "needs_human": None}[case.panel]
    values = {"static": case.static, "majority": 2 * sum(case.models.values()) > len(case.models),
              "panel": panel, "panel+human": case.adjudicated if case.adjudicated is not None else panel}
    for family, result in case.models.items():
        values[f"single/{family}"] = result
        values[f"union/{family}"] = result or case.static
    return values


def metrics(cases, decisions, arm):
    counts = Counter((case.truth, decision) for case, decision in zip(cases, decisions, strict=True))
    tp, fp = counts[True, True], counts[False, True]
    positives = sum(case.truth for case in cases)
    abstained = decisions.count(None)
    samples = [c.measurements[arm] for c in cases if arm in c.measurements]
    complete = len(samples) == len(cases)
    return {"tp": tp, "fp": fp, "tn": counts[False, False], "fn": counts[True, False], "abstained": abstained,
            "pending_positive": counts[True, None], "coverage": 1 - abstained / len(cases),
            "precision": tp / (tp + fp) if tp + fp else None, "precision_95": interval(tp, tp + fp),
            "recall": tp / positives if positives else None, "recall_95": interval(tp, positives),
            "f1": 2 * tp / (positives + tp + fp) if positives + tp + fp else None,
            "measured": len(samples), "total_usd": math.fsum(s.usd for s in samples) if complete else None,
            "p95_ms": sorted(s.milliseconds for s in samples)[math.ceil(.95 * len(samples)) - 1] if complete else None}


def dependence(cases, a, b, truth):
    """Phi of paired errors within a truth stratum, undefined for a constant error column."""
    table = Counter((c.models[a] != truth, c.models[b] != truth) for c in cases if c.truth == truth)
    x, y, z, w = table[True, True], table[True, False], table[False, True], table[False, False]
    scale = math.sqrt((x + y) * (z + w) * (x + z) * (y + w))
    return {"n": x + y + z + w, "both_wrong": x, "phi": (x * w - y * z) / scale if scale else None}


def paired_f1(cases, rows):
    """Fixed-seed paired percentile intervals for panel F1 minus each comparator."""
    rng = random.Random(20261219)
    arms = list(rows[0])
    totals = {arm: [] for arm in arms if arm != "panel"}
    truth = [case.truth for case in cases]
    # Resample the same case indices in every arm, including abstentions.
    for _ in range(1000):
        sample = rng.choices(range(len(rows)), k=len(rows))
        positives = sum(truth[i] for i in sample)
        scores = {}
        for arm in arms:
            predicted = [i for i in sample if rows[i][arm] is True]
            if positives + len(predicted):
                scores[arm] = 2 * sum(truth[i] for i in predicted) / (positives + len(predicted))
        for arm in totals:
            if "panel" in scores and arm in scores:
                totals[arm].append(scores["panel"] - scores[arm])
    return {arm: {"defined": len(deltas), "interval_95": [sorted(deltas)[24], sorted(deltas)[974]] if len(deltas) == 1000 else None}
            for arm, deltas in totals.items()}


def compare(study: Study):
    cases = study.cases
    families = sorted(cases[0].models)
    if len(families) < 3 or len(families) % 2 == 0 or any(not f.strip() for f in families):
        raise ValueError("an odd panel of at least three named families is required")
    if len({c.id for c in cases}) != len(cases) or any(sorted(c.models) != families for c in cases):
        raise ValueError("duplicate cases or different family rosters")
    rows = [predictions(c) for c in cases]
    if any(c.measurements.keys() - rows[0].keys() for c in cases):
        raise ValueError("unknown measurement arm")
    arms = {key: metrics(cases, [row[key] for row in rows], key) for key in rows[0]}
    pairs = [{"families": [a, b], "misses": dependence(cases, a, b, True), "false_alarms": dependence(cases, a, b, False)}
             for a, b in combinations(families, 2)]
    return {"source": study.source, "n": len(cases), "arms": arms, "paired_errors": pairs, "panel_minus_arm_f1": paired_f1(cases, rows)}


def replay(out: Path, config: Path, prefix: str):
    record = read_publication(out)
    if record is None:
        raise ValueError("missing or inconsistent publication")
    report = ReviewReport.model_validate_json((out / "report.json").read_bytes(), strict=True)
    cfg = load_config(config, Workspace.from_env())
    if report.config_hash != hashlib.sha256(cfg.model_dump_json().encode()).hexdigest() or read_publication(out) != record:
        raise ValueError("configuration or publication changed")
    if report.human_queue_tightening and report.human_queue_tightening.tightened:
        raise ValueError("only untightened panels supported")
    ballots = Ballots(report.skeptic_by_id(), frozenset(c.finding_id for c in report.consensus if c.skeptic_abstained),
                      report.redteam_by_id(), report.votes)
    tools = [ToolResult(**t) for t in report.tool_results]
    original = {c.finding_id: c.jury_outcome for c in report.consensus}
    if len(original) != len(report.consensus) or len(original) != len(report.findings) or set(original) != {f.id for f in report.findings}:
        raise ValueError("unpaired findings")

    def evaluate(candidate):
        policy = OutcomePolicy.from_config(candidate, alpha_threshold=candidate.gate.human_threshold_alpha, exclude_tier_c=False)
        result = jury.score(report.findings, ballots, tools, jury=jury.Jury.from_config(candidate), policy=policy,
                            tool_path_prefix=prefix, internet_exposed=candidate.gate.internet_exposed)
        return {"counts": dict(Counter(r.jury_outcome for r in result.rows)),
                "changed": sum(original[r.finding_id] != r.jury_outcome for r in result.rows)}

    baseline = evaluate(cfg)
    if baseline["changed"]:
        raise ValueError("baseline replay diverged")
    variations = {}
    for field, values in (("accept_threshold", (.55, .6, .65)), ("human_threshold_alpha", (.3, .4, .5)),
                          ("self_judge_discount", (.25, .5, 1.0))):
        for value in values:
            candidate = cfg.model_copy(deep=True)
            setattr(candidate.gate, field, value)
            variations[f"{field}={value}"] = evaluate(candidate)
    return {"source": report.provider_mode, "publication": record.id, "baseline": baseline, "variations": variations}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--cases", type=Path)
    source.add_argument("--publication", type=Path)
    ap.add_argument("--config", type=Path)
    ap.add_argument("--prefix", default="")
    args = ap.parse_args()
    if args.cases:
        data = args.cases.read_bytes()
        result = compare(Study.model_validate_json(data))
        result["input_sha256"] = hashlib.sha256(data).hexdigest()
    else:
        if not args.config:
            ap.error("--publication requires --config")
        result = replay(args.publication, args.config, args.prefix)
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
