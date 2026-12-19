"""Measure labelled reviewer coverage on the baseline and each single-family cold standby. Default: offline rehearsal."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]

import calibrate  # noqa: E402
import calibration_run  # noqa: E402
import review_gate  # noqa: E402

from mara import audit, govdocs  # noqa: E402
from mara.config import MaraConfig, load_config  # noqa: E402
from mara.pipeline import Pipeline  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def replacement(prod: MaraConfig, other: MaraConfig, family: str) -> str:
    """Only the selected family and its seats may change."""
    removed = [m for m in prod.models if m.family.value == family]
    added = [m for m in other.models if m.family.value not in govdocs.production_families(prod)]
    if len(removed) != 1 or len(added) != 1 or other.standby_for != family or added[0].provider == "mock":
        raise ValueError("expected one live family replacement")
    old, new = removed[0], added[0]
    expected = prod.model_dump()
    expected["models"] = [new.model_dump() if m == old else m.model_dump() for m in prod.models]
    expected["standby_for"] = family
    for key, value in expected["roles"].items():
        if isinstance(value, list):
            expected["roles"][key] = [new.name if v == old.name else v for v in value]
        elif value == old.name:
            expected["roles"][key] = new.name
    if expected != other.model_dump():
        raise ValueError("standby changed unaffected models, roles or policy")
    return new.family.value


def metrics(runs: list) -> dict:
    """Match raw reviewer findings to labels one to one, before human adjudication."""
    tp = fp = fn = 0
    for _, report, labels in runs:
        if not labels or audit.failed_calls(report) or not report["coverage"]["complete"] or report["coverage"]["omitted"]:
            raise ValueError("missing labels, coverage or provider replies")
        found, extra = calibrate._pair_labels(report["findings"], labels)
        tp += len(found)
        fp += len(extra)
        fn += len(labels) - len(found)
    if tp + fn == 0:
        raise ValueError("empty calibration")
    by_family, families = calibrate.family_metrics(runs)
    scores = {}
    for family in families:
        hits, extra_count, missed = [sum(row[k] for row in by_family[family].values()) for k in ("tp", "fp", "fn")]
        scores[family] = {"tp": hits, "fp": extra_count, "fn": missed,
                          "f1": 2 * hits / max(2 * hits + extra_count + missed, 1)}
    return {"families": scores, "tp": tp, "fp": fp, "fn": fn, "precision": tp / max(tp + fp, 1), "recall": tp / (tp + fn),
            "f1": 2 * tp / (2 * tp + fp + fn)}


def measure(directory: Path, live: bool) -> dict:
    if os.getenv("MARA_RESUME_DIR") is not None:
        raise ValueError("quality trials require fresh calls")
    ws = Workspace(ROOT)
    prod = load_config(directory / "mara.yaml", ws)
    panels = {"baseline": prod}
    for family in govdocs.production_families(prod):
        cfg = load_config(directory / "examples" / f"standby-for-{family}.yaml", ws)
        replacement(prod, cfg, family)
        panels[family] = cfg
    if len(panels) < 4 or any(m.provider == "mock" for m in prod.models):
        raise ValueError("need three live families")
    if live:
        errors = sorted({error for panel in panels.values() for error in calibration_run.live_inputs(panel)})
        if errors:
            raise ValueError(", ".join(errors))
    samples = sorted(p for p in (ROOT / "calib/samples").iterdir() if p.is_dir())
    labels = {p: json.loads((p / "labels.json").read_bytes())["labels"] for p in samples}
    revisions = {}
    results = {}
    with tempfile.TemporaryDirectory() as temp:
        empty = Path(temp) / "empty"
        empty.mkdir()
        for name, panel in panels.items():
            if not live:
                models = [m.model_copy(update={"provider": "mock", "model": "mock-" + m.family.value}) for m in panel.models]
                panel = panel.model_copy(update={"models": models})
            runs = []
            start = time.monotonic()
            for sample in samples:
                pipe = Pipeline(panel, out_dir=Path(temp) / name / sample.name, root=ROOT)
                report = pipe.run(sample, provider_mode="live" if live else "mock", calibration_sample=True,
                                  sarif_dir=None if live else empty)
                if live:
                    review_gate.verify_roster(report, panel)
                calls = audit.by_family(report.bias_audit)
                if any(calls[m.family.value]["reviewer_calls"] < len(panel.dimensions)
                       for m in panel.models if m.name in panel.roles.reviewers):
                    raise ValueError("missing reviewer calls")
                if not report.revision or revisions.setdefault(sample, report.revision) != report.revision:
                    raise ValueError("calibration sample changed")
                runs.append((sample.name, report.model_dump(mode="json"), labels[sample]))
            results[name] = {**metrics(runs), "seconds": time.monotonic() - start}
    return {"mode": "live" if live else "mock", "samples": len(samples), "panels": results,
            "regressions": [key for key, row in results.items() if row["f1"] < results["baseline"]["f1"]]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, default=ROOT / "config")
    parser.add_argument("--live", action="store_true", help="use billable providers and real tools for all panels")
    args = parser.parse_args()
    print(json.dumps(measure(args.config_dir, args.live), sort_keys=True, indent=2))
