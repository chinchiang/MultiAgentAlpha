import json
import sys

import pytest

from scripts import panel_benchmark as bench
from scripts import review_gate


def example():
    return bench.Study.model_validate_json((bench.ROOT / "calib/benchmark-example.json").read_bytes())


def test_compare_abstentions_and_measurements():
    report = bench.compare(example())
    assert report == bench.compare(example())
    arms = report["arms"]
    assert arms["panel"]["pending_positive"] == 1
    assert arms["panel"]["recall"] == .5
    assert arms["panel"]["coverage"] == .75
    assert arms["panel+human"]["recall"] == .75
    assert arms["panel"]["total_usd"] == .24 and arms["panel"]["p95_ms"] == 170
    assert arms["majority"]["fp"] == 1 and arms["majority"]["total_usd"] is None
    assert arms["union/a"]["tp"] == 3
    assert report["paired_errors"][0]["misses"]["phi"] == 1
    assert report["paired_errors"][0]["false_alarms"]["both_wrong"] == 1
    assert arms["panel"]["recall_95"][0] < .5 < arms["panel"]["recall_95"][1]
    assert bench.interval(0, 0) is None


def test_incomplete_study_does_not_impute_zero():
    study = example()
    study.cases[0].measurements.clear()
    assert bench.compare(study)["arms"]["panel"]["total_usd"] is None
    study.cases[1].models.pop("a")
    with pytest.raises(ValueError, match="rosters"):
        bench.compare(study)
    study = example()
    study.cases.append(study.cases[0])
    with pytest.raises(ValueError, match="duplicate"):
        bench.compare(study)


def test_offline_replay_requires_unchanged_publication(tmp_path, monkeypatch):
    out = tmp_path / "mock"
    monkeypatch.setattr(sys, "argv", ["gate", "fixture", "--out", str(out)])
    assert review_gate.main() == 0
    config = bench.ROOT / "config/mara.mock.yaml"
    data = bench.replay(out, config, "")
    assert data["source"] == "mock" and data["baseline"]["changed"] == 0
    assert len(data["variations"]) == 9
    (out / "report.json").write_text(json.dumps({}))
    with pytest.raises(ValueError, match="publication"):
        bench.replay(out, config, "")
