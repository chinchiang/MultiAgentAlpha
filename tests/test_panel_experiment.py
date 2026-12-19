"""Independent project splits and paired measurements for version comparisons."""
import json
import sys

import pytest

from scripts import panel_experiment as experiment


@pytest.fixture(scope="module")
def study():
    return experiment.example()


def test_holdout_is_stable_disjoint_and_large_enough(study):
    ids = experiment.holdout(study.labels)
    assert len(ids) == 100 and ids == experiment.holdout(dict(reversed(study.labels.items())))
    projects = {study.labels[k].project for k in ids}
    assert len(projects) == 5 and not projects.intersection(v.project for k, v in study.labels.items() if k not in ids)
    assert len({study.labels[k].language for k in ids}) == 5
    with pytest.raises(ValueError, match="projects"):
        experiment.holdout({k: v for k, v in study.labels.items() if v.project in projects})
    with pytest.raises(ValueError, match="both labels"):
        experiment.holdout({k: v.model_copy(update={"truth": True}) for k, v in study.labels.items()})


def test_rejects_missing_measurements_label_drift_and_unpaired_trials(study):
    data = study.model_copy(deep=True)
    case = data.runs["before"][0][0]
    case.truth = not case.truth
    with pytest.raises(ValueError, match="drift"):
        experiment.evaluate(data)
    case.truth = not case.truth
    case.measurements.clear()
    with pytest.raises(ValueError, match="incomplete"):
        experiment.evaluate(data)
    data.runs["before"][0].pop()
    with pytest.raises(ValueError, match="unmatched"):
        experiment.evaluate(data)
    data.runs["after"].pop()
    with pytest.raises(ValueError, match="paired"):
        experiment.evaluate(data)
    data.candidate = data.baseline
    with pytest.raises(ValueError, match="different"):
        experiment.evaluate(data)


def test_regression_detected_and_cost_measured_on_holdout_only(study):
    report = experiment.evaluate(study)
    assert report["source"] == "synthetic" and len(report["changes"]) == 10
    assert "panel/f1: worse" in report["warnings"]
    assert report["changes"]["panel"]["f1"]["delta"] < -.2
    assert report["changes"]["static"]["f1"]["delta"] == 0
    assert report["changes"]["single/c"]["f1"]["delta"] == 0
    assert report["changes"]["panel"]["total_usd"]["baseline"] == 4
    for run in report["runs"]["before"]:
        panel = run["arms"]["panel"]
        assert panel["false_positive_rate"] == panel["fp"] / 50
        assert panel["usd_per_tp"] == 4 / panel["tp"]
        assert panel["abstained"] == panel["pending_positive"] + panel["pending_negative"]


def test_synthetic_examples_never_satisfy_check(study, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["compare", "--example", "--check"])
    with pytest.raises(SystemExit):
        experiment.main()
    path = tmp_path / "input.json"
    path.write_text(study.model_dump_json())
    monkeypatch.setattr(sys, "argv", ["compare", "--input", str(path), "--check"])
    monkeypatch.setattr(experiment, "evaluate", lambda exp: {"source": exp.source, "warnings": []})
    assert experiment.main() == 1
    assert len(json.loads(capsys.readouterr().out)["sha256"]) == 64
