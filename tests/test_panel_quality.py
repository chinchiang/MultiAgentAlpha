"""Only the configured substitute may take over every seat, with unchanged evidence and decision rules."""
from pathlib import Path

import pytest

from mara.config import load_config
from mara.workspace import Workspace
from scripts import panel_quality as quality

ROOT = Path(__file__).resolve().parents[1]


def test_standby_contract():
    prod = load_config(ROOT / "config/mara.yaml", Workspace(ROOT))
    standby = load_config(ROOT / "config/examples/standby-for-glm.yaml", Workspace(ROOT))
    assert quality.replacement(prod, standby, "glm") == "deepseek"
    with pytest.raises(ValueError, match="one live"):
        quality.replacement(prod, standby, "gemini")
    for update in ({"roles": prod.roles}, {"dimensions": prod.dimensions[:-1]},
                   {"gate": standby.gate.model_copy(update={"min_dimension_score": 0})}):
        with pytest.raises(ValueError, match="changed"):
            quality.replacement(prod, standby.model_copy(update=update), "glm")


def test_unavailable_evidence():
    report = {"coverage": {"complete": False, "omitted": {}}, "findings": []}
    with pytest.raises(ValueError, match="coverage"):
        quality.metrics([("test", report, [{"cwe": "CWE-1"}])])
    with pytest.raises(ValueError, match="empty"):
        quality.metrics([])


def test_offline_panel(monkeypatch):
    monkeypatch.delenv("MARA_RESUME_DIR", raising=False)
    experiment = quality.measure(ROOT / "config", False)
    assert experiment["mode"] == "mock" and experiment["samples"] == 5
    assert set(experiment["panels"]) == {"baseline", "anthropic", "gemini", "glm"}
    for name, trial in experiment["panels"].items():
        assert trial["tp"] + trial["fn"] == 51
        assert trial["f1"] == 2 * trial["tp"] / (2 * trial["tp"] + trial["fp"] + trial["fn"])
        assert ("deepseek" in trial["families"]) == (name != "baseline")
    monkeypatch.setenv("MARA_RESUME_DIR", "not-allowed")
    with pytest.raises(ValueError, match="fresh"):
        quality.measure(ROOT / "config", False)
