"""tests governance check G-14, the panel admission threshold (GLOSSARY.md; docs/adr/0014-panel-admission.md): it judges
the measurements the latest standing calibration report's front matter holds, and the config's reviewers and judges
for a shared host, and warns (MANUAL) on what it finds, never failing the run. Not pure: it reads the reports and the
config it is given, under tmp_path."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from governance_check import MANUAL, PASS, check_g14  # noqa: E402

from mara import panel_admission  # noqa: E402
from mara.panel_admission import Measurement  # noqa: E402
from mara.workspace import Workspace  # noqa: E402

TODAY = dt.date(2026, 12, 20)
FAMILIES = ("anthropic", "deepseek", "glm", "nemotron")
RATES = tuple(panel_admission.THRESHOLD.max_rate)
CLEAN = {fam: {rate: Measurement(0, 40) for rate in RATES} for fam in FAMILIES}


def _config(tmp_path: Path, d: str = "https://d.internal/v1", g: str = "https://g.internal/v1", judges=("a", "d", "n")) -> Path:
    models = [
        {"name": "a", "family": "anthropic", "provider": "anthropic", "model": "claude-opus-5", "data_residency": "vendor_api_zdr"},
        {"name": "d", "family": "deepseek", "provider": "openai_compatible", "model": "deepseek-v3.2", "base_url": d, "data_residency": "on_prem"},
        {"name": "g", "family": "glm", "provider": "openai_compatible", "model": "glm-5", "base_url": g, "data_residency": "on_prem"},
        {"name": "n", "family": "nemotron", "provider": "openai_compatible", "model": "nemotron-3", "base_url": "https://n.internal/v1",
         "data_residency": "on_prem"},
    ]
    path = tmp_path / "config" / "mara.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(yaml.safe_dump({"models": models, "roles": {"reviewers": ["a", "d", "g"], "skeptic": "n", "redteam": "d",
                                                                "judges": list(judges)}}), encoding="utf-8")
    return path


def _report(tmp_path: Path, date: str, measured, mode: str = "live", families=FAMILIES) -> None:
    docs = tmp_path / "docs"
    docs.mkdir(exist_ok=True)
    meta = {"report": "calibration", "date": date, "mode": mode, "families": list(families), "provider_modes": [mode], "labels": 3,
            "admission": panel_admission.to_record(measured)}
    (docs / f"calibration-{date}.md").write_text("---\n" + yaml.safe_dump(meta, sort_keys=False) + "---\n# x\n", encoding="utf-8")


def _g14(tmp_path: Path, config: Path):
    return check_g14(tmp_path, TODAY, config, Workspace(tmp_path))


def test_g14_passes_a_panel_every_rate_of_which_is_within_its_threshold_on_no_shared_host(tmp_path):
    _report(tmp_path, "2026-12-14", CLEAN)
    r = _g14(tmp_path, _config(tmp_path))
    assert (r.id, r.status) == ("G-14", PASS), r.evidence
    assert "`docs/calibration-2026-12-14.md`" in r.evidence


def test_g14_warns_of_a_breach_naming_the_family_the_rate_and_its_count(tmp_path):
    _report(tmp_path, "2026-12-14", {**CLEAN, "glm": {**CLEAN["glm"], "judge_refusal": Measurement(3, 22)}})
    r = _g14(tmp_path, _config(tmp_path))
    assert r.status == MANUAL
    assert "glm judge 拒答率 3/22（0.14）超標" in r.evidence


def test_g14_warns_of_an_insufficient_sample_and_of_a_rate_not_measured(tmp_path):
    _report(tmp_path, "2026-12-14", {**CLEAN, "deepseek": {**CLEAN["deepseek"], "redteam_refusal": Measurement(0, 19),
                                                           "unverified_quote": Measurement(5, None)}})
    r = _g14(tmp_path, _config(tmp_path))
    assert r.status == MANUAL
    assert "deepseek redteam 拒答率 0/19 樣本不足" in r.evidence and "deepseek 未驗證引用率 未量測" in r.evidence


def test_g14_warns_of_a_panel_family_the_report_did_not_measure(tmp_path):
    _report(tmp_path, "2026-12-14", {f: CLEAN[f] for f in FAMILIES if f != "nemotron"})
    r = _g14(tmp_path, _config(tmp_path))
    assert r.status == MANUAL and "nemotron 未量測（front matter 的 admission 沒有此家族）" in r.evidence


def test_g14_judges_the_latest_standing_report_not_an_older_one_or_a_mock_one(tmp_path):
    _report(tmp_path, "2026-12-01", {**CLEAN, "glm": {**CLEAN["glm"], "judge_refusal": Measurement(9, 22)}})
    _report(tmp_path, "2026-12-10", CLEAN)
    _report(tmp_path, "2026-12-14", {**CLEAN, "glm": {**CLEAN["glm"], "judge_refusal": Measurement(9, 22)}}, mode="mock")
    r = _g14(tmp_path, _config(tmp_path))
    assert r.status == PASS and "`docs/calibration-2026-12-10.md`" in r.evidence, r.evidence


@pytest.mark.parametrize("date", ["2026-08-01", "2026-12-21"], ids=["stale", "future"])
def test_g14_with_no_standing_report_warns_and_points_at_g9_never_failing(tmp_path, date):
    _report(tmp_path, date, CLEAN)
    r = _g14(tmp_path, _config(tmp_path))
    assert r.status == MANUAL and "沒有成立的 live 校準報告（見 G-9）" in r.evidence


def test_g14_warns_of_two_reviewers_on_one_host_with_or_without_a_report(tmp_path):
    config = _config(tmp_path, d="https://gw.internal/deepseek/v1", g="https://gw.internal:8443/glm/v1")
    r = _g14(tmp_path, config)
    assert r.status == MANUAL and "reviewer 共用 host gw.internal：d、g" in r.evidence
    _report(tmp_path, "2026-12-14", CLEAN)
    r = _g14(tmp_path, config)
    assert r.status == MANUAL and "reviewer 共用 host gw.internal：d、g" in r.evidence
    assert "沒有成立的 live 校準報告" not in r.evidence


def test_g14_warns_of_two_judges_on_one_host(tmp_path):
    _report(tmp_path, "2026-12-14", CLEAN)
    config = _config(tmp_path, d="https://gw.internal/deepseek/v1", g="https://gw.internal/glm/v1", judges=("a", "d", "g"))
    r = _g14(tmp_path, config)
    assert r.status == MANUAL and "judge 共用 host gw.internal：d、g" in r.evidence


def test_g14_is_never_a_failure(tmp_path):
    """A panel breaking every threshold, on one host, with an older report breaking them too: still a warning."""
    worst = {fam: {rate: Measurement(40, 40) for rate in RATES} for fam in FAMILIES}
    _report(tmp_path, "2026-12-14", worst)
    r = _g14(tmp_path, _config(tmp_path, d="https://gw.internal/v1", g="https://gw.internal/v1", judges=("a", "d", "g")))
    assert r.status == MANUAL


def test_g14_does_not_flag_a_reviewer_and_a_judge_on_one_host(tmp_path):
    _report(tmp_path, "2026-12-14", CLEAN)
    r = _g14(tmp_path, _config(tmp_path, g="https://n.internal/glm/v1"))  # g reviews, n judges: one host, two roles
    assert r.status == PASS, r.evidence
