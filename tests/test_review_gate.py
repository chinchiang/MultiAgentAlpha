"""The fixture and production gates have separate success conditions."""
import sys

import pytest

from mara.config import load_config
from mara.schemas import MlBomEntry
from scripts import calibration_run
from scripts import review_gate as gate


def live():
    return load_config(gate.ROOT / "config/mara.yaml", gate.Workspace(gate.ROOT))


def test_fixture_is_bound_to_one_publication(tmp_path, monkeypatch):
    out = tmp_path / "review"
    monkeypatch.setattr(sys, "argv", ["review_gate", "fixture", "--out", str(out)])
    assert gate.main() == 0
    assert gate.main() == 1
    inv = gate.ReviewInvocation(gate.ROOT / "fixtures/vuln-sample", None, gate.ProviderMode.mock, out, publication_id="stale")
    with pytest.raises(ValueError, match="stale"):
        gate.published(inv, live())


def test_production_refuses_mock_or_unapproved_rollout(mock_report):
    _, report = mock_report
    assert gate.decide(report, 0, live(), None) == 0
    assert gate.decide(report, 3, live(), "head") == 3
    with pytest.raises(ValueError):
        gate.decide(report, 0, live(), "head")
    assert "blocking rollout" in gate.baseline(live())


def clean_review(mock_report):
    cfg = live()
    cfg.rollout.phase = "blocking"
    cfg.ml_bom.required = cfg.ml_bom.require_signature = True
    report = mock_report[1].model_copy(deep=True)
    report.rollout_phase = "blocking"
    report.provider_mode = "live"
    report.coverage.update(commit="head", complete=True, omitted={}, revision=report.revision)
    report.review_status = "complete"
    report.gate_passed = True
    report.overall_score = 100
    for field in ("gate_reasons", "incomplete_reasons", "human_queue", "findings", "consensus", "tool_results", "votes", "redteam", "skeptic"):
        setattr(report, field, [])
    report.dimensions = [gate.score_dimension(d, [], {}, bool(gate.required_tools([d]))) for d in cfg.dimensions]
    report.tool_health = [dict(tool=name, ran=True, note="pinned 1") for name in gate.required_tools(cfg.dimensions)]
    report.ml_bom_signature = "verified"
    report.ml_bom = {m.name: MlBomEntry(model_id=m.model, status="complete") for m in gate.mlbom.self_hosted_models(cfg)}
    report.provider_manifest = [dict(name=m.name, type=m.provider, family=m.family.value, model=m.model, error_codes={}) for m in cfg.models]
    report.bias_audit = dict.fromkeys(gate.audit.INCOMPLETE_COUNTERS, 0)
    report.bias_audit.update(context_calls=1, reviewer_calls=len(cfg.dimensions) * len(cfg.roles.reviewers))
    for m in cfg.models:
        report.bias_audit[f"reviewer_calls[{m.family.value}]"] = len(cfg.dimensions)
    return cfg, report


def test_release_recomputes_evidence(mock_report):
    cfg, report = clean_review(mock_report)
    assert gate.decide(report, 0, cfg, "head") == 0
    for field, value in [("overall_score", 99), ("tool_health", []), ("ml_bom_signature", None), ("provider_manifest", []),
                         ("review_scope", "incremental"), ("gate_passed", False), ("bias_audit", {}), ("dimensions", [])]:
        with pytest.raises(ValueError):
            gate.decide(report.model_copy(update={field: value}), 0, cfg, "head")
    with pytest.raises(ValueError):
        gate.decide(report, 0, cfg, "other")
    for counter in gate.audit.INCOMPLETE_COUNTERS:
        with pytest.raises(ValueError):
            gate.verify_panel(report.model_copy(update={"bias_audit": {**report.bias_audit, counter: 1}}), cfg)


def test_live_calibration_refuses_placeholders_and_stale_evidence(monkeypatch, tmp_path):
    cfg = live()
    monkeypatch.setattr(calibration_run.os, "environ", {})
    errors = calibration_run.live_inputs(cfg)
    assert any("placeholder" in error for error in errors)
    assert any("missing" in error for error in errors)
    with pytest.raises(ValueError, match="unexpected"):
        calibration_run.live_reports([tmp_path / "seed"], tmp_path, cfg, {"seed": "fresh"})


def test_calibration_preserves_refusals_but_refuses_missing_providers(mock_report, tmp_path, monkeypatch):
    import review_gate

    cfg, report = clean_review(mock_report)
    report.bias_audit["reviewer_refusals"] = 1
    out = tmp_path / "out"
    (out / "seed").mkdir(parents=True)
    (out / "seed/report.json").write_text("{}")
    monkeypatch.setattr(review_gate, "published", lambda inv, cfg: report)
    calibration_run.live_reports([tmp_path / "seed"], out, cfg, {"seed": "current"})
    report.provider_manifest.pop()
    with pytest.raises(ValueError, match="manifest"):
        calibration_run.live_reports([tmp_path / "seed"], out, cfg, {"seed": "current"})


def test_preflight_stops_before_verification_on_missing_approval(mock_report, tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace

    cfg, _ = clean_review(mock_report)
    workspace = gate.Workspace(tmp_path)
    config = tmp_path / "config.yaml"
    (tmp_path / "sbom").mkdir()
    baseline = tmp_path / "sbom/tools.cdx.json"
    baseline.write_text(json.dumps({"components": []}))
    monkeypatch.setattr(gate.supply_bom, "inventory", lambda root: {"components": []})
    monkeypatch.setattr(gate, "rollout_status", lambda *args: SimpleNamespace(problems=[]))
    monkeypatch.delenv("MARA_SEMGREP_CONFIG", raising=False)
    monkeypatch.delenv("MARA_APPROVAL_REGISTRY", raising=False)
    rows = [gate.governance.CheckResult(f"G-{i}", gate.governance.PASS, "ok") for i in range(1, 14)]
    rows.append(gate.governance.CheckResult("G-14", gate.governance.MANUAL, "warning"))
    monkeypatch.setattr(gate.governance, "run_all", lambda *args: rows)
    monkeypatch.setattr(gate.ignore_expiry, "review", lambda *args, require_approval: [] if require_approval else ["missing"])
    verified = []
    monkeypatch.setattr(gate.ml_bom, "check_verifier", verified.append)
    monkeypatch.setattr(gate.mlbom, "verify_signature", lambda *args: (False, "bad signature"))
    with pytest.raises(ValueError, match="external approval registry missing"):
        gate.preflight(cfg, workspace, config)
    monkeypatch.setattr(gate, "release_evidence", lambda *args: [])
    with monkeypatch.context() as patch, pytest.raises(ValueError, match="rule override"):
        patch.setenv("MARA_SEMGREP_CONFIG", "custom")
        gate.preflight(cfg, workspace, config)
    rows.append(gate.governance.CheckResult("G-5", gate.governance.MANUAL, "missing"))
    with pytest.raises(ValueError, match="G-5"):
        gate.preflight(cfg, workspace, config)
    rows.pop()
    assert not verified
    with pytest.raises(ValueError, match="bad signature"):
        gate.preflight(cfg, workspace, config)
    assert verified == [workspace]
    monkeypatch.setattr(gate.mlbom, "verify_signature", lambda *args: (True, ""))
    gate.preflight(cfg, workspace, config)
    baseline.write_text("{}")
    with pytest.raises(ValueError, match="inventory drift"):
        gate.preflight(cfg, workspace, config)


@pytest.mark.parametrize("stop", ["approval", "signature", "policy", "recheck", None])
def test_preflight_only_never_runs_review(tmp_path, monkeypatch, capsys, stop):
    import json

    out = tmp_path / "out"
    (tmp_path / "target").mkdir()
    commit = "a" * 40
    monkeypatch.setattr(sys, "argv", ["review_gate", "preflight", "--config", str(gate.ROOT / "config/mara.yaml"),
                                     "--target", str(tmp_path / "target"), "--commit", commit, "--out", str(out)])
    monkeypatch.setenv("MARA_HOME", str(gate.ROOT))
    monkeypatch.setenv("MARA_APPROVAL_REGISTRY", str(tmp_path / "registry"))
    monkeypatch.setattr(gate, "repo_prefix", lambda path: "")
    calls = []

    def check(step):
        calls.append(step)
        if stop == step:
            raise ValueError("blocked")

    monkeypatch.setattr(gate, "check_increment_tree", lambda target, head: check("tree"))
    monkeypatch.setattr(gate.approval, "current", lambda *args: check("recheck" if "approval" in calls else "approval"))
    monkeypatch.setattr(gate.supply_signature, "verify", lambda *args: check("signature"))
    monkeypatch.setattr(gate, "preflight", lambda *args: check("policy"))
    monkeypatch.setattr(gate.process_group, "run_child", lambda *a, **kw: pytest.fail("unexpected model invocation"))
    assert gate.main() == (1 if stop else 0)
    assert not out.exists()
    result = capsys.readouterr()
    if stop:
        assert calls[-1] == stop and "blocked" in result.err and not result.out
    else:
        assert calls == ["tree", "approval", "signature", "policy", "tree", "recheck"]
        assert json.loads(result.out) == {"commit": commit, "preflight": "passed", "reviewed": False, "promoted": False}


def test_production_consumes_before_child_and_seals_after_success(tmp_path, monkeypatch):
    from types import SimpleNamespace

    target, out = tmp_path / "repo", tmp_path / "review"
    target.mkdir()
    monkeypatch.setattr(sys, "argv", ["review_gate", "production", "--config", str(gate.ROOT / "config/mara.yaml"),
                                     "--target", str(target), "--commit", "a" * 40, "--out", str(out)])
    monkeypatch.setenv("MARA_HOME", str(gate.ROOT))
    monkeypatch.setenv("MARA_APPROVAL_REGISTRY", str(tmp_path / "registry"))
    monkeypatch.setattr(gate, "repo_prefix", lambda path: "")
    monkeypatch.setattr(gate, "check_increment_tree", lambda target, head: None)
    monkeypatch.setattr(gate.approval, "current", lambda *args: None)
    monkeypatch.setattr(gate.supply_signature, "verify", lambda *args: None)
    monkeypatch.setattr(gate, "preflight", lambda *args: None)
    calls = []

    def child(*args, **kwargs):
        calls.append("review")
        (out / "report.json").write_bytes(b"{}")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(gate.process_group, "run_child", child)
    monkeypatch.setattr(gate, "published", lambda *args: None)
    monkeypatch.setattr(gate, "decide", lambda *args: 0)
    monkeypatch.setattr(gate.release_ledger, "claim", lambda pub: calls.append(("claim", pub)))
    monkeypatch.setattr(gate.release_ledger, "seal", lambda folder, pub, digest: calls.append(("seal", pub, digest)))
    assert gate.main() == 0
    assert calls == [("claim", calls[0][1]), "review", ("seal", calls[0][1], gate.mlbom.sha256_file(out / "report.json"))]
