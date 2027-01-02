"""Production limits, recovery and governance at their public boundaries."""

import json
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from mara import ballot_round, mlbom
from mara.config import Deployment, LimitsConfig
from mara.pipeline import Pipeline
from mara.providers.base import RawReply
from mara.providers.budget import ExchangeBudget, Limited
from mara.providers.controls import Controls
from mara.recovery import recovery
from tests.fake_panel import Panel
from tests.test_exchange_limit import FIXTURE, ROOT, SARIF, _cfg, _Counting
from tests.test_ml_bom import _cfg_with, _signed_bom_in, _weights


def limited(directory=None, **options):
    budget = ExchangeBudget(10)
    budget.controls = Controls(budget, LimitsConfig(**options), directory, ["review"])
    return Limited(_Counting(_cfg(None).models[0]), budget)


def call(provider):
    return provider.complete(system="s", user="u", schema={}, role="reviewer")


def test_cost():
    with pytest.raises(ValueError, match="rates"):
        LimitsConfig(max_cost_microusd=5)
    p = limited(max_cost_microusd=550, input_microusd_per_token=2, output_microusd_per_token=3, output_tokens=10)
    call(p)
    with pytest.raises(RuntimeError):
        call(p)
    assert p.inner.calls == 1 and p.budget.controls.cost == 550
    assert p.budget.controls.reasons == {"cost": 1}


def test_settle():
    p = limited(max_total_tokens=270, output_tokens=10)

    def reply(**kwargs):
        assert kwargs["max_tokens"] == 10
        return RawReply("end", input_tokens=2, output_tokens=3)

    p.inner.complete = reply
    call(p)
    assert p.budget.controls.tokens == 5
    with pytest.raises(RuntimeError):
        call(p)
    assert p.budget.controls.reasons == {"tokens": 1}


def test_parallel():
    p = limited(max_parallel=1, max_exchanges_per_model=2)
    active = []

    def reply(**kwargs):
        active.append(1)
        time.sleep(0.01)
        assert len(active) == 1
        active.pop()
        return RawReply("end")

    p.inner.complete = reply
    with ThreadPoolExecutor(2) as pool:
        assert len(list(pool.map(call, [p, p]))) == 2
    with pytest.raises(RuntimeError):
        call(p)
    assert p.budget.controls.reasons == {"model": 1}


def test_breaker():
    p = limited(max_consecutive_errors=1, max_seconds=1)

    def fail(**kwargs):
        raise TimeoutError

    p.inner.complete = fail
    with pytest.raises(TimeoutError):
        call(p)
    with pytest.raises(RuntimeError):
        call(p)
    p.budget.controls.start -= 2
    with pytest.raises(RuntimeError):
        call(p)
    assert p.budget.used == 1 and p.budget.controls.reasons == {"circuit": 1, "deadline": 1}


def test_journal(tmp_path):
    p = limited(tmp_path)
    call(p)
    again = limited(tmp_path)
    call(again)
    assert again.budget.used == 1 and again.inner.calls == 0
    call(again)
    assert again.inner.calls == 1
    with pytest.raises(ValueError, match="identity"):
        Controls(ExchangeBudget(10), LimitsConfig(), tmp_path, ["other"])
    db = sqlite3.connect(tmp_path / "review.sqlite")
    db.execute("UPDATE journal SET data='{}' WHERE key!='usage'")
    db.commit()
    db.close()
    bad = limited(tmp_path)
    with pytest.raises(ValueError, match="checksum"):
        call(bad)
    with pytest.raises(ValueError, match="journal"):
        call(bad)


def test_crash(tmp_path):
    p = limited(tmp_path, max_exchanges_per_model=1)

    def crash(**kwargs):
        raise KeyboardInterrupt

    p.inner.complete = crash
    with pytest.raises(KeyboardInterrupt):
        call(p)
    again = limited(tmp_path, max_exchanges_per_model=1)
    with pytest.raises(RuntimeError):
        call(again)
    assert again.inner.calls == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX recovery")
def test_lock(tmp_path, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setenv("MARA_RECOVERY_DIR", str(tmp_path / "job"))
    with recovery(FIXTURE, out) as directory:
        with pytest.raises(BlockingIOError), recovery(FIXTURE, out):
            pytest.fail()
        (directory / "published").touch()
    with pytest.raises(ValueError, match="published"), recovery(FIXTURE, out):
        pytest.fail()
    with pytest.raises(ValueError, match="separate"), recovery(tmp_path, out):
        pytest.fail()


def test_resume(tmp_path, monkeypatch):
    def run():
        pipe = Pipeline(_cfg(53), mock_fixtures=str(ROOT / "fixtures" / "mock-responses"), out_dir=tmp_path / "out")
        pipe.checkpoint = tmp_path
        panel = Panel.seated_in(pipe)
        report = pipe.run(FIXTURE, sarif_dir=SARIF, provider_mode="mock")
        return report, panel

    def crash(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(ballot_round, "run", crash)
        with pytest.raises(KeyboardInterrupt):
            run()
    report, panel = run()
    assert report.execution["replayed"] == 34
    assert len(panel.exchanges) == 19
    assert sum(report.execution["models"].values()) == 53
    assert not report.execution["refused"]


def test_deployment(tmp_path, monkeypatch):
    weights = _weights(tmp_path)
    _signed_bom_in(tmp_path, weights)
    bom = tmp_path / "sbom" / "ml-bom.cdx.json"
    model = "example/model-7b"
    cfg = _cfg_with(tmp_path, bom, model, required=True, require_signature=True, bundle=str(bom) + ".sigstore.json")
    monkeypatch.setattr(mlbom, "verify_signature", lambda cfg, root: (True, "verified"))
    baseline = tmp_path / "approved.json"
    cfg.ml_bom.deployments[model] = Deployment(weights=str(weights), revision="abc", baseline=str(baseline))
    record = mlbom.deployment_record(cfg, tmp_path, model, "abc", weights)
    with pytest.raises(ValueError, match="drift"):
        mlbom.verify_deployments(cfg, tmp_path)
    baseline.write_text(json.dumps(record))
    assert mlbom.verify_deployments(cfg, tmp_path) == {model: record}
    cfg.ml_bom.deployments[model].revision = "other"
    with pytest.raises(ValueError, match="revision"):
        mlbom.verify_deployments(cfg, tmp_path)
    cfg.ml_bom.deployments[model].revision = "abc"
    (weights / "config.json").write_text("{}")
    with pytest.raises(ValueError, match="hash mismatch"):
        mlbom.verify_deployments(cfg, tmp_path)
    (weights / "link").symlink_to(baseline)
    with pytest.raises(ValueError, match="symlink"):
        mlbom.hash_dir(weights)


def test_history(tmp_path):
    import governance_check as gov

    snapshot = dict(checks={"G-7": gov.PASS}, config="a", deployments={})
    first = gov.retain(tmp_path, snapshot)
    second = gov.retain(tmp_path, dict(snapshot, checks={"G-7": gov.MANUAL}, config="b"))
    assert second["previous"] == first["sha256"] and second["regressions"] == ["G-7"] and second["changes"] == ["config"]
    second["config"] = "tampered"
    (tmp_path / "000000002.json").write_text(json.dumps(second))
    with pytest.raises(ValueError, match="corrupted"):
        gov.retain(tmp_path, snapshot)


def test_review_limit(tmp_path):
    cfg = _cfg(None)
    cfg.limits = LimitsConfig(max_total_tokens=0)
    pipe = Pipeline(cfg, out_dir=tmp_path / "out")
    panel = Panel.seated_in(pipe)
    report = pipe.run(FIXTURE, sarif_dir=SARIF, provider_mode="mock")
    assert not panel.exchanges and report.execution["refused"]["tokens"] > 0
    assert "exchange_limit_reached" in report.incomplete_reasons


def test_overrun(tmp_path):
    p = limited(tmp_path, max_total_tokens=270, output_tokens=10)
    p.inner.complete = lambda **kwargs: RawReply("end", input_tokens=300, output_tokens=10)
    with pytest.raises(RuntimeError):
        call(p)
    again = limited(tmp_path, max_total_tokens=270, output_tokens=10)
    with pytest.raises(RuntimeError):
        call(again)
    assert again.inner.calls == 0 and again.budget.controls.reasons == {"overrun": 1}


def test_governance():
    import governance_check as gov

    from mara.workspace import Workspace

    config = ROOT / "config" / "mara.mock.yaml"
    assert gov.operations(ROOT, config, Workspace(ROOT), [])["checks"] == {"budget": gov.FAIL, "deployment": gov.FAIL}


def test_generated_cost():
    import random

    rng = random.Random(1112)
    p = limited(input_microusd_per_token=3, output_microusd_per_token=11)
    for _ in range(3000):
        inputs, outputs = rng.randrange(1_000_000), rng.randrange(1_000_000)
        assert p.budget.controls.cost_of(inputs, outputs) == (inputs + outputs) * 3 + outputs * 8, (inputs, outputs)
