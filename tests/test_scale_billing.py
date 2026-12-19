"""Synthetic statements exercise offline reconciliation. Nothing here is a vendor bill or live measurement."""
import hashlib
from pathlib import Path

import pytest
from pydantic import ValidationError

from mara.config import load_config
from mara.report.publication import REQUIRED_REPORT_FILES, publish
from mara.workspace import Workspace
from scripts import scale_billing as billing

ROOT = Path(__file__).resolve().parents[1]


def statement(**overrides):
    data = dict(currency="USD", publication="test", report_sha256="a" * 64, source_sha256="b" * 64, total_usd="0.61",
                charges=[dict(reference="a", model="one", category="review", requests=20, usd="0.10"),
                         dict(reference="b", model="two", category="review", requests=10, usd="0.20"),
                         dict(reference="c", model="two", category="discarded", requests=5, usd="0.30"),
                         dict(reference="d", model="one", category="transport_retry", requests=1, usd="0.01")])
    return billing.Statement.model_validate({**data, **overrides})


def test_charge_totals():
    calls = {"one": 20, "two": 10}
    result = billing.reconcile(statement(), calls)
    assert result["actual_usd"] == "0.61"
    assert result["requests"] == {"review": 30, "discarded": 5, "transport_retry": 1}
    with pytest.raises(ValueError, match="total"):
        billing.reconcile(statement(total_usd="0.6"), calls)
    with pytest.raises(ValueError, match="audited"):
        billing.reconcile(statement(), {"one": 21, "two": 9})
    bill = statement()
    bill.charges[-1].reference = "a"
    with pytest.raises(ValueError, match="duplicate"):
        billing.reconcile(bill, calls)
    for value in ("-1", "NaN", "1e3", 0.3, None):
        with pytest.raises(ValidationError):
            statement(total_usd=value)


def test_publication_binding(mock_report, tmp_path):
    cfg = load_config(ROOT / "config/mara.yaml", Workspace(ROOT))
    report = mock_report[1].model_copy(deep=True)
    with pytest.raises(ValueError, match="live"):
        billing.expected(report, cfg)
    report.provider_mode = "live"
    report.config_hash = hashlib.sha256(cfg.model_dump_json().encode()).hexdigest()
    report.provider_manifest = [dict(name=m.name, family=m.family.value, type=m.provider, model=m.model,
                                     served_models=[m.model], error_codes={}) for m in cfg.models]
    with pytest.raises(ValueError, match="million"):
        billing.expected(report, cfg)
    report.coverage.update(complete=True, omitted={}, included=[f"entry{i}.py" for i in range(1000)], content_hash=billing.CORPUS)
    counts = {"context_calls": 84, "context_calls[anthropic]": 84, "judge_retries": 1, "judge_retries[glm]": 1,
              "reviewer_calls": 2772, "restored_exchanges": 1470}
    for m in cfg.models:
        counts[f"reviewer_calls[{m.family.value}]"] = 924
    report.bias_audit = counts
    calls = billing.expected(report, cfg)
    assert sum(calls.values()) == 2857
    stage, out = tmp_path / "stage", tmp_path / "out"
    stage.mkdir()
    out.mkdir()
    raw = report.model_dump_json().encode()
    for name in REQUIRED_REPORT_FILES:
        (stage / name).write_bytes(raw if name == "report.json" else b"sample")
    publish(stage, out, publication_id="test")
    source = tmp_path / "statement"
    source.write_bytes(b"test only")
    charges = [dict(reference=m, model=m, category="review", requests=c, usd="0.10") for m, c in calls.items()]
    bill = statement(charges=charges, total_usd="0.30", report_sha256=hashlib.sha256(raw).hexdigest(),
                     source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
    assert billing.check(out, cfg, bill, source)["actual_usd"] == "0.30"
    source.write_bytes(b"changed")
    with pytest.raises(ValueError, match="source"):
        billing.check(out, cfg, bill, source)
    (out / "report.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="publication"):
        billing.check(out, cfg, bill, source)
