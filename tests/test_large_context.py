"""Repository limits apply across batches, including the review pipeline."""
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from mara.config import LimitsConfig, load_config
from mara.context.repo_map import build_context
from mara.pipeline import Pipeline
from mara.workspace import Workspace
from scripts import review_plan

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config/mara.mock.yaml"


@pytest.mark.parametrize("value", [True, "42", 0, -1, 64000001])
def test_invalid_capacity(tmp_path, value):
    with pytest.raises(ValidationError):
        LimitsConfig(max_repository_chars=value)
    with pytest.raises(ValueError):
        build_context(tmp_path, max_repository_chars=value)


def test_pipeline_budget(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_bytes(b"x=1\n")
    (target / "b.py").write_bytes(b"y=2\n")
    cfg = load_config(CONFIG, Workspace(ROOT))
    cfg.limits = LimitsConfig(max_repository_chars=4, max_exchanges=0)
    pipe = Pipeline(cfg, mock_fixtures=str(ROOT / "fixtures/mock-responses"), out_dir=tmp_path / "out")
    ctx = pipe._bundle(target, None)
    assert ctx.omitted == {"b.py": "repository_size_limit"}
    plan = review_plan.estimate(target, cfg)
    assert plan["characters"] == 4 and plan["omitted"] == 1 and not plan["complete"]
    assert plan["initial_exchanges"] > 0 and not plan["within_exchange_limit"]
    cfg.limits = LimitsConfig(max_repository_chars=8, max_exchanges=plan["initial_exchanges"])
    assert review_plan.estimate(target, cfg)["within_exchange_limit"]


def test_plan_exit(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["review_plan", "--target", str(tmp_path), "--config", str(CONFIG)])
    assert review_plan.main() == 2
    (tmp_path / "hidden.py").write_bytes(b"private_value=123\n")
    assert review_plan.main() == 0
    output = capsys.readouterr().out
    assert "hidden" not in output and "private_value" not in output
