"""An OpenAI model on the panel (#739): its own family, reached through the OpenAI-compatible provider on a vendor API
the organisation's contract covers, and not a self-hosted model the ML-BOM accounts for. The config is
config/mara.yaml with one model added, loaded as the pipeline loads it (tests/SEAMS.md, "The OpenAI family")."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

from mara.config import load_config
from mara.mlbom import self_hosted_models
from mara.policy import evaluate_policies
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import governance_check  # noqa: E402

OPENAI = {"name": "openai-reviewer", "family": "openai", "provider": "openai_compatible", "model": "example-openai-model",
          "base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY", "data_residency": "vendor_api_zdr"}


def _config(tmp_path: Path, monkeypatch, family: str = "openai") -> Path:
    """config/mara.yaml with the OpenAI model, of `family`, a reviewer and a judge, and OpenAI's API host a contracted
    vendor host."""
    monkeypatch.setenv("OPENAI_API_KEY", "a key")
    raw = yaml.safe_load((ROOT / "config" / "mara.yaml").read_text(encoding="utf-8"))
    raw["models"].append({**OPENAI, "family": family})
    raw["roles"]["reviewers"].append(OPENAI["name"])
    raw["roles"]["judges"].append(OPENAI["name"])
    raw["vendor_api_hosts"] = [*raw.get("vendor_api_hosts", []), "api.openai.com"]
    path = tmp_path / "mara.yaml"
    path.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def test_an_openai_model_is_a_family_of_its_own_and_passes_the_policies_on_a_contracted_vendor_host(tmp_path, monkeypatch):
    workspace = Workspace(ROOT)
    cfg = load_config(_config(tmp_path, monkeypatch), workspace)
    results = {r.id: r for r in evaluate_policies(cfg, workspace)}
    assert results["P3"].passed and "reviewers span 4 families, judges 4" in results["P3"].reason, results["P3"].reason
    assert results["P5"].passed, results["P5"].reason
    assert {m.family.value for m in cfg.models} == {"anthropic", "gemini", "glm", "openai"}


def test_a_vendor_model_through_the_openai_compatible_provider_is_not_self_hosted_and_the_ml_bom_does_not_ask_for_it(
        tmp_path, monkeypatch):
    """Whatever its family: `other` here, so that the test reaches its assertions on a base without the OpenAI family."""
    workspace = Workspace(ROOT)
    cfg = load_config(_config(tmp_path, monkeypatch, family="other"), workspace)
    assert [m.name for m in self_hosted_models(cfg)] == ["glm-reviewer"]
    p7 = {r.id: r for r in evaluate_policies(cfg, workspace)}["P7"]
    assert "openai-reviewer" not in p7.reason and "glm-reviewer" in p7.reason, p7.reason
    g7 = governance_check.check_g7(ROOT, tmp_path / "mara.yaml", workspace=workspace)
    assert "openai-reviewer" not in g7.evidence and "example-openai-model" not in g7.evidence, g7.evidence
