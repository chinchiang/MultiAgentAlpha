"""scripts/live_smoke.py's quick_provider: the provider an Endpoint check (GLOSSARY.md) calls, waiting at most the
seconds it is given in each phase of a call but connecting, which the openai_compatible and Gemini adapters keep at
their CONNECT_TIMEOUT (10 s), and tried once, whatever the model's provider; the provider a review builds from the same
spec keeps its own timeout and attempts, and the spec is not edited. Calls no endpoint."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mara.config import ModelSpec
from mara.providers import make_provider

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_smoke  # noqa: E402


def test_the_endpoint_check_of_an_openai_compatible_model_waits_30_s_once_and_its_review_keeps_the_spec_s():
    """The spec sets 1200 s and 5 attempts: the check waits 30 s in each phase but connecting (10 s, #704), once."""
    spec = ModelSpec(name="glm-reviewer", family="glm", provider="openai_compatible", model="glm-5", base_url="https://gw.example:8443/v1",
                     data_residency="on_prem", timeout_seconds=1200, max_attempts=5)
    before = spec.model_dump()
    check = live_smoke.quick_provider(spec, 30.0)
    t = check.client.timeout
    assert (t.connect, t.read, t.write, t.pool, check.max_attempts) == (10.0, 30.0, 30.0, 30.0, 1)
    review = make_provider(spec)
    t = review.client.timeout
    assert (t.connect, t.read, t.write, t.pool, review.max_attempts) == (10.0, 1200.0, 1200.0, 1200.0, 5)
    assert spec.model_dump() == before, "the config's spec is not edited"


def test_the_endpoint_check_of_a_gemini_model_waits_30_s_once_and_its_review_keeps_the_adapter_s(monkeypatch):
    from mara.providers.gemini_provider import MAX_ATTEMPTS

    monkeypatch.setenv("GEMINI_TEST_KEY", "AIza-test-key")
    spec = ModelSpec(name="gemini-reviewer", family="gemini", provider="gemini", model="gemini-test-pro", api_key_env="GEMINI_TEST_KEY",
                     retention_approval_ref="TEST-1", data_residency="vendor_api_retained")
    before = spec.model_dump()
    check = live_smoke.quick_provider(spec, 30.0)
    t = check.client.timeout
    assert (t.connect, t.read, t.write, t.pool, check.max_attempts) == (10.0, 30.0, 30.0, 30.0, 1)
    review = make_provider(spec)
    t = review.client.timeout
    assert (t.connect, t.read, t.write, t.pool, review.max_attempts) == (10.0, 600.0, 600.0, 600.0, MAX_ATTEMPTS)
    assert spec.model_dump() == before, "the config's spec is not edited"


def _anthropic_sdk_spec(provider: str) -> ModelSpec:
    if provider == "bedrock":
        return ModelSpec(name="claude-reviewer", family="anthropic", provider="bedrock", model="global.anthropic.claude-opus-5-5",
                         region="ap-southeast-1", data_residency="vendor_api_zdr")
    return ModelSpec(name="claude-reviewer", family="anthropic", provider="anthropic", model="claude-opus-5-5",
                     api_key_env="ANTHROPIC_TEST_KEY", data_residency="vendor_api_30d")


@pytest.mark.parametrize("provider", ["bedrock", "anthropic"])
def test_the_endpoint_check_of_a_model_on_the_anthropic_sdk_waits_30_s_once_and_its_review_keeps_the_sdk_s(monkeypatch, provider):
    """The SDK's default client waits 5 s to connect and 600 s in each other phase, and retries twice (anthropic 1.17.0)."""
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "sk-ant-test-key")
    spec = _anthropic_sdk_spec(provider)
    before = spec.model_dump()
    check = live_smoke.quick_provider(spec, 30.0)
    assert (check.client.timeout, check.client.max_retries) == (30.0, 0)
    review = make_provider(spec)
    t = review.client.timeout
    assert (t.connect, t.read, t.write, t.pool, review.client.max_retries) == (5.0, 600.0, 600.0, 600.0, 2)
    assert spec.model_dump() == before, "the config's spec is not edited"


def test_smoke_given_seconds_calls_the_provider_quick_provider_builds_and_without_them_the_review_s(monkeypatch):
    from mara.providers.base import STOP_END, RawReply

    built = []

    class Fake:
        def complete(self, **kw):
            return RawReply(STOP_END, answer_text='{"answer": 5, "note": "ok"}')

    monkeypatch.setattr(live_smoke, "quick_provider", lambda spec, seconds: built.append(("quick", seconds)) or Fake())
    monkeypatch.setattr(live_smoke, "make_provider", lambda spec: built.append(("review", None)) or Fake())
    spec = _anthropic_sdk_spec("bedrock")
    assert live_smoke.smoke(spec, seconds=30.0)[0] and live_smoke.smoke(spec)[0]
    assert built == [("quick", 30.0), ("review", None)]
