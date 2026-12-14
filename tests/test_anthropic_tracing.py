"""tests that every Anthropic SDK client MARA builds has the SDK's OpenTelemetry tracing turned off (#637): with an
OpenTelemetry SDK and an exporter in the environment, a client left to its default would emit a span for each model
call, with its content when ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE is `content`, a way out of the host for what
MARA sends a model. The constructions are read through the SDK's client classes patched to record their keyword
arguments, as tests/test_credentials.py reads them; a real client is read for the option the SDK resolved, and its
request for the trace headers it carries.

Not pure: it sets environment variables through monkeypatch and patches the SDK's client classes."""

from __future__ import annotations

import types

import anthropic

from mara.config import ModelSpec
from mara.providers.anthropic_provider import AnthropicProvider
from mara.providers.bedrock_provider import BedrockProvider


def _spec(**kw) -> ModelSpec:
    base = dict(name="claude-reviewer", family="anthropic", provider="anthropic", model="claude-opus-5-5",
                data_residency="vendor_api_zdr")
    return ModelSpec(**{**base, **kw})


def _recording(seen: list[dict]):
    def client(**kw):
        seen.append(kw)
        return types.SimpleNamespace(api_key=kw.get("api_key"), auth_token=None, credentials=None if "api_key" in kw else "a profile")
    return client


def test_every_client_the_providers_build_is_given_open_telemetry_false(monkeypatch):
    seen: list[dict] = []
    monkeypatch.setattr(anthropic, "Anthropic", _recording(seen))
    monkeypatch.setattr(anthropic, "AnthropicBedrock", _recording(seen))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-key")
    AnthropicProvider(_spec())  # the key variable holds a key
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    AnthropicProvider(_spec())  # the credential-free client, which finds a profile itself
    BedrockProvider(_spec(provider="bedrock", model="global.anthropic.claude-opus-5-5", region="us-east-1"))
    assert [kw.get("open_telemetry") for kw in seen] == [False, False, False], seen


def test_a_client_handed_in_is_the_caller_s_and_is_left_as_it_is():
    given = types.SimpleNamespace(api_key="k", auth_token=None, credentials=None)
    assert AnthropicProvider(_spec(), client=given).client is given


def test_a_real_client_resolves_its_tracing_off_whatever_the_environment_says(monkeypatch):
    """The SDK reads the environment only for a client given no option, and false is an option: the content mode the
    environment asks for is not taken."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-key")
    monkeypatch.setenv("ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE", "content")
    for provider in (AnthropicProvider(_spec()),
                     BedrockProvider(_spec(provider="bedrock", model="global.anthropic.claude-opus-5-5", region="us-east-1"))):
        resolved = getattr(provider.client, "_open_telemetry", None)
        assert isinstance(resolved, dict), "the SDK no longer keeps its resolved option as _open_telemetry: read it anew"
        assert resolved["traces"]["enabled"] is False, f"{type(provider).__name__}: {resolved}"
        assert resolved["traces"]["content_mode"] == "metadata_only", f"{type(provider).__name__}: {resolved}"


def test_a_request_of_a_real_client_carries_no_trace_context_even_inside_an_active_span(monkeypatch):
    """A client left to the SDK's default puts the active span's `traceparent` on its request; one built with its
    tracing off starts no span and puts none. The request goes to a mock transport (httpx2, which the SDK uses)."""
    import httpx2
    from opentelemetry import trace
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

    headers: list[dict] = []

    def handler(request):
        headers.append(dict(request.headers))
        return httpx2.Response(200, json={"id": "m", "type": "message", "role": "assistant", "model": "m",
                                          "content": [{"type": "text", "text": "{}"}], "stop_reason": "end_turn",
                                          "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}})

    real = anthropic.Anthropic
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: real(**kw, http_client=httpx2.Client(transport=httpx2.MockTransport(handler))))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-key")
    monkeypatch.setenv("ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE", "content")
    client = AnthropicProvider(_spec()).client
    active = NonRecordingSpan(SpanContext(trace_id=0x1234, span_id=0x5678, is_remote=False, trace_flags=TraceFlags(1)))
    with trace.use_span(active):
        client.messages.create(model="m", max_tokens=1, messages=[{"role": "user", "content": "hi"}])
    assert len(headers) == 1
    assert not {"traceparent", "tracestate", "baggage"} & set(headers[0]), headers[0]
