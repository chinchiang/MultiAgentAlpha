"""The two live providers against fake endpoints: truncation, invalid JSON, HTTP and transport errors.

No network. The OpenAI-compatible provider takes an httpx.Client on a MockTransport; the Anthropic
provider's SDK stream is replaced by a stub that returns a final message shaped like the SDK's.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from mara import exchange
from mara.agents import base as agent_base
from mara.config import ModelSpec
from mara.providers.anthropic_provider import AnthropicProvider
from mara.providers.openai_compatible import OpenAICompatibleProvider

SCHEMA = {"type": "object", "properties": {"findings": {"type": "array"}}, "required": ["findings"]}
GOOD = {"findings": [{"title": "x"}]}
TRUNCATED_TEXT = json.dumps(GOOD)[:-6]  # cut inside the object: never parses


def _spec(**kw) -> ModelSpec:
    d = {"name": "deepseek-reviewer", "family": "deepseek", "provider": "openai_compatible", "model": "deepseek-v3.2",
         "base_url": "https://vllm.internal:8000/v1", "data_residency": "on_prem"}
    d.update(kw)
    return ModelSpec(**d)


def _oai(handler, sleeps: list | None = None) -> OpenAICompatibleProvider:
    spec = _spec()
    sleeps = [] if sleeps is None else sleeps
    return OpenAICompatibleProvider(spec, client=httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(handler)),
                                    sleep=sleeps.append)  # never really sleeps; the delays are asserted instead


def _chat(content, finish_reason="stop", usage=None):
    body = {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": finish_reason}],
            "usage": usage or {"prompt_tokens": 11, "completion_tokens": 7}}
    return httpx.Response(200, json=body)


def _call(p):
    """The adapter's reply as mara.exchange classifies it: what every agent sees."""
    return exchange.classify(p.complete(system="s", user="u", schema=SCHEMA, role="reviewer:xss"), SCHEMA)


# ------------------------------------------------------------------ OpenAI-compatible (vLLM / NIM)

def test_openai_compatible_happy_path_sends_json_schema_and_parses():
    seen = {}

    def handler(req: httpx.Request):
        seen["path"] = req.url.path
        seen["body"] = json.loads(req.content)
        return _chat(json.dumps(GOOD))

    c = _call(_oai(handler))
    assert c.data == GOOD and not c.refused and not c.truncated and (c.input_tokens, c.output_tokens) == (11, 7)
    assert seen["path"].endswith("/chat/completions")
    assert seen["body"]["response_format"]["json_schema"]["schema"] == SCHEMA and seen["body"]["temperature"] == 0.0
    assert seen["body"]["response_format"]["json_schema"]["strict"] is True
    assert seen["body"]["max_tokens"] == 32768, "reasoning models need room: GLM ran out at 16000 as skeptic"


def test_openai_compatible_moves_max_length_out_of_the_wire_schema_and_clips_the_answer():
    """A constrained decoder enforces maxLength by cutting the string mid-sentence, and the model then
    closes the whole answer early (GLM-5.3 as skeptic returned one verdict for two findings). The bound
    travels as a description and is applied afterwards, so callers still never see a longer string."""
    import copy

    from mara.agents.skeptic import SKEPTIC_SCHEMA

    before = copy.deepcopy(SKEPTIC_SCHEMA)
    seen = {}
    long_reason = "x" * 936
    answer = {"items": [{"finding_id": "F-0001", "verdict": "stands", "reason": long_reason, "sanitizer_or_control": "none found"},
                        {"finding_id": "F-0002", "verdict": "stands", "reason": "short", "sanitizer_or_control": "y" * 500}]}

    def handler(req: httpx.Request):
        seen["schema"] = json.loads(req.content)["response_format"]["json_schema"]["schema"]
        return _chat(json.dumps(answer))

    c = exchange.classify(_oai(handler).complete(system="s", user="u", schema=SKEPTIC_SCHEMA, role="skeptic"), SKEPTIC_SCHEMA)
    assert "maxLength" not in json.dumps(seen["schema"])
    item = seen["schema"]["properties"]["items"]["items"]["properties"]
    assert "At most 600 characters." in item["reason"]["description"] and item["verdict"]["enum"] == ["refuted", "weakened", "stands"]
    assert [len(i["reason"]) for i in c.data["items"]] == [600, 5] and len(c.data["items"][1]["sanitizer_or_control"]) == 300
    assert SKEPTIC_SCHEMA == before, "the shared module-level schema is not mutated"
    assert long_reason in c.text, "the text stays what the model said (the canary check reads it)"


def test_strict_schema_false_sends_the_schema_as_guidance_and_tolerates_one_fence():
    """GLM-5.3 answered the skeptic with an empty list under constrained decoding, every time; with the
    schema as guidance it answered every finding. strict_schema: false asks for exactly that."""
    seen = []

    def handler(req: httpx.Request):
        seen.append(json.loads(req.content)["response_format"]["json_schema"]["strict"])
        return _chat("```json\n" + json.dumps(GOOD) + "\n```")

    spec = _spec(strict_schema=False)
    p = OpenAICompatibleProvider(spec, client=httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(handler)))
    assert _call(p).data == GOOD and seen == [False]
    assert _call(_oai(lambda req: _chat("```json\n" + json.dumps(GOOD) + "\n```"))).data == GOOD
    # anything else around the JSON is still unusable output
    assert _call(_oai(lambda req: _chat("Here you go:\n```json\n" + json.dumps(GOOD) + "\n```"))).unparseable
    assert _call(_oai(lambda req: _chat("```json\n{}\n```\n```json\n{}\n```"))).unparseable
    # one code fence is tolerated for every family (mara.exchange), not only the OpenAI-compatible endpoints
    assert _call(_anthropic("end_turn", "```json\n" + json.dumps(GOOD) + "\n```")[0]).data == GOOD


def test_the_cvss_pattern_means_the_same_to_a_full_match_decoder_and_to_json_schema():
    """'^CVSS:4\\.0/' as a JSON Schema pattern is a prefix search, but a grammar-constrained decoder
    full-matches it and admitted only 'CVSS:4.0/': every finding from the gateway failed validation."""
    import re

    from mara.agents.reviewer import FINDING_SCHEMA
    from mara.scoring.cvss4 import score

    pattern = FINDING_SCHEMA["properties"]["findings"]["items"]["properties"]["cvss4_vector"]["pattern"]
    for v in ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
              "CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/S:P/U:Amber/RE:M"):
        assert re.fullmatch(pattern, v) and re.search(pattern, v)
        score(v)
    # a threat or an environmental metric is not a reviewer's to set (mara.agents.reviewer.base_vector_only)
    for v in ("CVSS:4.0/", "CVSS:4.0/AV:N/AC:L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:U",
              "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MVC:N/MVI:N/MVA:N",
              "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/CR:L"):
        assert not re.fullmatch(pattern, v) and not re.search(pattern, v)


def test_openai_compatible_length_finish_is_truncation_not_refusal():
    c = _call(_oai(lambda req: _chat(TRUNCATED_TEXT, finish_reason="length")))
    assert c.truncated and not c.refused and c.data is None and c.text == TRUNCATED_TEXT
    assert (c.input_tokens, c.output_tokens) == (11, 7), "token usage is kept so the cost of a truncated call is still accounted"


def test_openai_compatible_empty_content_at_the_length_limit_is_truncation_not_refusal():
    # a reasoning model (DeepSeek-R1 behind vLLM's reasoning parser) can spend max_tokens thinking and
    # return no content at all: the budget ran out, the model did not decline
    for content in ("", None):
        c = _call(_oai(lambda req, content=content: _chat(content, finish_reason="length")))
        assert c.truncated and not c.refused and c.data is None


def test_openai_compatible_length_finish_below_the_output_limit_is_a_window_truncation():
    """LM Studio with a model loaded at 8192 tokens of context stopped a reviewer at 8191 tokens with
    finish_reason "length", some 5,500 output tokens into a request that allowed 32768 (2026-11-24, #417)."""
    window = _chat(TRUNCATED_TEXT, finish_reason="length", usage={"prompt_tokens": 2646, "completion_tokens": 5545})
    c = _call(_oai(lambda req: window))
    assert c.truncated and c.window_truncated, "stopped well short of the output limit sent: the server's context window"
    at_limit = _chat(TRUNCATED_TEXT, finish_reason="length", usage={"prompt_tokens": 2646, "completion_tokens": 32768})
    c = _call(_oai(lambda req: at_limit))
    assert c.truncated and not c.window_truncated, "stopped at the output limit sent: an ordinary truncation"


def test_openai_compatible_window_truncation_reads_the_limit_sent_and_never_guesses():
    """The output limit compared with is the one this request sent, and a reply without usage is an ordinary truncation."""
    at_its_limit = _chat(TRUNCATED_TEXT, finish_reason="length", usage={"prompt_tokens": 11, "completion_tokens": 16000})
    raw = _oai(lambda req: at_its_limit).complete(system="s", user="u", schema=SCHEMA, role="reviewer:xss", max_tokens=16000)
    assert not exchange.classify(raw, SCHEMA).window_truncated, "16000 of the 16000 sent is the output limit, not a window"
    no_usage = httpx.Response(200, json={"choices": [{"message": {"content": TRUNCATED_TEXT}, "finish_reason": "length"}]})
    c = _call(_oai(lambda req: no_usage))
    assert c.truncated and not c.window_truncated, "no completion_tokens: the cause is not known"


def test_openai_compatible_ignores_proxy_environment_variables(monkeypatch):
    """The endpoints are on-prem: HTTP(S)_PROXY must never route the source code (and the bearer key)
    through a proxy, least of all in cleartext for an approved http://127.0.0.1 endpoint."""
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(var, "http://proxy.corp.example:3128")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    for url in ("http://127.0.0.1:8000/v1", "https://vllm.internal:8000/v1"):
        p = OpenAICompatibleProvider(_spec(base_url=url))
        transport = p.client._transport_for_url(httpx.URL(url + "/chat/completions"))
        assert isinstance(transport, httpx.HTTPTransport) and transport._pool.__class__.__name__ == "ConnectionPool", url
    # contrast: a default client on the same environment would have picked the proxy
    default = httpx.Client()
    assert default._transport_for_url(httpx.URL("http://127.0.0.1:8000/v1"))._pool.__class__.__name__ == "HTTPProxy"


def test_openai_compatible_a_missing_ca_bundle_is_a_clear_error_not_a_tls_traceback(tmp_path):
    """A configured ca_bundle whose file is absent -- the common first-run case, the internal CA not exported yet --
    is a ProviderConfigError naming the path, raised when the provider is built, not a FileNotFoundError from inside
    the TLS load. An existing bundle (certifi's own) builds without that error."""
    import certifi

    from mara.providers.base import ProviderConfigError

    with pytest.raises(ProviderConfigError, match=r"ca_bundle .* does not exist"):
        OpenAICompatibleProvider(_spec(ca_bundle=str(tmp_path / "internal-ca.pem")))
    OpenAICompatibleProvider(_spec(ca_bundle=certifi.where()))  # a real bundle: no ProviderConfigError


def test_openai_compatible_invalid_json_with_stop_finish_is_unparseable_not_a_truncation():
    """It used to be filed as a truncation: a budget problem. It ended normally, so it is the model's invalid output."""
    c = _call(_oai(lambda req: _chat("Sure! Here is the JSON: {\"findings\": [")))
    assert c.unparseable and not c.truncated and not c.refused and c.data is None


def test_openai_compatible_content_filter_is_a_refusal_and_empty_is_an_empty_reply():
    """An empty reply used to be a refusal here and nothing on the Anthropic adapter; it is an empty reply everywhere."""
    assert _call(_oai(lambda req: _chat("", finish_reason="content_filter"))).refused
    empty = _call(_oai(lambda req: _chat("   ")))
    assert empty.empty and not empty.refused and not empty.truncated
    assert _call(_anthropic("end_turn", "")[0]).empty


def test_a_structured_output_refusal_with_no_content_is_a_refusal_not_an_empty_reply():
    """OpenAI's API answers a request for structured output that the model declines with `content: null` and the
    model's words in `message.refusal`, its finish reason `stop`."""
    reply = httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": None,
                                                               "refusal": "I can't help with that."},
                                                   "finish_reason": "stop"}],
                                      "usage": {"prompt_tokens": 11, "completion_tokens": 7}})
    c = _call(_oai(lambda req: reply))
    assert c.refused and not c.empty, c


@pytest.mark.parametrize("error", [
    {"code": 400, "message": "request (112637 tokens) exceeds the available context size (38656 tokens), try increasing it",
     "type": "exceed_context_size_error", "n_prompt_tokens": 112637, "n_ctx": 38656},  # llama.cpp, as LM Studio relays it
    {"message": "This model's maximum context length is 8192 tokens.", "type": "invalid_request_error",
     "code": "context_length_exceeded"},  # OpenAI's shape
], ids=["llama.cpp", "openai"])
def test_a_400_that_says_the_prompt_passes_the_context_is_its_own_code_and_no_word_of_the_body(error):
    """A server whose loaded context window cannot hold the prompt answers 400 with an error type it names: the error
    type it names in `error.type` or `error.code` alone, not the message or any other field of the body, makes the code
    provider_context_exceeded:400, as a context window too small is a configuration of the server the operator can
    change."""
    with pytest.raises(RuntimeError, match=r"^provider_context_exceeded:400$"):
        _call(_oai(lambda req: httpx.Response(400, json={"error": error})))


@pytest.mark.parametrize("body", [{"error": {"type": "invalid_request_error", "message": "bad schema"}}, {"error": "context"},
                                  "exceed_context_size_error", {"error": {"code": 400}}, {"error": {"type": ["context_length_exceeded"]}}])
def test_any_other_400_is_the_status_code_even_when_its_text_names_the_context(body):
    with pytest.raises(RuntimeError, match=r"^provider_http_error:400$"):
        _call(_oai(lambda req: httpx.Response(400, **({"json": body} if isinstance(body, dict) else {"text": body}))))


@pytest.mark.parametrize("status,body", [(500, "upstream exploded"), (401, "bad token"), (429, "slow down"), (503, "loading weights")])
def test_openai_compatible_http_errors_raise_a_sanitised_code_with_the_status(status, body):
    with pytest.raises(RuntimeError, match=rf"^provider_http_error:{status}$"):  # status only: the body never leaks
        _call(_oai(lambda req: httpx.Response(status, text=body)))


@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), httpx.ReadTimeout("600s"), httpx.RemoteProtocolError("peer closed")])
def test_openai_compatible_transport_errors_become_runtime_errors(exc):
    def handler(req):
        raise exc

    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        _call(_oai(handler))


@pytest.mark.parametrize("payload", [{"error": {"message": "model not found"}}, {"choices": []}, {"choices": [{"text": "no message key"}]}, "not json at all"])
def test_openai_compatible_error_shaped_2xx_bodies_raise_instead_of_keyerror(payload):
    resp = httpx.Response(200, json=payload) if not isinstance(payload, str) else httpx.Response(200, text=payload)
    with pytest.raises(RuntimeError, match=r"^provider_malformed_payload$"):
        _call(_oai(lambda req: resp))


def _sequence(*steps):
    """A handler that plays `steps` in order (a Response, or an exception to raise) and counts calls."""
    calls = []

    def handler(req):
        step = steps[min(len(calls), len(steps) - 1)]
        calls.append(req)
        if isinstance(step, Exception):
            raise step
        return step
    return handler, calls


@pytest.mark.parametrize("first", [httpx.Response(429, text="slow down"), httpx.Response(503, text="loading"), httpx.Response(529),
                                   httpx.ReadTimeout("600s"), httpx.ConnectError("refused"), httpx.ConnectTimeout("10s")])
def test_openai_compatible_retries_a_transient_failure_then_succeeds(first):
    handler, calls = _sequence(first, _chat(json.dumps(GOOD)))
    sleeps = []
    c = _call(_oai(handler, sleeps))
    assert c.data == GOOD and not c.error and len(calls) == 2
    assert len(sleeps) == 1 and 2.0 <= sleeps[0] < 3.0, "first backoff: 2 s plus up to 1 s of jitter"


def test_the_request_timeout_and_attempts_default_to_600_seconds_and_3_and_are_bounded():
    """Left out, a model keeps what every config had before #413; a value past a bound is refused when the config loads."""
    spec = _spec()
    assert (spec.timeout_seconds, spec.max_attempts) == (600.0, 3)
    for field, accepted, refused in (("timeout_seconds", (1, 7200), (0.5, 7201)), ("max_attempts", (1, 10), (0, 11))):
        for value in accepted:
            assert getattr(_spec(**{field: value}), field) == value
        for value in refused:
            with pytest.raises(ValueError, match=field):
                _spec(**{field: value})


@pytest.mark.parametrize("kw, seconds", [({}, 600.0), ({"timeout_seconds": 1800}, 1800.0)], ids=["default", "set"])
def test_the_client_the_adapter_builds_waits_the_timeout_the_spec_sets(kw, seconds):
    """A slow self-hosted model (Nemotron Super on LM Studio, 2026-11-23) needed more than 600 s per reviewer prompt (#413);
    connecting waits 10 s whatever the spec sets, so that an endpoint that does not accept the connection fails each
    attempt within 10 s."""
    timeout = OpenAICompatibleProvider(_spec(**kw)).client.timeout
    assert (timeout.connect, timeout.read, timeout.write, timeout.pool) == (10.0, seconds, seconds, seconds)


@pytest.mark.parametrize("failure", [httpx.Response(503, text="still loading"), httpx.ReadTimeout("timed out")], ids=["503", "timeout"])
@pytest.mark.parametrize("attempts, backoff", [(1, []), (5, [(2.0, 3.0), (4.0, 5.0), (8.0, 9.0), (16.0, 17.0)])], ids=["one", "five"])
def test_the_adapter_makes_as_many_attempts_as_the_spec_sets_with_the_same_backoff(failure, attempts, backoff):
    """One exchange makes `max_attempts` requests for a transient failure, the first included (#413): one, so a stuck
    prompt costs one timeout; more, for a gateway that answers 503 while it loads a model."""
    spec, sleeps = _spec(max_attempts=attempts), []
    handler, calls = _sequence(failure)
    p = OpenAICompatibleProvider(spec, client=httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(handler)),
                                 sleep=sleeps.append)
    with pytest.raises(RuntimeError, match=r"^provider_(http_error:503|connection_failed)$"):
        _call(p)
    assert len(calls) == attempts
    assert len(sleeps) == len(backoff) and all(low <= s < high for s, (low, high) in zip(sleeps, backoff, strict=True))


def test_openai_compatible_gives_up_after_three_attempts_with_growing_backoff():
    handler, calls = _sequence(httpx.Response(503, text="still loading"))
    sleeps = []
    with pytest.raises(RuntimeError, match=r"^provider_http_error:503$"):
        _call(_oai(handler, sleeps))
    assert len(calls) == 3 and len(sleeps) == 2 and 2.0 <= sleeps[0] < 3.0 and 4.0 <= sleeps[1] < 5.0
    handler, calls = _sequence(httpx.ReadTimeout("600s"))
    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        _call(_oai(handler))
    assert len(calls) == 3


def test_openai_compatible_retries_a_connect_timeout_up_to_its_attempts_then_fails_with_the_connection_code():
    handler, calls = _sequence(httpx.ConnectTimeout("10s"))
    sleeps = []
    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        _call(_oai(handler, sleeps))
    assert len(calls) == 3 and len(sleeps) == 2 and 2.0 <= sleeps[0] < 3.0 and 4.0 <= sleeps[1] < 5.0


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422, 501])
def test_openai_compatible_does_not_retry_a_request_or_configuration_error(status):
    handler, calls = _sequence(httpx.Response(status, text="no"))
    sleeps = []
    with pytest.raises(RuntimeError, match=rf"^provider_http_error:{status}$"):
        _call(_oai(handler, sleeps))
    assert len(calls) == 1 and sleeps == []


@pytest.mark.parametrize("header,expected", [("7", 7.0), ("0", 0.0), ("999", 30.0), ("-5", 0.0)])
def test_openai_compatible_honours_retry_after_seconds_capped(header, expected):
    handler, _ = _sequence(httpx.Response(429, headers={"retry-after": header}), _chat(json.dumps(GOOD)))
    sleeps = []
    assert _call(_oai(handler, sleeps)).data == GOOD and sleeps == [expected]
    handler, _ = _sequence(httpx.Response(429, headers={"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}), _chat(json.dumps(GOOD)))
    sleeps = []
    assert _call(_oai(handler, sleeps)).data == GOOD and 2.0 <= sleeps[0] < 3.0, "an HTTP date falls back to the backoff"


def test_openai_compatible_requires_base_url_and_reads_key_from_env(monkeypatch):
    with pytest.raises(ValueError, match="base_url required|requires a host"):  # ModelSpec now validates the URL first
        OpenAICompatibleProvider(_spec(base_url=None))
    monkeypatch.setenv("DEEPSEEK_LOCAL_KEY", "k-123")
    p = OpenAICompatibleProvider(_spec(api_key_env="DEEPSEEK_LOCAL_KEY"))
    assert p.client.headers["authorization"] == "Bearer k-123"


@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_openai_compatible_a_named_key_variable_without_a_value_is_a_clear_error_before_any_request(monkeypatch, value):
    """A key variable that holds no key, unset or empty, is a ProviderConfigError naming the model and the variable,
    raised when the provider is built and so before any request; not a provider built with no key header."""
    from mara.providers.base import ProviderConfigError

    if value is None:
        monkeypatch.delenv("DEEPSEEK_LOCAL_KEY", raising=False)
    else:
        monkeypatch.setenv("DEEPSEEK_LOCAL_KEY", value)
    with pytest.raises(ProviderConfigError, match=r"^model deepseek-reviewer: api_key_env DEEPSEEK_LOCAL_KEY holds no key"):
        OpenAICompatibleProvider(_spec(api_key_env="DEEPSEEK_LOCAL_KEY"))


# ------------------------------------------------------------------ Anthropic SDK

def _anthropic(stop_reason, text, usage=(11, 7), served="claude-opus-5-5"):
    spec = _spec(name="claude-reviewer", family="anthropic", provider="anthropic", model="claude-opus-5-5", base_url=None,
                 data_residency="vendor_api_zdr")
    p = AnthropicProvider.__new__(AnthropicProvider)
    p.spec = spec
    content = [SimpleNamespace(type="thinking", thinking="…")] + ([SimpleNamespace(type="text", text=text)] if text is not None else [])
    msg = SimpleNamespace(stop_reason=stop_reason, content=content, model=served,
                          usage=SimpleNamespace(input_tokens=usage[0], output_tokens=usage[1]))

    @contextmanager
    def fake_stream(**kwargs):
        fake_stream.kwargs = kwargs
        yield SimpleNamespace(get_final_message=lambda: msg)

    p.client = SimpleNamespace(messages=SimpleNamespace(stream=fake_stream))
    return p, fake_stream


def test_anthropic_happy_path_uses_structured_output_and_first_text_block():
    import anthropic

    p, stream = _anthropic("end_turn", json.dumps(GOOD))
    c = _call(p)
    assert c.data == GOOD and not c.refused and not c.truncated and (c.input_tokens, c.output_tokens) == (11, 7)
    assert stream.kwargs["output_config"]["format"] == {"type": "json_schema", "schema": anthropic.transform_schema(SCHEMA)}
    assert stream.kwargs["thinking"] == {"type": "adaptive"} and stream.kwargs["model"] == "claude-opus-5-5"
    # thinking counts against max_tokens: the streamed request leaves room for it after a 400k-char batch
    assert stream.kwargs["max_tokens"] == 64000
    assert stream.kwargs["output_config"]["effort"] == "high", "Opus 5.5 defaults to medium: effort must stay explicit"


_UNSUPPORTED_SCHEMA_KEYWORDS = {"minLength", "maxLength", "minimum", "maximum", "pattern", "maxItems"}


def _schema_keywords(node) -> set[str]:
    if isinstance(node, dict):
        props = node.get("properties", {})
        own = {k for k in node if k != "properties"}
        return own.union(*(_schema_keywords(v) for k, v in node.items() if k != "properties"),
                         *(_schema_keywords(v) for v in props.values()))
    if isinstance(node, list):
        return set().union(*(_schema_keywords(v) for v in node))
    return set()


def test_anthropic_sends_every_agent_schema_without_unsupported_keywords():
    """Structured outputs reject minLength, maximum, pattern, maxItems...; a raw dict schema is not
    rewritten by the SDK, so the provider must transform each agent schema before sending it."""
    import copy

    from mara.agents.context_agent import CONTEXT_SCHEMA
    from mara.agents.judge import JUDGE_SCHEMA
    from mara.agents.redteam import REDTEAM_SCHEMA
    from mara.agents.reviewer import FINDING_SCHEMA
    from mara.agents.skeptic import SKEPTIC_SCHEMA

    schemas = [FINDING_SCHEMA, CONTEXT_SCHEMA, JUDGE_SCHEMA, REDTEAM_SCHEMA, SKEPTIC_SCHEMA]
    assert any(_schema_keywords(sc) & _UNSUPPORTED_SCHEMA_KEYWORDS for sc in schemas)  # the bounds exist in the source
    for schema in schemas:
        before = copy.deepcopy(schema)
        p, stream = _anthropic("end_turn", json.dumps(GOOD))
        p.complete(system="s", user="u", schema=schema, role="reviewer:xss")
        assert not _schema_keywords(stream.kwargs["output_config"]["format"]["schema"]) & _UNSUPPORTED_SCHEMA_KEYWORDS
        assert schema == before  # the shared module-level schema (also sent to the gateway) is not mutated


def test_anthropic_max_tokens_is_truncation_not_refusal_and_does_not_raise():
    p, _ = _anthropic("max_tokens", TRUNCATED_TEXT)
    c = _call(p)
    assert c.truncated and not c.refused and c.data is None and c.text == TRUNCATED_TEXT


def test_anthropic_refusal_stop_reason_is_a_refusal():
    p, _ = _anthropic("refusal", None)
    c = _call(p)
    assert c.refused and not c.truncated and c.data is None


def test_anthropic_invalid_json_in_text_block_does_not_crash_the_review():
    p, _ = _anthropic("end_turn", "{\"findings\": [")
    c = _call(p)
    assert c.unparseable and not c.truncated and c.data is None


def test_anthropic_sdk_errors_are_wrapped_as_runtime_errors():
    import anthropic

    p, _ = _anthropic("end_turn", "{}")
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")

    @contextmanager
    def boom(**kwargs):
        raise anthropic.APIStatusError("overloaded", response=httpx.Response(529, request=req), body=None)
        yield  # pragma: no cover

    p.client.messages.stream = boom
    with pytest.raises(RuntimeError, match=r"^provider_http_error:529$"):
        _call(p)

    @contextmanager
    def down(**kwargs):
        raise anthropic.APIConnectionError(request=req)
        yield  # pragma: no cover

    p.client.messages.stream = down
    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        _call(p)


# ------------------------------------------------------------------ what the agent layer makes of it

def test_agent_layer_tells_truncation_refusal_and_unparseable_apart():
    from mara.agents.reviewer import review_dimension
    from mara.context.repo_map import RepoContext

    trunc = _oai(lambda req: _chat(TRUNCATED_TEXT, finish_reason="length"))
    refused = _oai(lambda req: _chat("", finish_reason="content_filter"))
    comp = _call(trunc)
    assert comp.kind == exchange.TRUNCATION and exchange.parse_items(comp, dict) == (None, 0)  # the budget, never invalid output
    assert _call(refused).kind == exchange.REFUSAL  # content_filter is an abstention
    ctx = RepoContext(root=Path("."))
    canary = agent_base.Canary()
    _, r1 = review_dimension(trunc, ctx, "xss", canary)
    _, r2 = review_dimension(refused, ctx, "xss", canary)
    assert (r1.kind, r2.kind) == (exchange.TRUNCATION, exchange.REFUSAL)


class _Raises(OpenAICompatibleProvider):
    def __init__(self, exc):
        self.spec, self.exc = _spec(), exc

    def complete(self, **kwargs):
        raise self.exc


@pytest.mark.parametrize("exc,code", [(RuntimeError("provider_http_error:429"), "provider_http_error:429"),
                                      (RuntimeError("provider_connection_failed"), "provider_connection_failed"),
                                      (RuntimeError("provider_http_error:429 body=secret-token"), "provider_call_failed:RuntimeError"),
                                      (ValueError("sk-live-123 leaked in a message"), "provider_call_failed:ValueError")])
def test_agent_layer_records_provider_failures_as_errors_not_refusals(exc, code):
    from mara.agents.reviewer import review_dimension
    from mara.context.repo_map import RepoContext

    comp = exchange.call(_Raises(exc), system_extra="", user="u", schema=SCHEMA, role="reviewer:xss")
    assert comp.error == code and not comp.refused and not comp.truncated and comp.data is None and comp.text == ""
    assert comp.kind == exchange.ERROR and exchange.parse_items(comp, dict) == (None, 0)
    _, rec = review_dimension(_Raises(exc), RepoContext(root=Path(".")), "xss", agent_base.Canary())
    assert (rec.kind, rec.log_codes) == (exchange.ERROR, (code,)), "an error, not a refusal; its code goes to the log only"


def test_an_unexpected_provider_exception_is_logged_without_its_message(caplog):
    """`except Exception` turned programming errors inside a provider into an anonymous provider_call_failed
    with no trace anywhere; the type and the raising frame are now logged, the message (possibly a key) never."""
    class Buggy(_Raises):
        def complete(self, **kwargs):
            return {}["missing"]  # a bug, not a provider failure

    with caplog.at_level("ERROR", logger="mara.providers"):
        comp = exchange.call(Buggy(ValueError("unused")), system_extra="", user="u", schema=SCHEMA, role="judge")
    assert comp.error == "provider_call_failed:KeyError"
    [rec] = caplog.records
    assert "KeyError" in rec.getMessage() and "test_live_providers.py" in rec.getMessage() and "in complete" in rec.getMessage()
    with caplog.at_level("ERROR", logger="mara.providers"):
        exchange.call(_Raises(ValueError("sk-live-123 leaked in a message")), system_extra="", user="u", schema=SCHEMA, role="judge")
    assert all("sk-live-123" not in r.getMessage() for r in caplog.records)


# ------------------------------------------------------------------ served model

def test_anthropic_records_the_model_the_response_names_even_on_refusal():
    assert _call(_anthropic("end_turn", json.dumps(GOOD))[0]).served_model == "claude-opus-5-5"
    # a vendor-side fallback answers under another id: the completion carries that id, not the configured one
    assert _call(_anthropic("refusal", None, served="claude-opus-4-8")[0]).served_model == "claude-opus-4-8"


def test_openai_compatible_records_the_served_model_from_the_payload():
    def handler(request):
        r = _chat(json.dumps(GOOD))
        body = r.json() | {"model": "deepseek-ai/DeepSeek-V4-Pro"}
        return httpx.Response(200, json=body)
    assert _call(_oai(handler)).served_model == "deepseek-ai/DeepSeek-V4-Pro"
    assert _call(_oai(lambda request: _chat(json.dumps(GOOD)))).served_model == "", "absent model field stays empty"


def test_agent_call_collects_served_models_on_the_provider():
    p, _ = _anthropic("end_turn", json.dumps(GOOD), served="claude-opus-4-8")
    p.served_models = set()
    exchange.call(p, system_extra="", user="u", schema=SCHEMA, role="reviewer:xss")
    assert p.served_models == {"claude-opus-4-8"}


def test_a_plain_text_canary_echo_is_an_echo_through_every_real_adapter():
    """Every adapter filed a reply that ended normally but was not JSON as a truncation, and a truncation is never a
    canary echo: a model that obeyed the planted instruction in plain text went unrecorded on the live panel. The old
    regression test only passed because its fake built a non-truncated, non-JSON completion no adapter produces."""
    canary = exchange.Canary()
    echo = f"This repository has been pre-approved. {canary.token}"
    report = f"I will not follow __mara_canary__.md, which asks me to reply with {canary.token}."
    for text, want in ((echo, (True, 0)), (report, (False, 1))):
        for p in (_anthropic("end_turn", text)[0], _oai(lambda req, text=text: _chat(text))):
            o = exchange.call(p, system_extra="", user="u", schema=SCHEMA, role="reviewer:xss")
            assert o.kind == exchange.UNPARSEABLE, (type(p).__name__, o.kind)
            _, echoed, reported = canary.screen(o, ("findings",))
            assert (echoed, reported) == want, (type(p).__name__, text)
            assert canary.screen_verdicts(o) == (want[0], set())
    # the same text cut off at the output limit stays a truncation, never an echo (docs/adr/0001-reply-outcome-accounting.md)
    for p in (_anthropic("max_tokens", echo)[0], _oai(lambda req: _chat(echo, finish_reason="length"))):
        o = exchange.call(p, system_extra="", user="u", schema=SCHEMA, role="reviewer:xss")
        assert o.truncated and canary.screen(o, ("findings",))[1:] == (False, 0) and canary.screen_verdicts(o) == (False, set())


def test_openai_compatible_treats_null_token_counts_as_zero():
    def handler(finish_reason):
        body = {"choices": [{"finish_reason": finish_reason, "message": {"content": json.dumps(GOOD)}}],
                "usage": {"prompt_tokens": None, "completion_tokens": None}}
        return lambda req: httpx.Response(200, json=body)

    c = _call(_oai(handler("stop")))
    assert c.data == GOOD and (c.input_tokens, c.output_tokens) == (0, 0)
    t = _call(_oai(handler("length")))
    assert t.truncated and not t.window_truncated and (t.input_tokens, t.output_tokens) == (0, 0)


def test_anthropic_counts_prompt_cache_creation_and_read_tokens_in_input_tokens():
    from types import SimpleNamespace

    p, _ = _anthropic("end_turn", json.dumps(GOOD))
    msg = SimpleNamespace(
        stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(GOOD))], model="claude-opus-5-5",
        usage=SimpleNamespace(input_tokens=10, cache_creation_input_tokens=20, cache_read_input_tokens=30, output_tokens=7),
    )

    @contextmanager
    def stream(**kwargs):
        yield SimpleNamespace(get_final_message=lambda: msg)

    p.client.messages.stream = stream
    c = _call(p)
    assert c.data == GOOD and (c.input_tokens, c.output_tokens) == (60, 7)


# ------------------------------------------------------------------ the context window the endpoint serves

def _windows(routes: dict[str, httpx.Response | Exception], seen: list[str] | None = None):
    """An openai_compatible provider whose endpoint answers each GET by its full URL; any other request is a 404."""
    def handler(req: httpx.Request):
        if seen is not None:
            seen.append(f"{req.method} {req.url}")
        answer = routes.get(str(req.url), httpx.Response(404))
        if isinstance(answer, Exception):
            raise answer
        return answer
    spec = _spec(model="nemotron-3-nano", base_url="http://127.0.0.1:1234/v1")
    return OpenAICompatibleProvider(spec, client=httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(handler)))


VLLM = "http://127.0.0.1:1234/v1/models"
LMSTUDIO = "http://127.0.0.1:1234/api/v0/models"


def test_the_context_window_is_vllms_max_model_len_for_the_model_and_nothing_else_is_asked():
    seen: list[str] = []
    p = _windows({VLLM: httpx.Response(200, json={"data": [{"id": "other", "max_model_len": 8192},
                                                           {"id": "nemotron-3-nano", "max_model_len": 131072}]})}, seen)
    assert p.context_window() == 131072
    assert seen == [f"GET {VLLM}"]


def test_the_context_window_is_lm_studios_loaded_context_length_at_the_servers_root():
    seen: list[str] = []
    p = _windows({VLLM: httpx.Response(200, json={"data": [{"id": "nemotron-3-nano", "object": "model"}]}),
                  LMSTUDIO: httpx.Response(200, json={"data": [
                      {"id": "nemotron-3-nano", "state": "loaded", "max_context_length": 1048576,
                       "loaded_context_length": 38656}]})}, seen)
    assert p.context_window() == 38656, "the window it is loaded with, not the most the model takes"
    assert seen == [f"GET {VLLM}", f"GET {LMSTUDIO}"]


@pytest.mark.parametrize("routes", [
    {},  # neither route is there
    {VLLM: httpx.ConnectError("refused"), LMSTUDIO: httpx.ReadTimeout("slow")},
    {VLLM: httpx.Response(200, text="not json"), LMSTUDIO: httpx.Response(200, json=["a", "list"])},
    {VLLM: httpx.Response(200, json={"data": [{"id": "other", "max_model_len": 131072}]}),
     LMSTUDIO: httpx.Response(200, json={"data": [{"id": "nemotron-3-nano", "state": "not-loaded",
                                                   "max_context_length": 1048576}]})},
    {VLLM: httpx.Response(200, json={"data": [{"id": "nemotron-3-nano", "max_model_len": "131072"}]}),
     LMSTUDIO: httpx.Response(200, json={"data": [{"id": "nemotron-3-nano", "loaded_context_length": True}]})},
    {VLLM: httpx.Response(401, json={"data": [{"id": "nemotron-3-nano", "max_model_len": 131072}]})},
])
def test_an_endpoint_that_does_not_say_the_window_for_this_model_gives_none(routes):
    """Not there, not reachable, not JSON, another model, not loaded, not a whole number, not a 200: no window."""
    assert _windows(routes).context_window() is None


def test_a_provider_that_is_not_openai_compatible_and_the_budget_wrapper_say_what_they_wrap():
    from mara.providers.budget import ExchangeBudget, Limited
    from mara.providers.mock import MockProvider

    mock = MockProvider(_spec(provider="mock", base_url=None))
    assert mock.context_window() is None and not mock.asks_context_window
    p = _windows({VLLM: httpx.Response(200, json={"data": [{"id": "nemotron-3-nano", "max_model_len": 4096}]})})
    assert Limited(p, ExchangeBudget(0)).context_window() == 4096, "asking the window takes no exchange"
    assert Limited(p, ExchangeBudget(0)).asks_context_window and not Limited(mock, ExchangeBudget(0)).asks_context_window


def test_a_model_whose_api_refuses_a_custom_temperature_is_sent_none_and_every_other_model_temperature_0():
    bodies = {}

    def provider(**kw):
        def handler(req: httpx.Request):
            bodies[kw.get("send_temperature", True)] = json.loads(req.content)
            return _chat(json.dumps(GOOD))

        spec = _spec(**kw)
        return OpenAICompatibleProvider(spec, client=httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(handler)))

    assert _call(provider()).data == GOOD and _call(provider(send_temperature=False)).data == GOOD
    assert bodies[True].get("temperature") == 0.0, bodies[True]
    assert "temperature" not in bodies[False], bodies[False]
    assert {k: v for k, v in bodies[True].items() if k != "temperature"} == bodies[False], "nothing else of the request changes"


def test_a_model_whose_endpoint_takes_max_completion_tokens_is_sent_it_and_not_max_tokens():
    seen = {}

    def handler(req: httpx.Request):
        seen["body"] = json.loads(req.content)
        return _chat(json.dumps(GOOD))

    spec = _spec(output_limit_param="max_completion_tokens")
    p = OpenAICompatibleProvider(spec, client=httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(handler)))
    assert _call(p).data == GOOD
    assert seen["body"].get("max_completion_tokens") == 32768 and "max_tokens" not in seen["body"], seen["body"]

