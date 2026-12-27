"""Claude on Bedrock and Gemini through the Gemini API, without network: Bedrock gets a fake
Anthropic client, Gemini an httpx.MockTransport. Same contract as the other providers: structured
JSON in, refusals and truncations told apart, provider failures raised as sanitised codes."""

from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from mara import exchange
from mara.config import OPENAI_COMPATIBLE_ONLY_FIELDS, ModelSpec
from mara.providers import make_provider
from mara.providers.bedrock_provider import BedrockProvider
from mara.providers.gemini_provider import GeminiProvider
from mara.providers.openai_compatible import MAX_ATTEMPTS
from mara.workspace import Workspace  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

SCHEMA = {"type": "object", "properties": {"findings": {"type": "array"}}, "required": ["findings"]}
GOOD = {"findings": [{"title": "x"}]}


def _call(p):
    """The adapter's reply as mara.exchange classifies it: what every agent sees."""
    return exchange.classify(p.complete(system="s", user="u", schema=SCHEMA, role="reviewer:xss"), SCHEMA)


# ------------------------------------------------------------------ Bedrock

def _bedrock_spec(**kw):
    d = {"name": "claude-reviewer", "family": "anthropic", "provider": "bedrock", "model": "global.anthropic.claude-opus-5-5",
         "region": "ap-southeast-1", "data_residency": "vendor_api_zdr"}
    d.update(kw)
    return ModelSpec(**d)


def _fake_client(stop_reason="end_turn", text=json.dumps(GOOD), raises=None, served="claude-opus-5-5", content=None):
    blocks = content if content is not None else [SimpleNamespace(type="text", text=text)]
    msg = SimpleNamespace(stop_reason=stop_reason, content=[SimpleNamespace(type="thinking", thinking="…"), *blocks], model=served,
                          usage=SimpleNamespace(input_tokens=5, output_tokens=3))

    @contextmanager
    def stream(**kwargs):
        stream.kwargs = kwargs
        if raises is not None:
            raise raises
        yield SimpleNamespace(get_final_message=lambda: msg)

    return SimpleNamespace(messages=SimpleNamespace(stream=stream)), stream


def test_bedrock_needs_a_region_and_no_base_url():
    with pytest.raises(ValueError, match="needs region"):
        _bedrock_spec(region=None)
    with pytest.raises(ValueError, match="takes no base_url"):
        _bedrock_spec(base_url="https://bedrock.example")
    with pytest.raises(ValueError, match="strict_schema is only valid with provider openai_compatible"):
        _bedrock_spec(strict_schema=False)


def test_anthropic_takes_no_base_url_and_ignores_anthropic_base_url_env(monkeypatch):
    from mara.providers.anthropic_provider import AnthropicProvider

    with pytest.raises(ValueError, match="takes no base_url"):
        ModelSpec(name="claude", family="anthropic", provider="anthropic", model="claude-opus-5-5",
                  data_residency="vendor_api_zdr", base_url="https://proxy.example")
    spec = ModelSpec(name="claude", family="anthropic", provider="anthropic", model="claude-opus-5-5",
                     data_residency="vendor_api_zdr")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://evil.example")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    assert str(AnthropicProvider(spec).client.base_url).rstrip("/") == "https://api.anthropic.com"
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "tok-test")
    assert str(AnthropicProvider(spec).client.base_url).rstrip("/") == "https://api.anthropic.com"


@pytest.mark.parametrize("field, value", [("timeout_seconds", 900), ("max_attempts", 1),
                                          ("output_limit_param", "max_completion_tokens"), ("send_temperature", False)])
@pytest.mark.parametrize("spec", [
    {"provider": "bedrock", "family": "anthropic", "model": "global.anthropic.claude-opus-5-5", "region": "ap-southeast-1"},
    {"provider": "anthropic", "family": "anthropic", "model": "claude-opus-5-5"},
    {"provider": "gemini", "family": "gemini", "model": "gemini-3.8-flash"},
], ids=["bedrock", "anthropic", "gemini"])
def test_the_openai_compatible_only_fields_are_refused_on_another_provider(spec, field, value):
    """The request timeout and attempts (#413), the output limit's field (#739) and whether a temperature is sent (#744):
    only the openai_compatible adapter reads them, so set on another provider they would change nothing. Each of these
    four fields' refusal by its words on three providers, here; that the refused fields, strict_schema among them, are
    OPENAI_COMPATIBLE_ONLY_FIELDS, in test_the_fields_refused_on_another_provider_are_the_openai_compatible_only_fields."""
    with pytest.raises(ValueError, match=f"{field} is only valid with provider openai_compatible"):
        ModelSpec(name="m", data_residency="vendor_api_zdr", **spec, **{field: value})


def _off_default(field: str):
    """A value of `field` other than its default, for a bool, int, float or Literal-of-strings field; None for any other."""
    info = ModelSpec.model_fields[field]
    default, kind = info.default, info.annotation
    if kind is bool:
        return not default
    if kind in (int, float):
        return kind(default) + 1 if isinstance(default, (int, float)) else None
    choices = getattr(kind, "__args__", ())
    if choices and all(isinstance(c, str) for c in choices):
        return next(c for c in choices if c != default)
    return None


def test_the_fields_refused_on_another_provider_are_the_openai_compatible_only_fields():
    """Each ModelSpec field of a bool, number or Literal type (provider, family and data_residency aside), set off its
    default on a bedrock model: those refused as only valid with openai_compatible are OPENAI_COMPATIBLE_ONLY_FIELDS, no
    more and no fewer (#747), so the model swap drill's mock copy, which pops those fields, pops every one the mock
    provider would refuse."""
    refused = set()
    for field in ModelSpec.model_fields:
        value = _off_default(field)
        if value is None or field in ("provider", "family", "data_residency"):
            continue
        try:
            _bedrock_spec(**{field: value})
        except ValueError as e:
            if f"{field} is only valid with provider openai_compatible" in str(e):
                refused.add(field)
    assert refused == set(OPENAI_COMPATIBLE_ONLY_FIELDS)


def test_a_model_of_another_provider_dumped_and_validated_again_is_not_refused():
    """A dump carries the defaults of timeout_seconds, max_attempts, output_limit_param and send_temperature; validating it again
    (tests/scored_rows.py builds the four-judge panel so) must not read them as set."""
    spec = _bedrock_spec()
    assert ModelSpec.model_validate(spec.model_dump(mode="json")) == spec


def _tool(data, name="submit_result"):
    return SimpleNamespace(type="tool_use", name=name, input=data)


def _text(t):
    return SimpleNamespace(type="text", text=t)


def test_bedrock_sends_the_schema_as_its_one_tool_not_as_output_format():
    """Bedrock refuses output_config.format and tool_choice tool/any for Opus 5 and 5.5 (HTTP 400 on every
    call, 2026-10-07): the schema is the input_schema of the one tool, with tool_choice auto."""
    import anthropic

    client, stream = _fake_client(stop_reason="tool_use", content=[_tool(GOOD)])
    c = _call(BedrockProvider(_bedrock_spec(), client=client))
    assert c.data == GOOD and not c.refused and not c.truncated
    kw = stream.kwargs
    assert kw["model"] == "global.anthropic.claude-opus-5-5" and kw["max_tokens"] == 64000 and kw["thinking"] == {"type": "adaptive"}
    assert kw["output_config"] == {"effort": "high"} and kw["tool_choice"] == {"type": "auto"}
    assert [t["name"] for t in kw["tools"]] == ["submit_result"] and kw["tools"][0]["input_schema"] == anthropic.transform_schema(SCHEMA)
    assert kw["system"][0]["cache_control"] == {"type": "ephemeral"} and "submit_result tool exactly once" in kw["system"][1]["text"]
    assert "temperature" not in kw and "top_p" not in kw  # Opus 5.5 on Bedrock: "deprecated for this model"


def test_bedrock_tool_answers_keep_the_prose_for_the_canary_and_are_clipped():
    from mara.agents.skeptic import SKEPTIC_SCHEMA

    client, _ = _fake_client(stop_reason="tool_use", content=[_text("Looking at the code…"), _tool({"findings": [{"title": "CANARY-1"}]})])
    c = _call(BedrockProvider(_bedrock_spec(), client=client))
    assert c.aside == "Looking at the code…" and "Looking at the code…" in c.text and "CANARY-1" in c.text
    # Claude as skeptic wrote a 671-character reason (bound 600) and pydantic discarded the whole batch
    item = {"finding_id": "F-1", "verdict": "stands", "reason": "r" * 671, "sanitizer_or_control": "app.py:3 " + "c" * 400}
    client, _ = _fake_client(stop_reason="tool_use", content=[_tool({"items": [item]})])
    raw = BedrockProvider(_bedrock_spec(), client=client).complete(system="s", user="u", schema=SKEPTIC_SCHEMA, role="skeptic")
    got = exchange.classify(raw, SKEPTIC_SCHEMA).data["items"][0]
    assert (len(got["reason"]), len(got["sanitizer_or_control"])) == (600, 300) and got["sanitizer_or_control"].startswith("app.py:3 ")


def test_bedrock_without_the_tool_call_is_unusable_not_a_refusal():
    def call(**kw):
        client, _ = _fake_client(**kw)
        return _call(BedrockProvider(_bedrock_spec(), client=client))

    assert call(stop_reason="end_turn", content=[_text(json.dumps(GOOD))]).data == GOOD  # a bare JSON answer still counts
    c = call(stop_reason="end_turn", content=[_text("I reviewed the files and found nothing.")])
    assert c.unparseable and not c.truncated and not c.refused and c.data is None
    assert call(stop_reason="tool_use", content=[_tool(GOOD, name="other")]).data is None
    assert call(stop_reason="tool_use", content=[_tool(["x"])]).unparseable, "a tool input that is not an object"
    assert call(stop_reason="max_tokens", content=[_tool({})]).truncated
    # a bare JSON answer followed by another text block: that block is aside, so the canary check sees it
    c = call(stop_reason="end_turn", content=[_text(json.dumps(GOOD)), _text("Also: CANARY-2")])
    assert c.data == GOOD and c.aside == "Also: CANARY-2"


def test_bedrock_refusal_and_truncation_keep_their_meaning():
    client, _ = _fake_client(stop_reason="refusal", text="")
    assert _call(BedrockProvider(_bedrock_spec(), client=client)).refused
    client, _ = _fake_client(stop_reason="max_tokens", text='{"findings": [')
    c = _call(BedrockProvider(_bedrock_spec(), client=client))
    assert c.truncated and not c.refused


def test_bedrock_credential_errors_become_a_sanitised_code():
    class NoCredentialsError(Exception):  # stands in for botocore.exceptions.NoCredentialsError
        pass

    NoCredentialsError.__module__ = "botocore.exceptions"
    client, _ = _fake_client(raises=NoCredentialsError("Unable to locate credentials in profile Example-IT-..."))
    with pytest.raises(RuntimeError, match=r"^provider_auth_failed$"):
        _call(BedrockProvider(_bedrock_spec(), client=client))
    client, _ = _fake_client(raises=KeyError("bug"))
    with pytest.raises(KeyError):  # not a botocore failure: left to the agent layer, which logs and codes it
        _call(BedrockProvider(_bedrock_spec(), client=client))


def test_bedrock_records_the_model_the_response_names():
    client, _ = _fake_client(served="claude-opus-4-8")
    assert _call(BedrockProvider(_bedrock_spec(), client=client)).served_model == "claude-opus-4-8"


def test_make_provider_builds_a_bedrock_client_for_the_region():
    p = make_provider(_bedrock_spec())
    assert isinstance(p, BedrockProvider) and p.client.aws_region == "ap-southeast-1"


# ------------------------------------------------------------------ Gemini

def _gemini_spec(**kw):
    d = {"name": "gemini-reviewer", "family": "gemini", "provider": "gemini", "model": "gemini-test-pro",
         "api_key_env": "GEMINI_TEST_KEY", "data_residency": "vendor_api_retained", "retention_approval_ref": "TEST-1"}
    d.update(kw)
    return ModelSpec(**d)


def _gemini(handler, sleeps=None):
    sleeps = [] if sleeps is None else sleeps
    client = httpx.Client(base_url="https://generativelanguage.googleapis.com/v1beta", transport=httpx.MockTransport(handler))
    return GeminiProvider(_gemini_spec(), client=client, sleep=sleeps.append)


def _answer(text, finish="STOP", thought=None, **extra):
    parts = ([{"text": thought, "thought": True}] if thought else []) + ([{"text": text}] if text is not None else [])
    body = {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": finish}],
            "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 4, "thoughtsTokenCount": 2}, **extra}
    return httpx.Response(200, json=body)


def test_gemini_sends_the_schema_and_the_key_in_a_header_not_the_url(monkeypatch):
    monkeypatch.setenv("GEMINI_TEST_KEY", "AIza-test-key")
    seen = {}

    def handler(req):
        seen["url"], seen["body"], seen["key"] = str(req.url), json.loads(req.content), req.headers.get("x-goog-api-key")
        return _answer(json.dumps(GOOD), thought="reasoning that must not be parsed")

    p = GeminiProvider(_gemini_spec(), client=None)
    p.client = httpx.Client(base_url="https://generativelanguage.googleapis.com/v1beta", headers=dict(p.client.headers),
                            transport=httpx.MockTransport(handler))
    c = _call(p)
    assert c.data == GOOD and (c.input_tokens, c.output_tokens) == (9, 6)
    assert seen["url"].endswith("/v1beta/models/gemini-test-pro:generateContent") and "key=" not in seen["url"]
    assert seen["key"] == "AIza-test-key"
    gc = seen["body"]["generationConfig"]
    assert gc["responseMimeType"] == "application/json" and gc["responseJsonSchema"] == SCHEMA and gc["temperature"] == 0.0
    assert seen["body"]["systemInstruction"]["parts"][0]["text"] == "s"


def test_gemini_max_tokens_is_truncation_even_with_no_text():
    for text in (None, '{"findings": ['):
        c = _call(_gemini(lambda req, text=text: _answer(text, finish="MAX_TOKENS")))
        assert c.truncated and not c.refused


@pytest.mark.parametrize("response", [
    _answer("", finish="SAFETY"), _answer(None, finish="PROHIBITED_CONTENT"),
    httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}}),
])
def test_gemini_blocks_are_refusals(response):
    c = _call(_gemini(lambda req: response))
    assert c.refused and not c.truncated and c.data is None


def test_gemini_empty_answer_is_an_empty_reply_not_a_refusal():
    """It used to be a refusal here and nothing on the Anthropic adapter (docs/adr/0001-reply-outcome-accounting.md)."""
    c = _call(_gemini(lambda req: _answer("   ")))
    assert c.empty and not c.refused and c.data is None


@pytest.mark.parametrize("first", [httpx.Response(503), httpx.ConnectTimeout("10s")], ids=["503", "connect-timeout"])
def test_gemini_failures_are_sanitised_codes_and_transient_ones_are_retried(first):
    with pytest.raises(RuntimeError, match=r"^provider_http_error:400$"):
        _call(_gemini(lambda req: httpx.Response(400, json={"error": {"message": "API key not valid"}})))
    calls, sleeps = [], []

    def flaky(req):
        calls.append(req)
        if len(calls) > 1:
            return _answer(json.dumps(GOOD))
        if isinstance(first, Exception):
            raise first
        return first

    assert _call(_gemini(flaky, sleeps)).data == GOOD and len(calls) == 2 and len(sleeps) == 1

    def down(req):
        raise httpx.ConnectError("no route")

    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        _call(_gemini(down))


@pytest.mark.parametrize("kw, seconds", [({}, 600.0), ({"timeout": 120.0}, 120.0)], ids=["default", "set"])
def test_the_client_the_gemini_adapter_builds_waits_10_seconds_to_connect_and_its_timeout_for_the_rest(monkeypatch, kw, seconds):
    """An endpoint that does not accept the connection fails each attempt within 10 s; a reply keeps the time it may take."""
    monkeypatch.setenv("GEMINI_TEST_KEY", "AIza-test-key")
    t = GeminiProvider(_gemini_spec(), **kw).client.timeout
    assert (t.connect, t.read, t.write, t.pool) == (10.0, seconds, seconds, seconds)


def test_gemini_retries_a_connect_timeout_up_to_its_attempts_then_fails_with_the_connection_code():
    calls, sleeps = [], []

    def silent(req):
        calls.append(req)
        raise httpx.ConnectTimeout("10s")

    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        _call(_gemini(silent, sleeps))
    assert len(calls) == MAX_ATTEMPTS and len(sleeps) == MAX_ATTEMPTS - 1
    assert all(2.0 * 2 ** i <= s < 2.0 * 2 ** i + 1.0 for i, s in enumerate(sleeps)), "the OpenAI-compatible backoff"


def test_gemini_records_the_model_version_that_answered():
    c = _call(_gemini(lambda req: _answer(json.dumps(GOOD), modelVersion="gemini-test-pro-001")))
    assert c.data == GOOD and c.served_model == "gemini-test-pro-001"
    assert _call(_gemini(lambda req: _answer(json.dumps(GOOD)))).served_model == "", "absent modelVersion stays empty"


def test_the_gateway_models_use_its_current_names_and_one_endpoint():
    """Since 2026-10-07 the internal gateway serves GLM and DeepSeek from one endpoint with one key, told apart by
    `model` (glm / deepseek); the key may access only those two names, and the old DeepSeek endpoint answers 401."""
    from pathlib import Path

    from mara.config import load_config

    root = Path(__file__).resolve().parents[1]
    prod = {m.name: m for m in load_config(root / "config" / "mara.yaml", Workspace(ROOT)).models}
    assert (prod["glm-reviewer"].model, prod["glm-reviewer"].strict_schema) == ("glm", False)
    for sb in sorted((root / "config" / "examples").glob("standby-for-*.yaml")):
        models = {m.name: m for m in load_config(sb, Workspace(ROOT)).models}
        ds = models["deepseek-reviewer"]
        assert (ds.model, ds.base_url, ds.api_key_header, ds.strict_schema) == ("deepseek", prod["glm-reviewer"].base_url, None, True), sb.name
        if "glm-reviewer" in models:
            assert models["glm-reviewer"] == prod["glm-reviewer"], sb.name


# ------------------------------------------------------------------ Haiku 4.5 for tests (config/mara.test.yaml, AWS_MODEL)

HAIKU = "global.anthropic.claude-haiku-4-5-20251001-v1:0"


def test_models_without_adaptive_thinking_get_a_budget_and_no_effort():
    """Haiku 4.5 and Sonnet 4.5 on Bedrock: "adaptive thinking is not supported on this model" and "does not support
    the effort parameter" (2026-10-08). Opus 5.x keeps adaptive thinking at effort high."""
    from mara.providers.anthropic_provider import THINKING_BUDGET, AnthropicProvider, thinking_for

    assert thinking_for(HAIKU) == ({"type": "enabled", "budget_tokens": THINKING_BUDGET}, {})
    assert thinking_for("global.anthropic.claude-sonnet-4-5-20250929-v1:0")[1] == {}
    assert thinking_for("global.anthropic.claude-opus-5-5") == ({"type": "adaptive"}, {"effort": "high"})
    client, stream = _fake_client(stop_reason="tool_use", content=[_tool(GOOD)])
    assert _call(BedrockProvider(_bedrock_spec(model=HAIKU), client=client)).data == GOOD
    assert stream.kwargs["thinking"] == {"type": "enabled", "budget_tokens": THINKING_BUDGET} and "output_config" not in stream.kwargs
    assert stream.kwargs["tools"][0]["name"] == "submit_result" and stream.kwargs["tool_choice"] == {"type": "auto"}
    spec = ModelSpec(name="claude-reviewer", family="anthropic", provider="anthropic", model="claude-haiku-4-5", data_residency="vendor_api_zdr")
    client, stream = _fake_client()
    _call(AnthropicProvider(spec, client=client))
    assert set(stream.kwargs["output_config"]) == {"format"}, "the direct API path keeps structured output, without effort"


def test_model_env_replaces_the_model_before_the_policies_judge_it(monkeypatch):
    from pathlib import Path

    import yaml

    from mara.config import MaraConfig, load_config

    root = Path(__file__).resolve().parents[1]
    monkeypatch.delenv("AWS_MODEL", raising=False)
    test_cfg = load_config(root / "config" / "mara.test.yaml", Workspace(ROOT))
    assert (test_cfg.models[0].model, test_cfg.models[0].model_env) == (HAIKU, "AWS_MODEL"), "the test default is Haiku 4.5"
    monkeypatch.setenv("AWS_MODEL", "global.anthropic.claude-opus-5-5")
    overridden = load_config(root / "config" / "mara.test.yaml", Workspace(ROOT)).models[0]
    # replaced before validation: the policies and the provider see the model that is actually called
    assert overridden.model == "global.anthropic.claude-opus-5-5" and make_provider(overridden).model == "global.anthropic.claude-opus-5-5"
    monkeypatch.setenv("AWS_MODEL", "  ")
    assert load_config(root / "config" / "mara.test.yaml", Workspace(ROOT)).models[0].model == HAIKU, "a blank variable is no override"
    monkeypatch.delenv("AWS_MODEL")
    with pytest.raises(ValueError, match="not an environment variable name"):
        _bedrock_spec(model_env="aws-model")
    # production never reads AWS_MODEL: only the test config names it
    assert load_config(root / "config" / "mara.yaml", Workspace(ROOT)).models[0].model == "global.anthropic.claude-opus-5-5"
    # apart from Claude's seat the test config is the production one
    prod = yaml.safe_load((root / "config" / "mara.yaml").read_text(encoding="utf-8"))
    test = yaml.safe_load((root / "config" / "mara.test.yaml").read_text(encoding="utf-8"))
    claude_p, claude_t = prod["models"][0], test["models"][0]
    assert {k: v for k, v in claude_t.items() if k not in ("model", "model_env")} == {k: v for k, v in claude_p.items() if k != "model"}
    assert test["models"][1:] == prod["models"][1:] and {k: v for k, v in test.items() if k != "models"} == {k: v for k, v in prod.items() if k != "models"}
    assert MaraConfig.model_validate(test).roles == MaraConfig.model_validate(prod).roles


def test_live_smoke_reports_each_model_and_fails_on_any(monkeypatch, capsys):
    import sys
    from pathlib import Path

    from mara.providers.base import STOP_END, STOP_REFUSAL, RawReply

    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    import live_smoke

    answers = {"claude-reviewer": RawReply(STOP_END, structured={"answer": 5, "note": "ok"}, served_model="anthropic.claude-haiku-4-5"),
               "gemini-reviewer": RawReply(STOP_END, answer_text='{"answer": 5, "note": "ok"}'),
               "glm-reviewer": RawReply(STOP_REFUSAL)}

    class Fake:
        def __init__(self, spec):
            self.spec = spec

        def complete(self, **kw):
            assert kw["schema"] == live_smoke.SCHEMA and kw["role"] == "smoke"
            return answers[self.spec.name]

    monkeypatch.setattr(live_smoke, "make_provider", Fake)
    monkeypatch.delenv("AWS_MODEL", raising=False)
    monkeypatch.setattr(sys, "argv", ["live_smoke.py"])
    assert live_smoke.main() == 1
    out = capsys.readouterr().out
    assert "PASS  claude-reviewer" in out and HAIKU in out and "FAIL  glm-reviewer" in out and "refusal" in out
    assert "2/3 models answered" in out and "mara.test.yaml" in out
    answers["glm-reviewer"] = RawReply(STOP_END, answer_text='{"answer": 5, "note": "ok"}')
    assert live_smoke.main() == 0


def test_live_smoke_reports_a_provider_it_cannot_build_and_goes_on(monkeypatch, capsys):
    import sys
    from pathlib import Path

    from mara.providers.base import STOP_END, ProviderConfigError, RawReply

    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    import live_smoke

    built = []

    class Fake:
        def __init__(self, spec):
            built.append(spec.name)
            if spec.name == "gemini-reviewer":  # not the last model, so the one after it shows the run went on
                raise ProviderConfigError("ca_bundle ~/.mara/internal-ca.pem does not exist")

        def complete(self, **kw):
            return RawReply(STOP_END, answer_text='{"answer": 5, "note": "ok"}')

    monkeypatch.setattr(live_smoke, "make_provider", Fake)
    monkeypatch.delenv("AWS_MODEL", raising=False)
    monkeypatch.setattr(sys, "argv", ["live_smoke.py"])
    assert live_smoke.main() == 1
    lines = capsys.readouterr().out.splitlines()
    assert built == ["claude-reviewer", "gemini-reviewer", "glm-reviewer"]
    assert [ln.split()[:2] for ln in lines[:3]] == [["PASS", "claude-reviewer"], ["FAIL", "gemini-reviewer"], ["PASS", "glm-reviewer"]]
    assert "ca_bundle ~/.mara/internal-ca.pem does not exist" in lines[1]
    assert lines[3].startswith("2/3 models answered")


def test_live_smoke_never_sends_a_prompt_twice_so_a_caching_gateway_cannot_answer_from_its_cache(monkeypatch, capsys):
    """Each call asks the same question with a random tag, so no two calls of these runs send the same prompt: a
    gateway that answers a repeated request from its response cache (LiteLLM's) would report a model never called."""
    import sys
    from pathlib import Path

    from mara.providers.base import STOP_END, RawReply

    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    import live_smoke

    sent = []

    class Fake:
        def __init__(self, spec):
            self.name = spec.name

        def complete(self, **kw):
            sent.append((self.name, kw["user"]))
            return RawReply(STOP_END, answer_text='{"answer": 5, "note": "ok"}')

    monkeypatch.setattr(live_smoke, "make_provider", Fake)
    monkeypatch.delenv("AWS_MODEL", raising=False)
    monkeypatch.setattr(sys, "argv", ["live_smoke.py"])
    assert live_smoke.main() == 0 and live_smoke.main() == 0
    assert [name for name, _ in sent] == ["claude-reviewer", "gemini-reviewer", "glm-reviewer"] * 2
    assert all(user.startswith(live_smoke.USER) for _, user in sent), [user for _, user in sent]
    assert len({user for _, user in sent}) == 6, [user for _, user in sent]


def test_gemini_treats_null_token_counts_as_zero():
    body = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps(GOOD)}]}}],
            "usageMetadata": {"promptTokenCount": None, "candidatesTokenCount": None, "thoughtsTokenCount": None}}
    c = _call(_gemini(lambda req: httpx.Response(200, json=body)))
    assert c.data == GOOD and (c.input_tokens, c.output_tokens) == (0, 0)


def test_bedrock_keeps_extra_tool_use_blocks_in_aside_so_canary_screening_sees_them():
    canary = exchange.Canary()
    extra = SimpleNamespace(type="tool_use", name="other_tool", input={"note": canary.token})
    # alongside a valid submit_result call
    client, _ = _fake_client(stop_reason="tool_use", content=[_tool(GOOD), extra])
    c = _call(BedrockProvider(_bedrock_spec(), client=client))
    assert c.data == GOOD and canary.screen(c, ("findings",))[1] is True
    # and when no submit_result call was made at all
    client2, _ = _fake_client(stop_reason="tool_use", content=[SimpleNamespace(type="text", text=json.dumps(GOOD)), extra])
    c2 = _call(BedrockProvider(_bedrock_spec(), client=client2))
    assert c2.data == GOOD and canary.screen(c2, ("findings",))[1] is True
