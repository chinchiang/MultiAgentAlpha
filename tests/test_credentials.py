"""mara.credentials.key_env: the one place that says which environment variable a model's key is read from.

The table is written out by hand (not derived from the module's own defaults), so it can disagree with the code.
"""

from __future__ import annotations

import os
import types
import typing

import pytest

from mara.config import ModelSpec
from mara.credentials import key_env
from tests.test_credential_guard import ANTHROPIC_SDK_VARIABLES  # the SDK's credential variables, from its source

PROVIDERS = typing.get_args(ModelSpec.model_fields["provider"].annotation)


@pytest.mark.parametrize("provider, api_key_env, expected", [
    # the vendor APIs have a default variable of their own
    ("anthropic", None, "ANTHROPIC_API_KEY"),
    ("anthropic", "", "ANTHROPIC_API_KEY"),
    ("gemini", None, "GEMINI_API_KEY"),
    ("gemini", "", "GEMINI_API_KEY"),
    # an explicit api_key_env wins, for every provider
    ("anthropic", "TEAM_ANTHROPIC_KEY", "TEAM_ANTHROPIC_KEY"),
    ("gemini", "GEMINI_TEST_KEY", "GEMINI_TEST_KEY"),
    ("openai_compatible", "GLM_LOCAL_KEY", "GLM_LOCAL_KEY"),
    ("bedrock", "ANY_KEY", "ANY_KEY"),
    # an openai_compatible endpoint has no default: it gets no key, never another vendor's
    ("openai_compatible", None, None),
    ("openai_compatible", "", None),
    # bedrock reads the AWS credential chain and mock needs none: no variable
    ("bedrock", None, None),
    ("mock", None, None),
])
def test_which_variable_a_models_key_is_read_from(provider, api_key_env, expected):
    assert key_env(provider, api_key_env) == expected


def test_every_provider_the_config_accepts_has_an_answer():
    """A provider added to ModelSpec makes this fail until the table above says what its key is."""
    for provider in PROVIDERS:
        key_env(provider, None)  # does not raise
    assert set(PROVIDERS) == {"anthropic", "bedrock", "gemini", "openai_compatible", "mock"}


def test_the_answer_does_not_depend_on_which_keys_are_set(monkeypatch):
    """The Anthropic key in the environment never becomes a self-hosted endpoint's key (it was sent to its base_url once)."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-secret")
    assert key_env("openai_compatible", None) is None
    assert key_env("openai_compatible", "") is None


# ------------------------------------------------------------------ the provider adapters ask it

def _spec(**kw) -> ModelSpec:
    d = {"name": "m", "family": "glm", "provider": "openai_compatible", "model": "m1",
         "base_url": "https://vllm.internal:8000/v1", "data_residency": "on_prem"}
    d.update(kw)
    return ModelSpec(**d)


def test_a_self_hosted_endpoint_is_not_sent_the_anthropic_key(monkeypatch):
    from mara.providers.openai_compatible import OpenAICompatibleProvider

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-secret")
    assert "authorization" not in OpenAICompatibleProvider(_spec()).client.headers


def test_the_anthropic_adapter_reads_its_default_or_the_named_variable(monkeypatch):
    import anthropic

    from mara.providers.anthropic_provider import BASE_URL, AnthropicProvider

    seen: list[dict] = []

    def client(**kw):  # the client with no api_key stands for one that found an `ant auth login` profile
        seen.append(kw)
        return types.SimpleNamespace(api_key=kw.get("api_key"), auth_token=None,
                                     credentials=None if "api_key" in kw else "a profile")

    monkeypatch.setattr(anthropic, "Anthropic", client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "default-key")
    monkeypatch.setenv("TEAM_ANTHROPIC_KEY", "team-key")
    AnthropicProvider(_anthropic_spec())
    AnthropicProvider(_anthropic_spec(api_key_env="TEAM_ANTHROPIC_KEY"))
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    AnthropicProvider(_anthropic_spec())  # nothing set: the SDK finds the profile itself
    assert seen == [
        {"api_key": "default-key", "base_url": BASE_URL, "open_telemetry": False},
        {"api_key": "team-key", "base_url": BASE_URL, "open_telemetry": False},
        {"base_url": BASE_URL, "open_telemetry": False},
    ]




def _anthropic_spec(**kw) -> ModelSpec:
    return _spec(name="claude-reviewer", family="anthropic", provider="anthropic", model="claude-opus-5-5", base_url=None,
                 data_residency="vendor_api_zdr", **kw)


def _set_or_unset(monkeypatch, name, value):
    if value is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_the_anthropic_adapter_refuses_a_named_key_variable_that_holds_no_key_and_never_falls_back(monkeypatch, value):
    """A key variable the model names that holds no key is a ProviderConfigError naming the model and the variable,
    raised when the provider is built: never the zero-argument client, which would take ANTHROPIC_API_KEY or a profile,
    another account's key."""
    import anthropic

    from mara.providers.anthropic_provider import AnthropicProvider
    from mara.providers.base import ProviderConfigError

    seen: list[dict] = []

    def client(**kw):  # as the SDK's zero-argument client would: it takes ANTHROPIC_API_KEY
        seen.append(kw)
        return types.SimpleNamespace(api_key=kw.get("api_key", os.environ.get("ANTHROPIC_API_KEY")), auth_token=None, credentials=None)

    monkeypatch.setattr(anthropic, "Anthropic", client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "default-key")
    _set_or_unset(monkeypatch, "TEAM_ANTHROPIC_KEY", value)
    with pytest.raises(ProviderConfigError, match=r"^model claude-reviewer: api_key_env TEAM_ANTHROPIC_KEY holds no key"):
        AnthropicProvider(_anthropic_spec(api_key_env="TEAM_ANTHROPIC_KEY"))
    assert seen == []


def test_the_anthropic_adapter_refuses_when_the_sdk_finds_no_credential_and_takes_one_it_finds(monkeypatch, tmp_path):
    """With no api_key_env the zero-argument client looks for a credential itself (ANTHROPIC_API_KEY,
    ANTHROPIC_AUTH_TOKEN, a profile). One that finds none is a ProviderConfigError naming ANTHROPIC_API_KEY, raised when
    the provider is built; one that finds ANTHROPIC_AUTH_TOKEN builds."""
    from mara.providers.anthropic_provider import AnthropicProvider
    from mara.providers.base import ProviderConfigError

    for name in (*ANTHROPIC_SDK_VARIABLES, "ANTHROPIC_CONFIG_DIR", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))  # no profile on disk
    with pytest.raises(ProviderConfigError, match=r"^model claude-reviewer: ANTHROPIC_API_KEY holds no key"):
        AnthropicProvider(_anthropic_spec())
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "a-token")
    assert AnthropicProvider(_anthropic_spec()).client.auth_token == "a-token"


def test_the_anthropic_adapter_reports_the_sdks_credentials_error_as_a_provider_config_error(monkeypatch, tmp_path):
    """An ANTHROPIC_CONFIG_DIR that holds no profile makes the SDK raise its CredentialsError while the client is built:
    a ProviderConfigError with the SDK's message, so mara review prints one line, not a traceback."""
    from mara.providers.anthropic_provider import AnthropicProvider
    from mara.providers.base import ProviderConfigError

    for name in ANTHROPIC_SDK_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", str(tmp_path))
    with pytest.raises(ProviderConfigError, match=r"^model claude-reviewer: "):
        AnthropicProvider(_anthropic_spec())


def test_the_gemini_adapter_reads_its_default_or_the_named_variable(monkeypatch):
    from mara.providers.gemini_provider import GeminiProvider

    # built without validation: the spec's data_residency rules are not what is under test
    monkeypatch.setenv("GEMINI_API_KEY", "default-key")
    monkeypatch.setenv("GEMINI_TEST_KEY", "named-key")
    default = GeminiProvider(ModelSpec.model_construct(name="g", provider="gemini", model="m", api_key_env=None))
    named = GeminiProvider(ModelSpec.model_construct(name="g", provider="gemini", model="m", api_key_env="GEMINI_TEST_KEY"))
    assert default.client.headers["x-goog-api-key"] == "default-key"
    assert named.client.headers["x-goog-api-key"] == "named-key"


@pytest.mark.parametrize("api_key_env, name, shown", [(None, "GEMINI_API_KEY", "GEMINI_API_KEY"),
                                                      ("GEMINI_TEST_KEY", "GEMINI_TEST_KEY", "api_key_env GEMINI_TEST_KEY")],
                         ids=["default", "named"])
@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_the_gemini_adapter_refuses_a_key_variable_that_holds_no_key(monkeypatch, api_key_env, name, shown, value):
    """Its default variable or the one the model names, unset or empty: a ProviderConfigError naming the model and the
    variable, raised when the provider is built; not a provider built with no x-goog-api-key header."""
    from mara.providers.base import ProviderConfigError
    from mara.providers.gemini_provider import GeminiProvider

    _set_or_unset(monkeypatch, name, value)
    with pytest.raises(ProviderConfigError, match=rf"^model g: {shown} holds no key"):
        GeminiProvider(ModelSpec.model_construct(name="g", provider="gemini", model="m", api_key_env=api_key_env))


# ------------------------------------------------------------------ the evaluation asks it

def _target(provider: str, api_key_env: str = "", base_url: str = ""):
    from mara import model_eval as me

    return me.EvalTarget(family="x", name="x", model="m", provider=provider, base_url=base_url, api_key_env=api_key_env)


@pytest.mark.parametrize("target, expected_env", [
    (_target("anthropic"), {"ANTHROPIC_API_KEY": "$ANTHROPIC_API_KEY"}),
    (_target("anthropic", "TEAM_ANTHROPIC_KEY"), {"ANTHROPIC_API_KEY": "$TEAM_ANTHROPIC_KEY"}),
    (_target("gemini"), {"OPENAICOMPATIBLE_API_KEY": "$GEMINI_API_KEY"}),
    (_target("openai_compatible", "GLM_LOCAL_KEY", "https://x/v1"), {"OPENAICOMPATIBLE_API_KEY": "$GLM_LOCAL_KEY"}),
    (_target("openai_compatible", "", "https://x/v1"), {}),
    (_target("bedrock"), {}),
])
def test_garak_maps_the_key_variable_the_target_names_into_the_one_garak_reads(target, expected_env, monkeypatch):
    from mara import model_eval as me
    from mara.config import ModelEvalConfig

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    plan = me.invocations([target], ModelEvalConfig(garak_probes=["dan"]), "/tmp/out", "/data")
    # the variable garak reads, and the one its key is in as plan prints it
    env = {var: kv.shown for var, kv in plan.of(target.family, "garak")[0].key_variables.items()}
    assert env == expected_env


# ------------------------------------------------------------------ the workbench's environment page asks it

@pytest.mark.parametrize("provider, api_key_env, env_set, expected", [
    ("anthropic", None, {"ANTHROPIC_API_KEY": "v"}, {"kind": "env", "env": "ANTHROPIC_API_KEY", "present": True}),
    ("anthropic", "TEAM_ANTHROPIC_KEY", {}, {"kind": "env", "env": "TEAM_ANTHROPIC_KEY", "present": False}),
    ("gemini", None, {}, {"kind": "env", "env": "GEMINI_API_KEY", "present": False}),
    ("openai_compatible", "GLM_LOCAL_KEY", {"GLM_LOCAL_KEY": "v"}, {"kind": "env", "env": "GLM_LOCAL_KEY", "present": True}),
    # no variable named and no default: the page says so, even with another vendor's key set
    ("openai_compatible", None, {"ANTHROPIC_API_KEY": "v"}, {"kind": "env", "env": None, "present": False}),
    ("mock", None, {}, {"kind": "none", "env": None, "present": True}),
    ("bedrock", None, {"AWS_PROFILE": "p"}, {"kind": "aws_chain", "env": "AWS_PROFILE", "present": True}),
])
def test_the_environment_page_names_the_variable_never_its_value(provider, api_key_env, env_set, expected, monkeypatch):
    from mara.web.env import credential

    for name in ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "TEAM_ANTHROPIC_KEY", "GLM_LOCAL_KEY", "AWS_PROFILE", "AWS_ACCESS_KEY_ID"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env_set.items():
        monkeypatch.setenv(name, value)
    spec = ModelSpec.model_construct(name="m", provider=provider, model="m1", api_key_env=api_key_env)
    assert credential(spec) == expected


@pytest.mark.parametrize("target, expected", [
    (_target("anthropic"), "ANTHROPIC_API_KEY"),
    (_target("gemini"), "GEMINI_API_KEY"),
    (_target("gemini", "GEMINI_TEST_KEY"), "GEMINI_TEST_KEY"),
    (_target("openai_compatible", "GLM_LOCAL_KEY", "https://x/v1"), "GLM_LOCAL_KEY"),
    (_target("openai_compatible", "", "https://x/v1"), ""),
    (_target("bedrock"), ""),
])
def test_cyberseceval_takes_the_key_from_the_variable_the_target_names(target, expected, monkeypatch):
    """scripts/model_eval.py reads this variable for the CyberSecEval spec; "" means the target gets no key at all."""
    from mara import model_eval as me

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    assert me.target_key_env(target) == expected


# ------------------------------------------------------------------ whether the key variable is set, from a mapping

@pytest.mark.parametrize("provider, api_key_env, environ, expected", [
    ("anthropic", None, {"ANTHROPIC_API_KEY": "v"}, {"kind": "env", "env": "ANTHROPIC_API_KEY", "present": True}),
    ("gemini", "GEMINI_TEST_KEY", {"GEMINI_API_KEY": "v"}, {"kind": "env", "env": "GEMINI_TEST_KEY", "present": False}),
    ("openai_compatible", "GLM_LOCAL_KEY", {"GLM_LOCAL_KEY": ""}, {"kind": "env", "env": "GLM_LOCAL_KEY", "present": False}),
    ("openai_compatible", None, {"ANTHROPIC_API_KEY": "v"}, {"kind": "env", "env": None, "present": False}),
    ("mock", None, {}, {"kind": "none", "env": None, "present": True}),
    ("bedrock", None, {"AWS_PROFILE": "p"}, {"kind": "aws_chain", "env": "AWS_PROFILE", "present": True}),
    ("bedrock", None, {"AWS_ACCESS_KEY_ID": "k"}, {"kind": "aws_chain", "env": "AWS_PROFILE", "present": True}),
    ("bedrock", None, {}, {"kind": "aws_chain", "env": "AWS_PROFILE", "present": False}),
])
def test_whether_a_models_credential_is_present_reads_only_the_mapping_it_is_given(provider, api_key_env, environ, expected,
                                                                                  monkeypatch):
    """mara.credentials.credential reads the mapping it is given, not os.environ: a variable set in the process and
    absent from the mapping is not present, and an empty one holds no key."""
    from mara.credentials import credential

    for name in ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GEMINI_TEST_KEY", "GLM_LOCAL_KEY", "AWS_PROFILE", "AWS_ACCESS_KEY_ID"):
        monkeypatch.setenv(name, "in-the-process")
    assert credential(provider, api_key_env, environ) == expected
