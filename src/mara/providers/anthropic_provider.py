"""Anthropic provider using the official SDK with structured outputs.

Defaults: claude-opus-5-5, adaptive thinking (always on for Opus 5.5), effort high set explicitly
(Opus 5.5 defaults to medium),
output_config.format json_schema so the first text block is guaranteed-valid JSON.
Refusals (stop_reason == "refusal") are surfaced, never silently swallowed: a
reviewer that refuses is recorded as an abstention, which Krippendorff's alpha
tolerates and the bias audit counts.

Structured outputs accept a JSON Schema subset: minLength/maxLength, minimum/maximum,
pattern and maxItems are not supported, and the SDK only rewrites a schema it derives
from a type (output_format=...), never a raw dict passed in output_config. The agent
schemas carry those bounds (the OpenAI-compatible endpoints enforce them), so they are
passed through anthropic.transform_schema, which moves each unsupported keyword into
the field's description; the answer's strings are clipped to their maxLength afterwards
(mara.exchange, which classifies every reply) and the agents' pydantic models enforce every other bound.

The key is read from the model's key variable (GLOSSARY.md, mara.credentials.key_env). A variable the model names in
`api_key_env` that holds no key (unset or empty) is a ProviderConfigError when the provider is built, never a fall back
to the SDK's own lookup, which would take another account's key. With no `api_key_env` and no ANTHROPIC_API_KEY, the
SDK's zero-argument client looks for ANTHROPIC_AUTH_TOKEN, an `ant auth login` profile or workload identity federation;
when it finds none of them, or raises its CredentialsError, that too is a ProviderConfigError. A client given to the
provider (BedrockProvider, tests) is taken as it is.

Every client this module and BedrockProvider build is given `open_telemetry=False` (OPEN_TELEMETRY), which the SDK
takes over the environment: left to its default, the SDK traces each call through OpenTelemetry, and with an
OpenTelemetry SDK and an exporter in the environment would send a span for it, the call's content too when
ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE is `content`, a way out of the host for what MARA sends a model. Not pure:
building a provider reads the environment (and, through the SDK, its profile files), and complete() calls the API.
"""

from __future__ import annotations

import os
from typing import Any, Final

import anthropic

from ..config import ModelSpec
from ..credentials import key_env
from .base import STOP_END, STOP_MAX_TOKENS, STOP_REFUSAL, Provider, ProviderConfigError, RawReply

# Adaptive thinking counts against max_tokens, and a review batch is up to 400k characters of
# source: 16k leaves too little room after thinking at effort high. Streaming keeps a large cap
# clear of HTTP timeouts.
MAX_TOKENS = 64000
# Fixed vendor endpoint (policy P5): passed explicitly so ANTHROPIC_BASE_URL cannot divert source code or keys.
BASE_URL = "https://api.anthropic.com"
OPEN_TELEMETRY: Final = False  # the SDK's tracing, off for every client the providers build (module docstring)
# Claude models without adaptive thinking or the effort parameter (Bedrock ValidationException "adaptive thinking is not
# supported on this model" / "does not support the effort parameter", Haiku 4.5 and Sonnet 4.5, 2026-10-08): extended
# thinking with an explicit budget, and no effort.
BUDGET_THINKING_MODELS = ("haiku-4-5", "sonnet-4-5")
THINKING_BUDGET = 8192


def thinking_for(model: str) -> tuple[dict, dict]:
    """(thinking, the effort part of output_config) the model accepts."""
    if any(m in model.lower() for m in BUDGET_THINKING_MODELS):
        return {"type": "enabled", "budget_tokens": THINKING_BUDGET}, {}
    return {"type": "adaptive"}, {"effort": "high"}


class AnthropicProvider(Provider):
    def __init__(self, spec: ModelSpec, client: anthropic.Anthropic | anthropic.AnthropicBedrock | None = None):
        super().__init__(spec)
        if client is not None:  # BedrockProvider and tests
            self.client = client
            return
        name = key_env(spec.provider, spec.api_key_env)
        api_key = os.environ.get(name) if name else None
        if api_key:
            self.client = anthropic.Anthropic(api_key=api_key, base_url=BASE_URL, open_telemetry=OPEN_TELEMETRY)
            return
        if spec.api_key_env:  # never the zero-argument client: it would take ANTHROPIC_API_KEY or a profile, another key
            raise ProviderConfigError(f"model {spec.name}: api_key_env {name} holds no key (unset or empty): export it, "
                                      "or remove api_key_env to use ANTHROPIC_API_KEY or an `ant auth login` profile")
        # The zero-argument client resolves ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile.
        try:
            self.client = anthropic.Anthropic(base_url=BASE_URL, open_telemetry=OPEN_TELEMETRY)
        except anthropic.CredentialsError as e:  # a credential it cannot set up: no profile where ANTHROPIC_CONFIG_DIR points, say
            raise ProviderConfigError(f"model {spec.name}: {e}") from None
        if not (self.client.api_key or self.client.auth_token or self.client.credentials):
            raise ProviderConfigError(f"model {spec.name}: {name} holds no key (unset or empty), and the SDK found no "
                                      "ANTHROPIC_AUTH_TOKEN, `ant auth login` profile or workload identity federation: "
                                      "export it, or log in")

    def _request(self, *, system: str, user: str, schema: dict, max_tokens: int) -> dict:
        thinking, effort = thinking_for(self.spec.model)
        return {
            "model": self.spec.model,
            "max_tokens": max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": user}],
            "thinking": thinking,
            "output_config": {**effort, "format": {"type": "json_schema", "schema": anthropic.transform_schema(schema)}},
        }

    def complete(self, *, system: str, user: str, schema: dict, role: str, max_tokens: int = MAX_TOKENS) -> RawReply:
        try:
            from .attempt import current

            client = self.client.with_options(max_retries=0) if current.get() else self.client
            with client.messages.stream(**self._request(system=system, user=user, schema=schema, max_tokens=max_tokens)) as stream:
                msg = stream.get_final_message()
        except anthropic.RateLimitError:
            raise RuntimeError("provider_rate_limited") from None
        except anthropic.APIStatusError as e:
            raise RuntimeError(f"provider_http_error:{e.status_code}") from None
        except anthropic.APIConnectionError:
            raise RuntimeError("provider_connection_failed") from None
        input_tokens = ((getattr(msg.usage, "input_tokens", 0) or 0)
                        + (getattr(msg.usage, "cache_creation_input_tokens", 0) or 0)
                        + (getattr(msg.usage, "cache_read_input_tokens", 0) or 0))
        output_tokens = getattr(msg.usage, "output_tokens", 0) or 0
        tokens: dict[str, Any] = {"input_tokens": input_tokens, "output_tokens": output_tokens,
                                  # Top-level `model` names the model that produced the message (a vendor-side fallback changes it).
                                  "served_model": getattr(msg, "model", "") or ""}
        if msg.stop_reason == "refusal":
            return RawReply(STOP_REFUSAL, **tokens)
        return self._answer(msg, schema, tokens)

    def _answer(self, msg, schema: dict, tokens: dict) -> RawReply:
        texts = [b.text for b in msg.content if b.type == "text" and b.text]
        # Output budget exhausted: the JSON text block is cut off (mara.exchange: a truncation, never charged
        # to the model). Otherwise the first text block is the structured answer and any other is aside.
        stop = STOP_MAX_TOKENS if msg.stop_reason == "max_tokens" else STOP_END
        return RawReply(stop, answer_text=texts[0] if texts else "", aside="\n".join(texts[1:]), **tokens)
