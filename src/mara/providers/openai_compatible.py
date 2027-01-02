"""Provider for models exposing an OpenAI-compatible /v1/chat/completions endpoint: self-hosted servers (vLLM, NVIDIA
NIM, SGLang) for the weights that run inside the organisation's perimeter (GLM, DeepSeek, Nemotron), and OpenAI's own
API for an OpenAI model, a vendor host policy P5 holds to `vendor_api_hosts`. Plain httpx; no vendor SDK required.

The output limit is sent in the field the model's `output_limit_param` names: `max_tokens`, as every self-hosted server
reads it, by default, or `max_completion_tokens`, which OpenAI's API reads for its newer models. The request carries
`temperature` 0.0, unless the model's `send_temperature` is false: an OpenAI reasoning model may refuse a custom one.

Structured output is requested via `response_format: json_schema` where the server
supports it; the returned text is always re-validated by the caller. String `maxLength` is not
sent as a constraint: a grammar-constrained decoder enforces it by cutting the string off
mid-sentence, and the model then closes the whole answer early (GLM-5.3 as skeptic, 2026-10-07:
one verdict for two findings, every time). The bound travels in the description and is applied
to the answer afterwards (mara.exchange), so the caller sees the same shape strict decoding
promises. `strict_schema: false` turns the constrained decoding off for a model that answers
worse under it (GLM-5.3: an empty skeptic list after ~15k reasoning tokens, three times out of
three; with the schema as guidance only, every finding answered); a single ```json fence is tolerated
for every family (mara.exchange).

Each request of complete() waits at most CONNECT_TIMEOUT to connect, and the model's `timeout_seconds` (ModelSpec) in
each other phase (write, read, pool): an endpoint that does not accept the connection fails each attempt within
CONNECT_TIMEOUT, a slow reply keeps its time. Transient failures (timeouts, a connect timeout among them, and other
transport errors, 408, 429, 500, 502, 503, 504, 529) are retried up to the model's `max_attempts` requests in all,
with exponential backoff plus jitter, or the server's Retry-After in seconds, capped at RETRY_AFTER_CAP. Any other
status is a configuration or request error and fails at once. After the last attempt the sanitised code is raised as
before, and the agent layer records it as a provider error, not a refusal. (The Anthropic SDK retries on its own, so
that provider adds nothing.)

The key is read from the model's key variable (GLOSSARY.md, mara.credentials.key_env), its `api_key_env`; with none the
request carries no key. A key variable that holds no key (unset or empty) is a ProviderConfigError when the provider is
built, before any request.

context_window() asks the endpoint the context window it serves the model with: vLLM's `max_model_len` in /models beside
/chat/completions, else LM Studio's `loaded_context_length` in /api/v0/models at the server's root. Each is one GET,
never retried, each of its phases (connect, read) waiting at most CONTEXT_WINDOW_TIMEOUT; nothing of the code is sent.

Not pure: building a provider reads the environment and the CA bundle's file, and complete() and context_window() call
the endpoint.
"""

from __future__ import annotations

import math
import os
import random
import ssl
import time
from collections.abc import Callable
from typing import Any

import certifi
import httpx

from ..config import OPENAI_COMPATIBLE_MAX_ATTEMPTS, ModelSpec
from ..credentials import key_env
from .base import STOP_END, STOP_MAX_TOKENS, STOP_REFUSAL, Provider, ProviderConfigError, RawReply, wire_schema

MAX_ATTEMPTS = OPENAI_COMPATIBLE_MAX_ATTEMPTS  # the Gemini adapter's fixed count (mara.providers.gemini_provider)
BACKOFF_BASE = 2.0  # seconds before the second attempt; doubled for each further one, plus up to 1 s of jitter
RETRY_AFTER_CAP = 30.0
RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504, 529})
# Reasoning models (GLM-5.3, DeepSeek) spend most of the budget thinking, and it counts against max_tokens:
# GLM as skeptic over six findings ran out at 16000 and finished at 13861 with room (2026-10-07). The
# gateway's models accept a 1M-token context, so a 400k-character batch plus this cap still fits.
MAX_TOKENS = 32768
# The error types a server gives a prompt its loaded context window cannot hold: llama.cpp's (LM Studio relays it) and
# OpenAI's. A 400 that names one is provider_context_exceeded:400; no other word of the body leaves here.
CONTEXT_EXCEEDED_TYPES = frozenset({"exceed_context_size_error", "context_length_exceeded"})
# The two answers context_window() reads, in order: the route beside /chat/completions or at the server's root, and the
# key of a model's entry that holds its window
WINDOW_ROUTES = (("models", "max_model_len"), ("/api/v0/models", "loaded_context_length"))
CONTEXT_WINDOW_TIMEOUT = 10.0
# The connect phase of each complete() request of this adapter and of the Gemini adapter, whatever their timeout for
# each other phase (write, read, pool); context_window()'s GETs wait CONTEXT_WINDOW_TIMEOUT in every phase
CONNECT_TIMEOUT = 10.0


def served_window(r: httpx.Response, model: str, key: str) -> int | None:
    """The positive whole number `key` holds in the entry of `model` under the 200 response's `data`; None for any other answer."""
    if r.status_code != 200:
        return None
    try:
        data = r.json().get("data")
    except (ValueError, AttributeError):
        return None
    for entry in data if isinstance(data, list) else []:
        if isinstance(entry, dict) and entry.get("id") == model:
            value = entry.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                return value
    return None


def context_exceeded(r: httpx.Response) -> bool:
    """Whether a 400's JSON body names its error as one of CONTEXT_EXCEEDED_TYPES, in its `type` or its `code`; a body
    that is not JSON, or whose error is not an object, is not."""
    try:
        error = r.json().get("error")
    except (ValueError, AttributeError):
        return False
    return isinstance(error, dict) and any(isinstance(v, str) and v in CONTEXT_EXCEEDED_TYPES
                                           for v in (error.get("type"), error.get("code")))


def retry_delay(attempt: int, retry_after: str | None) -> float:
    """Seconds to wait after failed attempt `attempt` (1-based): Retry-After seconds if given, else backoff."""
    if retry_after is not None:
        try:
            val = float(retry_after)
            if math.isfinite(val):
                return min(max(val, 0.0), RETRY_AFTER_CAP)
        except ValueError:
            pass  # an HTTP date or garbage: fall back to our own backoff
    return min(BACKOFF_BASE * 2 ** (attempt - 1) + random.random(), RETRY_AFTER_CAP)  # nosec B311 - jitter, not crypto


def _trust(ca_bundle: str | None) -> ssl.SSLContext | bool:
    """Verification stays on: the default trust (certifi, or SSL_CERT_FILE / SSL_CERT_DIR), plus the
    organisation's CA chain when the endpoint is signed by an internal CA (ModelSpec.ca_bundle). A configured CA
    bundle whose file is absent is a clear ProviderConfigError, not a FileNotFoundError from inside the TLS load."""
    if not ca_bundle:
        return True
    from ..workspace import resolve_user_path

    path = resolve_user_path(ca_bundle)
    if not path.exists():
        raise ProviderConfigError(f"ca_bundle {ca_bundle} ({path}) does not exist: export the internal CA chain to "
                                  "that path, or remove ca_bundle for a publicly trusted endpoint")
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or certifi.where())
    ctx.load_verify_locations(cafile=str(path))
    return ctx


class OpenAICompatibleProvider(Provider):
    asks_context_window = True

    def __init__(self, spec: ModelSpec, client: httpx.Client | None = None, sleep: Callable[[float], None] = time.sleep):
        super().__init__(spec)
        self.max_attempts, self.sleep = spec.max_attempts, sleep
        if not spec.base_url:
            raise ValueError(f"model {spec.name}: base_url required for openai_compatible provider")
        name = key_env(spec.provider, spec.api_key_env)
        key = os.environ.get(name, "") if name else ""
        if name and not key:
            # a key variable that holds no key would send no key header, and the endpoint answer 401
            raise ProviderConfigError(f"model {spec.name}: api_key_env {name} holds no key (unset or empty): export it, "
                                      "or remove api_key_env for an endpoint that needs no key")
        headers = ({spec.api_key_header: key} if spec.api_key_header else {"Authorization": f"Bearer {key}"}) if key else {}
        # `client` is for tests (httpx.MockTransport); production always builds its own from the spec.
        # An explicit transport switches off httpx's HTTP_PROXY/HTTPS_PROXY/ALL_PROXY handling (the
        # transport still honours SSL_CERT_FILE / SSL_CERT_DIR for an internal CA): these endpoints are
        # on-prem or a contracted vendor host (policy P5), and a proxy in between would receive the source
        # code - in cleartext for the loopback-only http:// case that ModelSpec approved as never leaving the host.
        self.client = client or httpx.Client(base_url=spec.base_url, headers=headers,
                                             timeout=httpx.Timeout(spec.timeout_seconds, connect=CONNECT_TIMEOUT),
                                             transport=httpx.HTTPTransport(verify=_trust(spec.ca_bundle)))

    def context_window(self) -> int | None:
        for route, key in WINDOW_ROUTES:
            # a route of its own is joined to base_url's path (/v1/models); an absolute one replaces it
            url = self.client.base_url.copy_with(path=route) if route.startswith("/") else route
            try:
                r = self.client.get(url, timeout=CONTEXT_WINDOW_TIMEOUT)
            except httpx.HTTPError:  # not reachable: no window, and no message leaks
                continue
            window = served_window(r, self.spec.model, key)
            if window is not None:
                return window
        return None

    def complete(self, *, system: str, user: str, schema: dict, role: str, max_tokens: int = MAX_TOKENS) -> RawReply:
        body = {
            "model": self.spec.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            self.spec.output_limit_param: max_tokens,
            "temperature": 0.0,
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": "mara", "schema": wire_schema(schema), "strict": self.spec.strict_schema}},
        }
        if not self.spec.send_temperature:
            del body["temperature"]
        for attempt in range(1, self.max_attempts + 1):
            if attempt > 1:
                from .attempt import current

                if reserve := current.get():
                    reserve()
            last = attempt == self.max_attempts
            try:
                from .attempt import post

                r = post(self.client, "/chat/completions", body)
            except httpx.HTTPError:  # connect/read timeouts, connection refused, protocol errors; no message leaks
                if last:
                    raise RuntimeError("provider_connection_failed") from None
                self.sleep(retry_delay(attempt, None))
                continue
            if r.status_code in RETRY_STATUSES and not last:
                self.sleep(retry_delay(attempt, r.headers.get("retry-after")))
                continue
            break
        if r.status_code == 400 and context_exceeded(r):
            raise RuntimeError("provider_context_exceeded:400")
        if r.status_code >= 400:
            raise RuntimeError(f"provider_http_error:{r.status_code}")
        try:
            payload = r.json()
            choice = payload["choices"][0]
            message = choice["message"]
            usage = payload.get("usage")
            if not (isinstance(choice, dict) and isinstance(message, dict) and (usage is None or isinstance(usage, dict))):
                raise ValueError("malformed choice, message or usage")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            # error-shaped or non-JSON body behind a 2xx; the body itself never reaches a log or report
            raise RuntimeError("provider_malformed_payload") from None
        text = message.get("content") or ""
        finish = choice.get("finish_reason", "")
        usage = usage or {}
        tokens: dict[str, Any] = {"input_tokens": usage.get("prompt_tokens") or 0, "output_tokens": usage.get("completion_tokens") or 0,
                  "served_model": str(payload.get("model") or "")[:200], "output_limit": max_tokens}
        if finish == "length":
            # The server stopped at the output limit, or at its context window below it (a window truncation, told by
            # mara.exchange from output_limit): the JSON is cut off, or never started when a reasoning
            # model spent the whole budget thinking (vLLM's reasoning parser then returns empty content).
            # A truncation even with empty text: never a refusal (mara.exchange).
            return RawReply(STOP_MAX_TOKENS, answer_text=text, **tokens)
        if finish == "content_filter" or (not text.strip() and message.get("refusal")):
            # a content filter, or a structured-output refusal: OpenAI's API answers one with no content and the
            # model's words in message.refusal, its finish reason stop
            return RawReply(STOP_REFUSAL, answer_text=text, **tokens)
        return RawReply(STOP_END, answer_text=text, **tokens)
