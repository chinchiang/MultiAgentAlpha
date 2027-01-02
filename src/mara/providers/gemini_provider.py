"""Google Gemini through the Gemini API (generativelanguage.googleapis.com), plain httpx.

Structured output is requested with `responseMimeType: application/json` and `responseJsonSchema`;
the returned text is always re-validated by the caller. The key is sent in the `x-goog-api-key`
header, never in the URL, so it cannot end up in a proxy or access log. It is read from the model's key variable
(GLOSSARY.md, mara.credentials.key_env); one that holds no key (unset or empty) is a ProviderConfigError when the
provider is built, before any request. A client a test gives carries its own headers. Not pure: building a provider
reads the environment, and complete() calls the API.

Stop mapping (RawReply): `finishReason` MAX_TOKENS is the output limit even with empty text; a
blocked prompt (`promptFeedback.blockReason`) or a SAFETY / RECITATION / PROHIBITED_CONTENT /
BLOCKLIST / SPII finish is a refusal; mara.exchange classifies the rest (an empty answer is an empty reply).
Thought parts (thinking models) are skipped. A request waits at most the OpenAI-compatible
provider's CONNECT_TIMEOUT to connect, and the constructor's `timeout` in each other phase (write,
read, pool). Transient failures (timeouts, a connect timeout among them, and other transport
errors, 408, 429, 500, 502, 503, 504) are retried with the OpenAI-compatible provider's backoff, up
to its default number of attempts (MAX_ATTEMPTS): a Gemini model sets no max_attempts of its own.

Data handling: the paid Gemini API tier does not train on prompts but keeps them for a limited time
for abuse monitoring, so such a model is `vendor_api_retained` and policy P5 admits it only with a
`retention_approval_ref`.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx

from ..config import ModelSpec
from ..credentials import key_env
from .base import STOP_END, STOP_MAX_TOKENS, STOP_REFUSAL, Provider, ProviderConfigError, RawReply
from .openai_compatible import CONNECT_TIMEOUT, MAX_ATTEMPTS, RETRY_STATUSES, retry_delay

API_BASE = "https://generativelanguage.googleapis.com/v1beta"
# Thinking counts against maxOutputTokens (thoughtsTokenCount): 16000 left a reviewer over a 400k-character
# batch, or a judge pass, too little room to answer - the other providers raised their caps for the same reason.
MAX_TOKENS = 32768
REFUSAL_FINISHES = frozenset({"SAFETY", "RECITATION", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY"})


class GeminiProvider(Provider):
    def __init__(self, spec: ModelSpec, timeout: float = 600.0, client: httpx.Client | None = None,
                 max_attempts: int = MAX_ATTEMPTS, sleep: Callable[[float], None] = time.sleep):
        super().__init__(spec)
        self.max_attempts, self.sleep = max(1, max_attempts), sleep
        if client is not None:  # for tests (httpx.MockTransport): they give the client its headers
            self._owns_client = False
            self.client = client
            return
        name = key_env(spec.provider, spec.api_key_env) or ""
        key = os.environ.get(name, "")
        if not key:  # a request with no x-goog-api-key header would only be refused by the API
            named = "api_key_env " if spec.api_key_env else ""
            raise ProviderConfigError(f"model {spec.name}: {named}{name} holds no key (unset or empty): export it, "
                                      "or name the variable that holds it in api_key_env")
        self._owns_client = True
        self.client = httpx.Client(base_url=API_BASE, headers={"x-goog-api-key": key},
                                   timeout=httpx.Timeout(timeout, connect=CONNECT_TIMEOUT))

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def complete(self, *, system: str, user: str, schema: dict, role: str, max_tokens: int = MAX_TOKENS) -> RawReply:
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0.0, "maxOutputTokens": max_tokens,
                                 "responseMimeType": "application/json", "responseJsonSchema": schema},
        }
        path = f"/models/{quote(self.spec.model, safe='')}:generateContent"
        for attempt in range(1, self.max_attempts + 1):
            if attempt > 1:
                from .attempt import current

                if reserve := current.get():
                    reserve()
            last = attempt == self.max_attempts
            try:
                from .attempt import post

                r = post(self.client, path, body)
            except httpx.HTTPError:
                if last:
                    raise RuntimeError("provider_connection_failed") from None
                self.sleep(retry_delay(attempt, None))
                continue
            if r.status_code in RETRY_STATUSES and not last:
                self.sleep(retry_delay(attempt, r.headers.get("retry-after")))
                continue
            break
        if r.status_code >= 400:
            raise RuntimeError(f"provider_http_error:{r.status_code}")
        try:
            payload = r.json()
            if not isinstance(payload, dict):
                raise ValueError("payload must be an object")
            usage = payload.get("usageMetadata")
            candidates = payload.get("candidates")
            prompt_fb = payload.get("promptFeedback")
            if not ((usage is None or isinstance(usage, dict))
                    and (candidates is None or isinstance(candidates, list))
                    and (prompt_fb is None or isinstance(prompt_fb, dict))):
                raise ValueError("malformed top-level fields")
            usage = usage or {}
            candidates = candidates or []
            blocked = (prompt_fb or {}).get("blockReason")
        except (ValueError, AttributeError):
            raise RuntimeError("provider_malformed_payload") from None
        tokens: dict[str, Any] = {"input_tokens": usage.get("promptTokenCount") or 0,
                  "output_tokens": (usage.get("candidatesTokenCount") or 0) + (usage.get("thoughtsTokenCount") or 0),
                  # the model version that answered, e.g. an alias resolved to a dated release
                  "served_model": str(payload.get("modelVersion") or "")[:200]}
        if blocked:
            return RawReply(STOP_REFUSAL, **tokens)
        if not candidates:
            return RawReply(STOP_END, answer_text="", **tokens)
        try:
            cand = candidates[0]
            if not isinstance(cand, dict):
                raise ValueError("candidate must be an object")
            finish = cand.get("finishReason", "")
            content = cand.get("content")
            if content is not None and not isinstance(content, dict):
                raise ValueError("content must be an object")
            parts = (content or {}).get("parts")
            if parts is not None and not isinstance(parts, list):
                raise ValueError("parts must be a list")
            text = "".join(p.get("text", "") for p in (parts or []) if isinstance(p, dict) and not p.get("thought"))
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise RuntimeError("provider_malformed_payload") from None
        if finish == "MAX_TOKENS":
            # the output budget ran out (thinking models may spend it before any text): never a refusal
            return RawReply(STOP_MAX_TOKENS, answer_text=text, **tokens)
        if finish in REFUSAL_FINISHES:
            return RawReply(STOP_REFUSAL, answer_text=text, **tokens)
        return RawReply(STOP_END, answer_text=text, **tokens)
