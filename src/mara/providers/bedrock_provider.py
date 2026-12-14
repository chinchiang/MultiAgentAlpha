"""Claude on Amazon Bedrock, through the Anthropic SDK's Bedrock client.

Same refusal, max_tokens truncation and error handling as AnthropicProvider; the transport is
SigV4-signed calls to bedrock-runtime in `spec.region`, with credentials from the AWS default chain
(AWS_PROFILE / SSO, instance role, ...). `spec.model` is a Bedrock model or inference-profile id,
e.g. `global.anthropic.claude-opus-5-5`. Requires boto3 (the `bedrock` extra of the anthropic package).

The structured answer differs: Bedrock refuses `output_config.format` and a forced `tool_choice`
("tool" / "any") for Claude Opus 5 and 5.5 (ValidationException "Extra inputs are not permitted" /
"not supported for this model", verified 2026-10-07), so every call failed with HTTP 400. The
schema is therefore the input_schema of the one tool the model is told to call, with tool_choice
auto; `effort` and adaptive thinking are accepted as on the Anthropic API, except by the models that
have neither (Haiku 4.5, Sonnet 4.5: anthropic_provider.thinking_for sends a thinking budget). That JSON is not
grammar-constrained: the agents' pydantic models enforce it, exactly as for the OpenAI-compatible
endpoints. Text blocks and any extra tool calls around the call are kept as the reply's `aside`, so the canary check
sees them.

A credential failure - no credentials, an expired SSO session - is raised as the sanitised code
`provider_auth_failed`, so the agent layer records a provider error, never a refusal.

The client it builds has the SDK's OpenTelemetry tracing off, as AnthropicProvider's (that module's docstring says
why).
"""

from __future__ import annotations

import json

import anthropic

from ..config import ModelSpec
from .anthropic_provider import MAX_TOKENS, OPEN_TELEMETRY, AnthropicProvider, thinking_for
from .base import STOP_END, STOP_MAX_TOKENS, RawReply

SUBMIT_TOOL = "submit_result"
_BOTOCORE_CONNECTION_ERRORS = frozenset({
    "EndpointConnectionError",
    "ConnectTimeoutError",
    "ReadTimeoutError",
    "ConnectionClosedError",
    "ProxyConnectionError",
})
TOOL_INSTRUCTION = (f"Deliver your answer by calling the {SUBMIT_TOOL} tool exactly once. Its input is the complete JSON "
                    "object the instructions above describe. Do not put the answer in plain text.")


class BedrockProvider(AnthropicProvider):
    def __init__(self, spec: ModelSpec, client: anthropic.AnthropicBedrock | None = None):
        super().__init__(spec, client=client or anthropic.AnthropicBedrock(aws_region=spec.region, open_telemetry=OPEN_TELEMETRY))

    def _request(self, *, system: str, user: str, schema: dict, max_tokens: int) -> dict:
        req = super()._request(system=system, user=user, schema=schema, max_tokens=max_tokens)
        req["system"].append({"type": "text", "text": TOOL_INSTRUCTION})
        req["tools"] = [{"name": SUBMIT_TOOL, "description": "Submit the complete answer as one JSON object.",
                         "input_schema": anthropic.transform_schema(schema)}]
        req["tool_choice"] = {"type": "auto"}
        effort = thinking_for(self.spec.model)[1]
        if effort:
            req["output_config"] = effort
        else:
            req.pop("output_config")
        return req

    def complete(self, *, system: str, user: str, schema: dict, role: str, max_tokens: int = MAX_TOKENS) -> RawReply:
        try:
            return super().complete(system=system, user=user, schema=schema, role=role, max_tokens=max_tokens)
        except RuntimeError:
            raise
        except Exception as e:
            # botocore signals missing or expired credentials with its own exception types (NoCredentialsError,
            # TokenRetrievalError, UnauthorizedSSOTokenError ...); their messages may name the profile or the
            # cache path, so only the code leaves this layer
            if type(e).__module__.startswith("botocore"):
                if type(e).__name__ in _BOTOCORE_CONNECTION_ERRORS:
                    raise RuntimeError("provider_connection_failed") from None
                raise RuntimeError("provider_auth_failed") from None
            raise

    def _answer(self, msg, schema: dict, tokens: dict) -> RawReply:
        texts = [b.text for b in msg.content if b.type == "text" and b.text]
        call = next((b for b in msg.content if b.type == "tool_use" and b.name == SUBMIT_TOOL), None)
        extra_tools = [json.dumps({"name": b.name, "input": b.input}, ensure_ascii=False, default=str)
                       for b in msg.content if b.type == "tool_use" and b is not call]
        stop = STOP_MAX_TOKENS if msg.stop_reason == "max_tokens" else STOP_END
        if call is not None:
            # the tool input is the structured answer; one that is not a JSON object is an unparseable reply
            # (mara.exchange), and every text block or extra tool call around it is aside
            return RawReply(stop, structured=call.input if call.input is not None else "",
                            aside="\n".join([*texts, *extra_tools]), **tokens)
        # no tool call: the first text block may still be a bare JSON answer, any other block or tool call is aside
        return RawReply(stop, answer_text=texts[0] if texts else "", aside="\n".join([*texts[1:], *extra_tools]), **tokens)
