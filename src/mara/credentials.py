"""Which environment variable a model's key is read from (its key variable, GLOSSARY.md), and whether an environment
holds it.

One answer for the provider adapters, the garak and CyberSecEval evaluation, and the workbench's environment page.
key_env names the variable and never reads it: reading (and what a missing key means) stays with each caller. A provider
with no default of its own - openai_compatible - gets no variable unless its `api_key_env` names one, so another
vendor's key (ANTHROPIC_API_KEY once went to a self-hosted base_url) is never the fallback. credential says whether a
model's credential is present in the environment mapping it is given, by the variable's name and never its value, for
the workbench's environment page, and credential_rows says it in words for `mara check-config`. Pure, standard library
only: no function reads os.environ.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any, NamedTuple

if TYPE_CHECKING:
    from .config import ModelSpec

# The vendor APIs' own variables. bedrock (the AWS credential chain) and mock need none.
VENDOR_KEY_ENV = {"anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY"}


def key_env(provider: str, api_key_env: str | None) -> str | None:
    """`api_key_env` when set, else the provider's own default; None when it has neither."""
    return api_key_env or VENDOR_KEY_ENV.get(provider)


# the variables of the AWS default chain credential() looks for, a profile or a key: `env` names the first,
# credential_rows both
AWS_CHAIN_ENV = ("AWS_PROFILE", "AWS_ACCESS_KEY_ID")


def credential(provider: str, api_key_env: str | None, environ: Mapping[str, str]) -> dict[str, Any]:
    """Which credential a model needs and whether `environ` holds it: `kind` "none" (mock), "aws_chain" (bedrock: either
    variable of AWS_CHAIN_ENV non-empty) or "env" (its key variable, `env` None when it has none, which is never
    present); a variable set to "" holds no key."""
    if provider == "mock":
        return {"kind": "none", "env": None, "present": True}
    if provider == "bedrock":
        return {"kind": "aws_chain", "env": AWS_CHAIN_ENV[0], "present": any(environ.get(n) for n in AWS_CHAIN_ENV)}
    name = key_env(provider, api_key_env)
    return {"kind": "env", "env": name, "present": bool(name and environ.get(name))}


class CredentialRow(NamedTuple):
    """One model's row of `mara check-config`'s credentials table: names and a status, never a value."""

    model: str
    variable: str  # "-" when there is none
    status: str  # "set", "not set", "none needed" or "none named"


def credential_rows(models: Iterable[ModelSpec], environ: Mapping[str, str]) -> list[CredentialRow]:
    """One row per model, in order: the variable "AWS_PROFILE or AWS_ACCESS_KEY_ID" for the AWS chain, "-" for none; the
    status "set" or "not set", "none needed" for a mock model and "none named" for a model with no key variable (an
    openai_compatible endpoint with no `api_key_env`, sent no key). "not set" says only that the variable is unset or
    empty: a direct Anthropic model with no `api_key_env` may still find an `ant auth login` profile, and a bedrock
    model an AWS profile or role the SDK finds on its own."""
    rows = []
    for m in models:
        c = credential(m.provider, m.api_key_env, environ)
        if c["kind"] == "none":
            rows.append(CredentialRow(m.name, "-", "none needed"))
        elif c["env"] is None:
            rows.append(CredentialRow(m.name, "-", "none named"))
        else:
            variable = " or ".join(AWS_CHAIN_ENV) if c["kind"] == "aws_chain" else c["env"]
            rows.append(CredentialRow(m.name, variable, "set" if c["present"] else "not set"))
    return rows
