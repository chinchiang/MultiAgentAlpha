"""Live smoke test: one small structured call per model of a configuration, against the real endpoints.

  python3 scripts/live_smoke.py [--config config/mara.test.yaml]

Defaults to config/mara.test.yaml, the production panel with Claude Haiku 4.5 in Claude's seat ($AWS_MODEL replaces it
when set): a connectivity test never needs Opus 5.5's cost. Each model is called once through MARA's own provider
(Bedrock tool route or structured output, the gateway's CA bundle, Gemini's header key), with the same JSON-schema
contract the agents use, and must answer 2 + 3 = 5. Each call's prompt carries a random 48-bit tag, so two calls all but
never send the same request, and a gateway with an exact-match response cache (LiteLLM's) cannot answer for a model it
never called. Not pure: it calls every model of the config. Exit 1 when any model fails; the line names the sanitised
provider code, why its provider cannot be built here (a configured CA bundle that is absent, say), or the outcome
(refused, truncated, wrong answer), never a key.

Its command line calls each model as a review would. smoke(spec, seconds=...) builds the provider through quick_provider
instead: each phase of the call waits at most `seconds`, connecting excepted where the openai_compatible and Gemini
adapters keep their CONNECT_TIMEOUT (10 s), and it is tried once, the spec left as it is. scripts/calibration_run.py
makes its Endpoint check (GLOSSARY.md) that way.
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.config import load_config  # noqa: E402
from mara.exchange import classify  # noqa: E402
from mara.providers import make_provider  # noqa: E402
from mara.providers.base import ProviderConfigError  # noqa: E402
from mara.workspace import Workspace  # noqa: E402

SCHEMA = {"type": "object", "additionalProperties": False, "required": ["answer", "note"],
          "properties": {"answer": {"type": "integer"}, "note": {"type": "string", "maxLength": 40}}}
SYSTEM = "You are a calculator. Reply with the JSON object the schema describes and nothing else."
USER = "What is 2 + 3? Put the number in `answer` and a short note in `note`."


def quick_provider(spec, seconds: float):
    if spec.provider == "openai_compatible":  # a copy: the config's spec is not edited
        return make_provider(spec.model_copy(update={"timeout_seconds": seconds, "max_attempts": 1}))
    if spec.provider == "gemini":
        from mara.providers.gemini_provider import GeminiProvider

        return GeminiProvider(spec, timeout=seconds, max_attempts=1)
    provider = make_provider(spec)
    if spec.provider in ("anthropic", "bedrock"):  # built again, given the SDK's client copied with the wait and no retry
        return type(provider)(spec, client=provider.client.with_options(timeout=seconds, max_retries=0))
    return provider


def smoke(spec, seconds: float | None = None) -> tuple[bool, str]:
    """(ok, one-line outcome) for one model."""
    t = time.monotonic()
    try:
        # the random tag of the module docstring
        user = f"{USER} (smoke check {uuid.uuid4().hex[:12]}; ignore this tag)"
        provider = make_provider(spec) if seconds is None else quick_provider(spec, seconds)
        c = classify(provider.complete(system=SYSTEM, user=user, schema=SCHEMA, role="smoke"), SCHEMA)
    except (RuntimeError, ProviderConfigError) as e:  # the providers' sanitised codes, or a provider that cannot be built here
        return False, f"{e} ({time.monotonic() - t:.1f} s)"
    took = f"{c.input_tokens}/{c.output_tokens} tokens, {time.monotonic() - t:.1f} s"
    served = f", served {c.served_model}" if c.served_model and c.served_model != spec.model else ""
    if c.kind != "ok" or not isinstance(c.data, dict):
        return False, f"{c.kind if c.kind != 'ok' else 'no JSON object'} ({took})"
    if c.data.get("answer") != 5:
        return False, f"wrong answer {c.data.get('answer')!r} ({took})"
    return True, f"ok{served} ({took})"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", type=Path, default=ROOT / "config" / "mara.test.yaml")
    a = ap.parse_args()
    cfg = load_config(a.config, Workspace.from_env())
    failed = 0
    for spec in cfg.models:
        ok, outcome = smoke(spec)
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {spec.name:18s} {spec.provider:17s} {spec.model}: {outcome}")
    print(f"{len(cfg.models) - failed}/{len(cfg.models)} models answered ({a.config})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
