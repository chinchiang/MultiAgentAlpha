"""Estimate full review coverage and initial exchanges locally without running providers."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.config import MaraConfig, load_config  # noqa: E402
from mara.context.repo_map import build_context  # noqa: E402
from mara.context.snapshot import content_store  # noqa: E402
from mara.reviewer_round import planned_exchanges  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def estimate(target: Path, cfg: MaraConfig) -> dict[str, int | bool]:
    with content_store(cfg.limits.spool_context, target) as store:
        ctx = build_context(target, max_repository_chars=cfg.limits.max_repository_chars, store=store)
        calls = planned_exchanges(ctx, cfg)
        cap = cfg.limits.max_exchanges
        return {
            "included": len(ctx.content), "excluded": len(ctx.excluded), "omitted": len(ctx.omitted),
            "characters": sum(map(len, ctx.content.values())), "character_limit": ctx.repository_limit,
            "batches": sum(1 for _ in ctx.batches()), "initial_exchanges": calls,
            "complete": ctx.complete, "within_exchange_limit": cap is None or calls <= cap,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    args = parser.parse_args()
    plan = estimate(args.target, load_config(args.config, Workspace(ROOT)))
    print(json.dumps(plan, sort_keys=True))
    return 0 if plan["complete"] and plan["within_exchange_limit"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
