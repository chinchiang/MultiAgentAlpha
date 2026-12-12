"""Whether an openai_compatible model's context window holds a review's largest prompt, said before the bundle is sent
so that a window too small (a window truncation, GLOSSARY.md, or mara.providers.openai_compatible's
provider_context_exceeded:400) is known before the review spends its calls. An estimate, so it only warns: the pipeline
logs each line, and nothing is refused.

The prompt is estimated from the largest batch's bundle characters (mara.context.repo_map.bundle_cost) alone:
CHARS_PER_TOKEN characters to a token, a ratio measured on whole prompts and so folding in the system prompt and the
context view a reviewer is sent, and REPLY_TOKENS left for the reply. Pure.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import NamedTuple

# A live review of 2026-12-07 sent 112,637 prompt tokens for a batch of 323,808 bundle characters (2.87 to a token);
# a little under that, so the estimate errs high
CHARS_PER_TOKEN = 2.8
REPLY_TOKENS = 4096  # the least a reviewer's reply is left
MIN_BATCH_CHARS = 8_000  # floor so a tiny window never collapses batches to zero


def needed_tokens(batch_chars: int) -> int:
    """The context window a prompt of `batch_chars` bundle characters needs: its tokens, rounded up, and the reply's."""
    return math.ceil(batch_chars / CHARS_PER_TOKEN) + REPLY_TOKENS


class Window(NamedTuple):
    """What one model's provider said of its context window."""

    model: str
    asked: bool  # its provider asks the endpoint (Provider.asks_context_window)
    loaded: int | None  # the window in tokens; None when it was not asked or did not say


def batch_char_limit(windows: Sequence[Window], default_max: int) -> int:
    """Maximum bundle characters per batch so every reporting model's context window holds the prompt plus REPLY_TOKENS,
    clamped to [MIN_BATCH_CHARS, default_max]. Returns `default_max` when no model reports a smaller window."""
    loaded = [w.loaded for w in windows if w.loaded is not None and w.loaded > 0]
    if not loaded:
        return default_max
    budget = int(max(min(loaded) - REPLY_TOKENS, 0) * CHARS_PER_TOKEN)
    return max(MIN_BATCH_CHARS, min(default_max, budget))


def lines(windows: Sequence[Window], batch_chars: int) -> list[str]:
    """One log line per window in order: the window against what the largest prompt needs, with a warning when it is
    smaller; for a model whose endpoint was asked and said no window, that it did not say; for any other model with no
    window, no line."""
    need = needed_tokens(batch_chars)
    out = []
    for name, asked, loaded in windows:
        if loaded is None:
            if asked:
                out.append(f"L2: context window: {name} did not say its context window "
                           "(vLLM's /v1/models, LM Studio's /api/v0/models)")
            continue
        line = f"L2: context window: {name} loads {loaded:,} tokens, the largest prompt needs about {need:,}"
        if loaded < need:
            line += f" ({batch_chars:,} bundle characters): its calls on that batch may fail with provider_context_exceeded:400"
        out.append(line)
    return out
