"""Whether an openai_compatible model's context window holds a review's largest prompt (mara.context_window), and the
pipeline's L2 line for each model that reads the bundle: a warning when it does not, never a refusal."""

from __future__ import annotations

from pathlib import Path

import pytest

from mara.config import load_config
from mara.context.repo_map import bundle_cost
from mara.pipeline import Pipeline
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]
FIXTURE, SARIF = ROOT / "fixtures" / "vuln-sample", ROOT / "fixtures" / "vuln-sample-sarif"


@pytest.mark.parametrize("chars, expected", [
    (0, 4096),
    (28, 10 + 4096),
    (29, 11 + 4096),  # a part of a token is a token
    (323_808, 115_646 + 4096),  # the live review of 2026-12-07: 112,637 tokens sent
    (400_000, 142_858 + 4096),  # a full batch (repo_map.MAX_TOTAL_CHARS)
])
def test_the_tokens_a_prompt_needs_are_its_bundle_characters_over_2_8_and_room_for_the_reply(chars, expected):
    from mara.context_window import needed_tokens

    assert needed_tokens(chars) == expected


def test_each_model_asked_gets_one_line_a_warning_only_where_the_window_is_too_small():
    from mara.context_window import Window, lines

    need = 115_646 + 4096
    said = lines([Window("nemotron-reviewer", True, 38_656), Window("glm-reviewer", True, need),
                  Window("big-reviewer", True, 131_072), Window("lmstudio-quiet", True, None),
                  Window("claude-reviewer", False, None)], 323_808)
    assert said == [
        f"L2: context window: nemotron-reviewer loads 38,656 tokens, the largest prompt needs about {need:,} "
        "(323,808 bundle characters): its calls on that batch may fail with provider_context_exceeded:400",
        f"L2: context window: glm-reviewer loads {need:,} tokens, the largest prompt needs about {need:,}",
        f"L2: context window: big-reviewer loads 131,072 tokens, the largest prompt needs about {need:,}",
        "L2: context window: lmstudio-quiet did not say its context window "
        "(vLLM's /v1/models, LM Studio's /api/v0/models)",
    ], "a provider that is never asked (not openai_compatible) and says nothing has no line"


def _review(tmp_path, monkeypatch, windows: dict[str, int | None]):
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    pipe = Pipeline(cfg, mock_fixtures=str(ROOT / "fixtures" / "mock-responses"), out_dir=tmp_path / "out")
    asked: list[str] = []
    for name, provider in pipe.providers.items():
        def window(name=name):
            asked.append(name)
            return windows.get(name)
        monkeypatch.setattr(provider, "context_window", window)
    pipe.run(FIXTURE, sarif_dir=SARIF, provider_mode="mock")
    return pipe, cfg, asked


def _chars() -> int:
    from mara.context.repo_map import build_context

    ctx = build_context(FIXTURE)
    return max(sum(bundle_cost(p, t) for p, t in b.content.items()) for b in ctx.batches())


def test_a_review_asks_each_model_that_reads_the_bundle_once_and_warns_of_a_window_too_small(tmp_path, monkeypatch):
    """The reviewers and the context model read the bundle; the skeptic, the red team and the judges do not and are not
    asked. A window too small is a line of the log, and the review goes on: every reviewer is still called."""
    from mara.context_window import needed_tokens

    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    small, big = cfg.roles.reviewers[0], cfg.roles.reviewers[1]
    pipe, cfg, asked = _review(tmp_path, monkeypatch, {small: 1_000, big: 10**6})
    readers = list(dict.fromkeys([*cfg.roles.reviewers, *([cfg.roles.context] if cfg.roles.context else [])]))
    assert sorted(asked) == sorted(readers), "each model that reads the bundle, once"
    need = needed_tokens(_chars())
    window_lines = [line for line in pipe.log if line.startswith("L2: context window: ")]
    assert window_lines == [
        f"L2: context window: {small} loads 1,000 tokens, the largest prompt needs about {need:,} ({_chars():,} bundle "
        "characters): its calls on that batch may fail with provider_context_exceeded:400",
        f"L2: context window: {big} loads 1,000,000 tokens, the largest prompt needs about {need:,}",
    ]
    family = next(m.family.value for m in cfg.models if m.name == small)
    assert any(line.startswith("L2: ") and f" × {family}: " in line and "finding(s)" in line for line in pipe.log), \
        "the small model still reviews"


def test_a_review_that_sends_nothing_asks_no_model(tmp_path, monkeypatch):
    """No context window is asked when no reviewer call is made: here, an exchange limit of 0."""
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    cfg = cfg.model_copy(update={"limits": cfg.limits.model_copy(update={"max_exchanges": 0})})
    pipe = Pipeline(cfg, mock_fixtures=str(ROOT / "fixtures" / "mock-responses"), out_dir=tmp_path / "out")
    asked: list[str] = []
    for name, provider in pipe.providers.items():
        monkeypatch.setattr(provider, "context_window", lambda name=name: asked.append(name))
    pipe.run(FIXTURE, sarif_dir=SARIF, provider_mode="mock")
    assert asked == [] and not any(line.startswith("L2: context window: ") for line in pipe.log)
