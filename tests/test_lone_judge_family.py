"""docs/adr/0015-lone-judge-family.md: policy P4 admits a config's judge weights exactly when no lone judge family
(GLOSSARY.md) decides a jury outcome. The decisions are read from the jury itself (mara.scoring.jury.score), on every
finding the panel's reviewers can find and every set of its independent judges whose votes can come in, of panels and
gate settings drawn from a fixed seed."""

from __future__ import annotations

import itertools
import random

import pytest

from mara.config import MaraConfig
from mara.schemas import ModelFamily
from tests import scored_rows

POOL = [ModelFamily.ANTHROPIC, ModelFamily.DEEPSEEK, ModelFamily.NEMOTRON, ModelFamily.MISTRAL, ModelFamily.LLAMA,
        ModelFamily.GEMINI]
WEIGHTS = [0.25 * i for i in range(1, 9)]  # 0.25 to 2.0


def _raw(judges: list[ModelFamily], reviewers: list[ModelFamily], weights: dict[ModelFamily, float], **gate) -> dict:
    """The mock config with `reviewers` reviewing and `judges` judging, one mock model per family, each judge weighing
    what `weights` gives it, and the gate settings `gate` over the mock's."""
    raw = scored_rows.MOCK.model_dump(mode="json")
    raw["gate"] = {**raw["gate"], **gate}
    fams = sorted({*judges, *reviewers}, key=POOL.index)
    raw["models"] = [{"name": f"mock-{f.value}", "family": f.value, "provider": "mock", "model": f"mock-{f.value}",
                      "data_residency": "on_prem", "weight": weights.get(f, 1.0)} for f in fams]
    names = [f"mock-{f.value}" for f in reviewers]
    raw["roles"] = {"reviewers": names, "skeptic": names[0], "redteam": names[1],
                    "judges": [f"mock-{f.value}" for f in judges], "context": names[0]}
    if min(len(judges), len(reviewers)) < 3:
        raw["reduced_panel_reason"] = "a reduced panel the property is drawn over"
    return raw


def decided_alone(cfg: MaraConfig) -> list[str]:
    """Each finding on which a lone judge family decides the jury outcome under `cfg`. For every set of reviewer families
    that can have found it (its finders) and every set of at least two judge families independent of it that can vote
    on it (the others' replies voided), each family of that set voting in both passes the other way from all the others:
    the outcome the jury gives when it is the one the lone family voted for (accepted on its true positive, rejected or
    dropped on its false positive, with no human)."""
    judges = [cfg.model_by_name(n).family for n in cfg.roles.judges]
    reviewers = sorted({cfg.model_by_name(n).family for n in cfg.roles.reviewers}, key=POOL.index)
    out, seen = [], set()
    for finders in (c for k in range(1, len(reviewers) + 1) for c in itertools.combinations(reviewers, k)):
        independent = [f for f in judges if f not in finders]
        for voting in (c for k in range(2, len(independent) + 1) for c in itertools.combinations(independent, k)):
            if voting in seen:  # the same judges voting decide the same, whoever found it
                continue
            seen.add(voting)
            (finding,) = scored_rows.found_by([scored_rows.finding("F-1")], *finders)
            for lone, (lone_vote, other_vote) in itertools.product(
                    voting, [("true_positive", "false_positive"), ("false_positive", "true_positive")]):
                votes = scored_rows.votes("F-1", {f: lone_vote if f == lone else other_vote for f in voting})
                (row,) = scored_rows.score([finding], votes, cfg=cfg).rows
                if (row.accepted if lone_vote == "true_positive" else not row.accepted and not row.needs_human):
                    out.append(f"{lone.value} {lone_vote} against {[f.value for f in voting if f != lone]}, "
                               f"found by {[f.value for f in finders]}")
    return out


def _admitted(raw: dict) -> bool:
    try:
        MaraConfig.model_validate(raw)
    except ValueError as e:
        assert "P4 gate-bounds" in str(e), str(e)
        return False
    return True


def test_p4_admits_judge_weights_exactly_when_no_lone_judge_family_decides():
    """Over panels of two to five judge families and two to four reviewer families, overlapping as they fall, their
    weights from 0.25 to 2.0, and the accept threshold, the agreement threshold and the quorum within P4's other bounds.
    Each panel is read on every finding its reviewers can find and every set of its judges that can vote on it, some
    thousands of cases in all. The self-family discount weighs no vote of those cases, and finder corroboration needs
    every independent judge to vote true positive, so neither can let a lone judge family decide, and both keep the
    mock's settings (finder corroboration off, the discount 0.5)."""
    rng = random.Random(652)
    seen = {True: 0, False: 0}
    for _ in range(250):
        judges = rng.sample(POOL, rng.randint(2, 5))
        reviewers = rng.sample(POOL, rng.randint(2, 4))
        weights = {f: rng.choice(WEIGHTS) for f in judges}
        gate = {"accept_threshold": rng.choice([0.51, 0.55, 0.6, 0.65, 0.6667]),
                "human_threshold_alpha": rng.choice([0.3, 0.4, 0.55, 0.7]), "min_independent_judges": rng.choice([2, 3, 4])}
        raw = _raw(judges, reviewers, weights, **gate)
        decided = decided_alone(MaraConfig.model_validate(raw, context={"skip_policies": True}))
        admitted = _admitted(raw)
        seen[admitted] += 1
        assert admitted == (not decided), (f"judges {[f.value for f in judges]}, reviewers {[f.value for f in reviewers]}, "
                                           f"weights { {f.value: w for f, w in weights.items()} }, gate {gate}: admitted={admitted}, "
                                           f"decided alone: {decided[:3]}")
    assert seen[True] > 25 and seen[False] > 25, seen  # the draws reach both sides


@pytest.mark.parametrize("judges", [3, 4, 5])
def test_equal_weights_let_no_lone_judge_family_decide(judges):
    """However the panel's reviewers and judges overlap, equal weights are admitted (docs/adr/0012-gate-bounds.md sets the
    accept threshold's upper bound so that two independent judges against one decide the way the two vote)."""
    for fams in itertools.combinations(POOL[:5], judges):
        for reviewers in itertools.combinations(POOL[:5], 3):
            raw = _raw(list(fams), list(reviewers), {})
            assert _admitted(raw) and not decided_alone(MaraConfig.model_validate(raw)), (fams, reviewers)
