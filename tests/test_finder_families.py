"""A finding carries its finders once, as `Finding.finder_families`, which the reviewer round (mara.reviewer_round)
fills; the ballot round (mara.ballot_round) and the jury's scoring (mara.scoring.jury) read them from the finding
(GLOSSARY.md: finding, ballot round, jury). A finding without finders is refused rather than judged as if every family
were independent of it. A finding's finders count among the agreeing families of evidence tier B once its weighted score
reaches the accept threshold (GLOSSARY.md: co-reporting family, weighted score)."""

from __future__ import annotations

import pytest

from mara.context.repo_map import RepoContext
from mara.schemas import ModelFamily
from tests import scored_rows
from tests.fake_panel import Panel


def _unfound(fid: str = "F-1"):
    return scored_rows.finding(fid).model_copy(update={"finder_families": []})


def test_the_ballot_round_refuses_a_finding_without_finders_before_asking_any_model(tmp_path):
    ctx = RepoContext(root=tmp_path, content={"app.py": "unsafe()\n"}, content_hash="h")
    panel = Panel()
    with pytest.raises(ValueError, match="F-2"):
        panel.run(ctx, [scored_rows.finding("F-1"), _unfound("F-2")])
    assert panel.exchanges == []


def test_the_jury_refuses_to_score_a_finding_without_finders():
    with pytest.raises(ValueError, match="F-2"):
        scored_rows.score([scored_rows.finding("F-1"), _unfound("F-2")], scored_rows.votes("F-2", {ModelFamily.DEEPSEEK: "true_positive"}))


def test_a_finder_family_is_an_agreeing_family_of_tier_b_only_once_the_weighted_score_reaches_the_accept_threshold():
    # Default weights: one independent judge of three voting true positive leaves the score below the accept
    # threshold; two of three reach it. The finder's family is counted in the second case only.
    A, D, N, M = scored_rows.FINDER, ModelFamily.DEEPSEEK, ModelFamily.NEMOTRON, ModelFamily.MISTRAL
    cfg = scored_rows.FOUR_JUDGE_PANEL
    f = scored_rows.finding("F-1")
    assert f.finder_families == [A]
    (below,) = scored_rows.score([f], scored_rows.votes(f.id, {D: "true_positive", N: "false_positive", M: "false_positive"}),
                                 cfg=cfg).rows
    (reached,) = scored_rows.score([f], scored_rows.votes(f.id, {D: "true_positive", N: "true_positive", M: "false_positive"}),
                                   cfg=cfg).rows
    assert below.weighted_score < cfg.gate.accept_threshold <= reached.weighted_score
    assert (below.families_agreeing, below.tier.value) == ([D], "D"), "below the threshold the finder is no agreeing family"
    assert (reached.families_agreeing, reached.tier.value) == ([A, D, N], "B")
