"""Spliced findings (docs/adr/0013-spliced-findings.md; GLOSSARY.md: spliced finding): a finding that cited the planted
file beside the code goes to a human whatever the judges say, and a merged finding is spliced when any finding merged
into it was."""

from __future__ import annotations

from mara import reviewer_round
from tests import scored_rows
from tests.scored_rows import finding, votes

CANARY_SPLICED = "canary_spliced"  # the human reason (mara.scoring.outcome.CANARY_SPLICED)


def test_a_spliced_finding_needs_a_human_however_the_judges_vote():
    spliced = finding("F-1").model_copy(update={"canary_spliced": True})
    (row,) = scored_rows.score([spliced], votes("F-1", scored_rows.CONFIRMED)).rows
    assert row.needs_human and not row.accepted and CANARY_SPLICED in row.human_reasons
    (clean,) = scored_rows.score([finding("F-1")], votes("F-1", scored_rows.CONFIRMED)).rows
    assert clean.accepted and CANARY_SPLICED not in clean.human_reasons


def test_a_merged_finding_is_spliced_when_any_finding_merged_into_it_was():
    """The spliced claim is the weaker one, so the merged finding is the other member, which must carry the mark."""
    weak = finding("F-1", severity="Medium").model_copy(update={"canary_spliced": True, "finder_families": []})
    strong = finding("F-2", severity="Critical").model_copy(update={"finder_families": []})
    (merged,) = reviewer_round.dedupe([weak, strong])
    assert merged.id == "F-2" and merged.canary_spliced
    (alone,) = reviewer_round.dedupe([strong])
    assert not alone.canary_spliced
