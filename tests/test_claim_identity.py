"""Claim identity (docs/adr/0011-claim-identity.md; GLOSSARY.md: queue key, co-reporting family): a decision binds to
the one claim a human ruled on, never to another finding the reviewer round kept apart at the same place, and a family
that made the claim in a finding kept apart is not independent of it when the jury counts who judged it."""

from __future__ import annotations

from pathlib import Path

from mara import reviewer_round
from mara.decisions import Decision, Selection, TrainingRequirement, select
from mara.human_queue import settle
from mara.reviewed_content import ReviewedContent
from mara.schemas import ModelFamily
from mara.scoring.outcome import INSUFFICIENT_INDEPENDENT_JUDGES
from tests import scored_rows
from tests.scored_rows import finding, row, votes
from tests.usable_decisions import decision

CONTENT = ReviewedContent("t" * 64, "r1", "c" * 64)
NO_TRAINING = TrainingRequirement(required=False)


def test_a_decision_on_the_unverified_claim_at_a_place_does_not_settle_the_verified_one():
    """The verified finding is accepted and blocks; the unverified one at the same line, of the same weakness, needs a
    human, who rules it a false positive. The ruling settles that claim alone: the verified finding keeps its jury
    outcome and the gate still blocks on it."""
    verified, unverified = finding("F-1"), finding("F-2", verified=False)
    accepted, waiting = row("accepted", "F-1"), row("all_needs_human", "F-2")
    ruled = decision(unverified, content=CONTENT)
    assert settle([verified, unverified], [accepted, waiting], Selection(usable=[ruled], excluded=[]), CONTENT) == 1
    assert waiting.final_outcome == "rejected"
    assert accepted.human_decision is None and accepted.final_outcome == "accepted", "a ruling on another claim settled it"


def _generated_reviews(seed: int = 20261213, n: int = 2500):
    """`n` reviews of three to eight findings, in no particular order, over the fields a queue key or dedupe reads
    (dimension, file, line, weakness, whether the quote is verified) and their severity, which decides which member a
    merge keeps. Most findings share a file, a dimension and a weakness and their lines run from 1 to 14, so they fall
    near, at and past dedupe's NEAR_LINES of each other and chains of them form; the rest differ in each of those
    fields."""
    import random

    rnd = random.Random(seed)
    for _ in range(n):
        made = []
        for i in range(rnd.randint(3, 8)):
            f = finding(f"F-{i + 1}", severity=rnd.choice(["Medium", "High", "Critical"]), verified=rnd.random() < 0.85)
            p = f.provenance[0].model_copy(update={"file": "app.py" if rnd.random() < 0.9 else "lib.py", "line": rnd.randint(1, 14)})
            made.append(f.model_copy(update={"dimension": "vulnerabilities" if rnd.random() < 0.9 else "xss",
                                             "cwe": "CWE-89" if rnd.random() < 0.9 else "CWE-79", "provenance": [p],
                                             "finder_families": [], "source_family": rnd.choice(list(_FAMILIES))}))
        yield made


_FAMILIES = (ModelFamily.ANTHROPIC, ModelFamily.DEEPSEEK, ModelFamily.NEMOTRON)


def _keys(kept):
    from mara.human_queue import finding_key

    return [finding_key(k, CONTENT) for k in kept]


def _at(fid: str, line: int, severity: str = "High", *, verified: bool = True, family: ModelFamily = ModelFamily.ANTHROPIC):
    f = finding(fid, severity=severity, verified=verified)
    return f.model_copy(update={"provenance": [f.provenance[0].model_copy(update={"line": line})], "finder_families": [],
                                "source_family": family})


def _shape(made):
    return [(f.id, f.dimension, f.provenance[0].file, f.provenance[0].line, f.cwe, f.quote_verified, f.cvss4_vector[-30:]) for f in made]


def test_findings_given_out_of_place_order_are_merged_as_in_place_order():
    """A at 10, B at 14, C at 12 (High), D at 14 (Critical), given in that order: read in it, B was kept apart from A,
    then C and D joined A and moved it to line 14, where B was, so a ruling on B settled D. Read in place order they
    are one finding, D's claim."""
    given = [_at("A", 10, "Medium"), _at("B", 14, "Medium"), _at("C", 12, "High"), _at("D", 14, "Critical")]
    kept = reviewer_round.dedupe(given)
    assert [(k.id, k.provenance[0].line) for k in kept] == [("D", 14)]
    assert reviewer_round.dedupe(sorted(given, key=reviewer_round.place_order)) == kept


def test_two_findings_the_reviewer_round_keeps_never_share_a_queue_key():
    """For every review, in whatever order its findings come: the findings dedupe keeps have pairwise different queue
    keys, so a decision on one never settles another."""
    merged = 0
    for made in _generated_reviews():
        kept = reviewer_round.dedupe(made)
        keys = _keys(kept)
        assert len(set(keys)) == len(keys), _shape(made)
        merged += len(kept) < len(made)
    assert merged > 1500, "the generated reviews reach merges"


def _v2_record(f) -> dict:
    """A decision record as the sync wrote it before claim identity: the v2 key of the place, no claim fields."""
    from mara.human_queue import v2_key

    p = f.provenance[0]
    return {"key": v2_key(p.file, p.line, f.cwe, CONTENT), "target_id": CONTENT.target_id, "revision": CONTENT.revision,
            "context_hash": CONTENT.content_hash, "file": p.file, "line": p.line, "cwe": f.cwe, "decision": "false_positive",
            "decision_event_id": 1, "decided_by": "alice", "decided_at": "2026-10-01T08:00:00Z", "issue": 3}


def test_a_v2_decision_answers_its_ticket_and_is_never_usable():
    """A v2 record is well-formed, so its ticket stays answered, and is excluded as legacy_key wherever decisions are
    selected: calibration and the false-positive rate read the selection, not only settle."""
    d = Decision.parse(_v2_record(finding("F-1")))
    assert isinstance(d, Decision), d
    sel = select([d], CONTENT, NO_TRAINING)
    assert sel.usable == [] and sel.excluded == [(d, "legacy_key")]


def test_a_v3_record_whose_claim_fields_are_missing_or_changed_is_not_well_formed():
    f = finding("F-1")
    good = decision(f, content=CONTENT).to_record()
    assert isinstance(Decision.parse(good), Decision)
    for name in ("dimension", "quote_verified"):
        assert isinstance(Decision.parse({k: v for k, v in good.items() if k != name}), str), name
    assert isinstance(Decision.parse({**good, "dimension": "xss"}), str)
    assert isinstance(Decision.parse({**good, "quote_verified": False}), str)
    # a hand-written record whose key was computed over a claim field it lacks names no claim either
    from mara.human_queue import queue_key

    p = f.provenance[0]
    for dimension, verified in ((None, True), ("vulnerabilities", None)):
        unnamed = {k: v for k, v in good.items() if k not in ("dimension", "quote_verified")}
        unnamed.update({k: v for k, v in (("dimension", dimension), ("quote_verified", verified)) if v is not None})
        unnamed["key"] = queue_key(dimension, p.file, p.line, f.cwe, verified, CONTENT)  # type: ignore[arg-type]
        assert isinstance(Decision.parse(unnamed), str), (dimension, verified)


def _pair():
    """F-1 found by anthropic with a verified quote; F-2 the same weakness at the same line from deepseek, its quote
    not in the file; kept apart by the reviewer round."""
    unverified = finding("F-2", verified=False).model_copy(update={"source_family": ModelFamily.DEEPSEEK, "finder_families": []})
    return reviewer_round.dedupe([finding("F-1").model_copy(update={"finder_families": []}), unverified])


def test_a_family_whose_merged_finding_reaches_the_place_only_through_another_member_is_a_co_reporter():
    """Unverified claims at 6 (nemotron) and 9 (deepseek, stronger) are one finding, kept at line 9; the verified one at
    10 is four lines from the first of them and one from the second. Both of those families made the claim at its
    place, so both are co-reporters of the verified finding, and it of theirs."""
    kept = reviewer_round.dedupe([_at("U1", 6, "Medium", verified=False, family=ModelFamily.NEMOTRON),
                                  _at("U2", 9, "Critical", verified=False, family=ModelFamily.DEEPSEEK),
                                  _at("V", 10, "High", family=ModelFamily.ANTHROPIC)])
    by_id = {k.id: k for k in kept}
    assert by_id["V"].co_reporter_families == [ModelFamily.DEEPSEEK, ModelFamily.NEMOTRON]
    assert by_id["U2"].co_reporter_families == [ModelFamily.ANTHROPIC]


def test_a_finding_kept_apart_at_the_same_place_names_the_other_s_families_as_co_reporters():
    verified, unverified = _pair()
    assert verified.finder_families == [ModelFamily.ANTHROPIC] and verified.co_reporter_families == [ModelFamily.DEEPSEEK]
    assert unverified.finder_families == [ModelFamily.DEEPSEEK] and unverified.co_reporter_families == [ModelFamily.ANTHROPIC]


def test_a_co_reporting_family_is_not_an_independent_judge_of_the_finding():
    """deepseek reported the same claim, so its true-positive vote on F-1 is a finder's: discounted, and not one of the
    two independent families the quorum needs; nemotron alone is independent and a human decides."""
    verified, _ = _pair()
    (scored,) = scored_rows.score([verified], votes("F-1", scored_rows.CONFIRMED)).rows
    assert scored.needs_human and INSUFFICIENT_INDEPENDENT_JUDGES in scored.human_reasons


def test_a_co_reporting_family_does_not_count_toward_finder_corroboration():
    """With finder corroboration on, F-1 has one finder: deepseek's claim, its quote not in the file, is no second
    family's support, so nemotron's confirmation alone does not complete the quorum."""
    from mara.schemas import SkepticVerdict

    verified, _ = _pair()
    on = scored_rows.MOCK.model_copy(update={"gate": scored_rows.MOCK.gate.model_copy(update={"finder_corroboration": True})})
    stands = {"F-1": SkepticVerdict(finding_id="F-1", verdict="stands", reason="r", sanitizer_or_control="",
                                    source_family=ModelFamily.NEMOTRON, source_model="m")}
    (scored,) = scored_rows.score([verified], votes("F-1", {ModelFamily.NEMOTRON: "true_positive"}), cfg=on, skeptic=stands).rows
    assert not scored.finder_corroborated
    assert scored.jury_outcome == "needs_human" and INSUFFICIENT_INDEPENDENT_JUDGES in scored.human_reasons


def test_the_ballot_round_leaves_no_finding_to_corroboration_on_a_co_reporting_family():
    """With finder corroboration on and one finder, F-1 is not corroborable, so the ballot round does not leave it to
    its one independent judge: as jury scoring will not count deepseek's claim toward corroboration, the finder's
    and the co-reporting family's judges are asked too, at the self-family discount, and the quorum fails."""
    from mara.context.repo_map import RepoContext
    from tests.fake_panel import Panel

    verified, _ = _pair()
    on = scored_rows.MOCK.model_copy(update={"gate": scored_rows.MOCK.gate.model_copy(update={"finder_corroboration": True})})
    panel = Panel(on)
    ballots = panel.run(RepoContext(root=Path("."), content={"app.py": "unsafe()\n"}, content_hash="h"), [verified])
    assert panel.asked("judge", ModelFamily.ANTHROPIC) and panel.asked("judge", ModelFamily.DEEPSEEK)
    assert {v.judge_family for v in ballots.votes if v.self_family} == {ModelFamily.ANTHROPIC, ModelFamily.DEEPSEEK}
