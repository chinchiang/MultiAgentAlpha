"""Jury scoring (GLOSSARY.md: jury, jury signals, co-reporting family, spliced finding, lone judge family, operational
severity, gate severity): each finding's jury signals measured from its ballots, its finders, the tool results and the
jury, its jury outcome decided from them by mara.scoring.outcome.decide, and the jury's agreement over the whole review
(docs/adr/0005-jury-outcome.md, docs/adr/0011-claim-identity.md, docs/adr/0013-spliced-findings.md); and the jury
outcomes a lone judge family would decide under a jury's weights, which policy P4 reads
(docs/adr/0015-lone-judge-family.md). Pure: nothing is read from disk and nothing is written to the audit. The rows it
returns hold the jury outcome as the jury concluded it; the pipeline has them finished by the usable decisions and the
blocking reasons (mara.settlement) and writes the audit from what it returns."""

from __future__ import annotations

import itertools
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, NamedTuple

from ..bias.diversity import not_independent_of, pairwise_family_agreement
from ..schemas import SEVERITY_ORDER, ConsensusResult, Finding, JudgeVote, ModelFamily, higher_severity
from ..tools.evidence import corroborates
from ..tools.sarif import ToolResult
from . import cvss4
from .consensus import krippendorff_alpha_nominal, weighted_consensus
from .outcome import OutcomePolicy, OutcomeSignals, decide
from .tiers import assign_tier, ssvc_decision

if TYPE_CHECKING:
    from ..ballot_round import Ballots
    from ..config import MaraConfig


@dataclass(frozen=True)
class Jury:
    """The judges of a review as their votes are counted: each judge family's weight (P3: one judge per family), the
    discount on a vote from a family not independent of a finding (a finder or co-reporting family of it), and how many
    families independent of it a finding needs for a quorum."""

    weights: dict[ModelFamily, float]
    min_independent_judges: int
    self_judge_discount: float
    finder_corroboration: bool = False
    identity_conflicts: frozenset[str] = frozenset()

    @classmethod
    def from_config(cls, cfg: MaraConfig) -> Jury:
        # a family's vote carries its judge's weight, not that of whichever same-family model happens to be listed
        # last - a reviewer-only model used to replace it
        judges = [cfg.model_by_name(n) for n in cfg.roles.judges]
        return cls(weights={m.family: m.weight for m in judges}, min_independent_judges=cfg.gate.min_independent_judges,
                   self_judge_discount=cfg.gate.self_judge_discount, finder_corroboration=cfg.gate.finder_corroboration)


@dataclass(frozen=True)
class JuryScoring:
    """One consensus row per finding, in the findings' order, and the jury's agreement over the review: how many
    findings a family judged differently in its two passes, the corpus Krippendorff alpha (None when undefined) and
    each pair of families' agreement, keyed "a~b"."""

    rows: list[ConsensusResult]
    position_flips: int
    global_alpha: float | None
    family_agreement: dict[str, float]

    def rows_by_id(self) -> dict[str, ConsensusResult]:
        """The rows themselves by finding: the human decisions and blocking reasons recorded on them show in the result."""
        return {c.finding_id: c for c in self.rows}


def score(findings: list[Finding], ballots: Ballots, tool_results: list[ToolResult], *,
          jury: Jury, policy: OutcomePolicy, tool_path_prefix: str = "", internet_exposed: bool = True) -> JuryScoring:
    """`findings`, each found by its `finder_families` and not independent of its `co_reporter_families` either (a
    finding without finders raises ValueError: mara.bias.diversity.not_independent_of), scored from the ballot round's `ballots` and the tool results
    (whose paths may lie below `tool_path_prefix`, the target's own path below the repository top level), by `jury`
    under `policy`."""
    not_independent = not_independent_of(findings)
    by_finding: dict[str, list[JudgeVote]] = defaultdict(list)
    for v in ballots.votes:
        by_finding[v.finding_id].append(v)
    rows: list[ConsensusResult] = []
    counted: list[JudgeVote] = []
    flips = 0
    for f in findings:
        raw_votes = by_finding.get(f.id, [])
        counts = Counter((v.judge_family, v.pass_id) for v in raw_votes)
        models: dict[ModelFamily, set[str]] = defaultdict(set)
        for vote in raw_votes:
            models[vote.judge_family].add(vote.judge_model)
        valid_families = {fam for fam in jury.weights if counts[(fam, "forward")] == counts[(fam, "reverse")] == 1
                          and fam.value not in jury.identity_conflicts
                          and len(models[fam]) == 1}
        fv = [v.model_copy(update={"self_family": v.judge_family in not_independent[f.id]}) for v in raw_votes if v.judge_family in valid_families]
        independent = valid_families - not_independent[f.id]
        counted.extend(fv)

        weighted, tp, fp, human, agreeing, consistent = weighted_consensus(fv, jury.weights, jury.self_judge_discount)
        flips += int(not consistent and bool(fv))
        alpha = _agreement_proxy(fv)
        sk = ballots.skeptic.get(f.id)
        refuted = bool(sk and sk.verdict == "refuted")
        unchallenged = f.id in ballots.unchallenged
        # Finder corroboration (GLOSSARY.md): the families that found it stand in for the judges it is short of, when
        # every seat independent of it (of its finders and co-reporting families) voted, in both passes, that it is a
        # true positive, no other vote is in its score, and a skeptic independent of it neither refuted it nor
        # abstained. It can only complete a quorum for acceptance: a vote against, a pass that is missing or a vote of
        # a family not independent of it leaves it short. The families standing in are its finders alone.
        seats = set(jury.weights) - not_independent[f.id]
        by_finders = (
            corroborable(len(f.finder_families), len(seats), jury.min_independent_judges, jury.finder_corroboration)
            and valid_families == seats
            and all(v.verdict == "true_positive" for v in fv)
            and sk is not None and sk.source_family not in not_independent[f.id] and not refuted and not unchallenged
            and weighted >= policy.accept_threshold
        )
        quorum_ok = len(independent) >= jury.min_independent_judges or by_finders
        prov_ok = f.quote_verified
        corroborated = prov_ok and corroborates(f, tool_results, tool_path_prefix)
        fams = set(agreeing) | (set(f.finder_families) if weighted >= policy.accept_threshold else set())
        if corroborated:
            fams.add(ModelFamily.TOOL)
        tier = assign_tier(
            provenance_verified=prov_ok,
            tool_corroborated=corroborated,
            families_agreeing=sorted(fams, key=lambda x: x.value),
            skeptic_refuted=refuted,
            skeptic_abstained=unchallenged,
            reachability=f.reachability,
            consensus_score=weighted,
            accept_threshold=policy.accept_threshold,
        )
        # every Finding's vector was fully parsed and scored when it was built (schemas.Finding._cvss): a model
        # finding with an invalid vector is dropped at L2 as an invalid item, so scoring here cannot fail
        num = cvss4.score(f.cvss4_vector)
        sev = cvss4.severity(num)
        # The mathematical CVSS severity and the judges' operational severity (GLOSSARY.md) are recorded apart; the higher
        # of the two is the gate severity (schemas.ConsensusResult.gate_severity), which the tier C rule below reads like
        # the gate
        family_bands = [max((v.severity_band for v in fv if v.judge_family == fam), key=SEVERITY_ORDER.index) for fam in valid_families]
        operational = sorted(family_bands, key=SEVERITY_ORDER.index)[len(family_bands) // 2] if family_bands else None
        rt = ballots.redteam.get(f.id)
        assessment = evidence_assessment(f, sk.verdict if sk else "", rt.exploitable if rt else "", corroborated)
        gate_sev = higher_severity(sev, operational)
        ssvc = ssvc_decision(severity=gate_sev, exploitable=rt.exploitable if rt else "unknown", tier=tier,
                             internet_exposed=internet_exposed)
        outcome = decide(OutcomeSignals(tier=tier, score=weighted, severity=gate_sev,
                                        provenance_verified=prov_ok, skeptic_refuted=refuted, skeptic_abstained=unchallenged,
                                        quorum_ok=quorum_ok, passes_complete=len(fv) == len(raw_votes) and seats <= valid_families,
                                        alpha=alpha, votes_tp=tp, votes_fp=fp, votes_human=human, position_consistent=consistent,
                                        identity_conflict=bool(jury.identity_conflicts),
                                        evidence_conflict=assessment in ("contradicted", "insufficient") and not refuted,
                                        canary_spliced=f.canary_spliced),
                         policy)
        rows.append(
            ConsensusResult(
                finding_id=f.id,
                weighted_score=weighted,
                votes_tp=tp,
                votes_fp=fp,
                votes_human=human,
                families_agreeing=sorted(fams, key=lambda x: x.value),
                tool_corroborated=corroborated,
                skeptic_refuted=refuted,
                skeptic_abstained=unchallenged,
                position_consistent=consistent,
                tier=tier,
                cvss4_score=num,
                cvss4_severity=sev,
                ssvc_decision=ssvc,
                **outcome.consensus_fields(),
                independent_judges=len(independent),
                identity_conflicts=sorted(jury.identity_conflicts),
                evidence_assessment=assessment,
                counted_families=sorted(valid_families, key=lambda fam: fam.value),
                invalid_families=sorted(set(models) - valid_families, key=lambda fam: fam.value),
                absent_independent_families=sorted(seats - set(models), key=lambda fam: fam.value),
                accept_threshold=policy.accept_threshold,
                required_independent_judges=jury.min_independent_judges,
                agreement_proxy=alpha,
                operational_severity=operational,
                finder_corroborated=by_finders,
            )
        )
    return JuryScoring(rows=rows, position_flips=flips, global_alpha=krippendorff_alpha_nominal(alpha_units([f.id for f in findings], counted)),
                       family_agreement=pairwise_family_agreement(counted))


def evidence_assessment(finding: Finding, skeptic: str, exploitable: str, tool: bool) -> Literal[
    "unverified", "insufficient", "contradicted", "partial", "supported"
]:
    """Consistency of the claim with the recorded signals. Textual support alone cannot prove reachability."""
    if not finding.quote_verified:
        return "unverified"
    if skeptic == "refuted" or (finding.reachability, exploitable) in {("reachable", "no"), ("unreachable", "yes")}:
        return "contradicted"
    if not finding.reachability_argument.strip() or not finding.exploit_sketch.strip():
        return "insufficient"
    if skeptic == "weakened" or finding.reachability in ("unknown", "conditional"):
        return "partial"
    return "supported" if tool or skeptic == "stands" and exploitable == "yes" else "partial"


def corroborable(finder_families: int, independent_seats: int, min_independent_judges: int, enabled: bool) -> bool:
    """Whether a finding may reach its quorum by finder corroboration (GLOSSARY.md), going by the counts alone:
    `gate.finder_corroboration` is on, at least two families found it, and the judge seats independent of them are at
    least one and fewer than the quorum asks for. The ballot round then asks none of the finders' families to judge
    it (mara.ballot_round), and score() says whether its independent judges and its skeptic bore it out."""
    return enabled and finder_families >= 2 and 1 <= independent_seats < min_independent_judges


LoneVote = Literal["true_positive", "false_positive"]
LoneDecision = Literal["accepts", "rejects"]
# a lone judge family's vote, every other family's, and what the lone family decides when the outcome is the one it voted for
_LONE_VOTES: tuple[tuple[LoneVote, LoneVote, LoneDecision], ...] = (
    ("true_positive", "false_positive", "accepts"), ("false_positive", "true_positive", "rejects"))


class LoneFamilyDecision(NamedTuple):
    """A jury outcome a lone judge family decides: `family` voting against every family of `against`, it `decision`
    the finding."""

    family: ModelFamily
    against: tuple[ModelFamily, ...]
    decision: LoneDecision


def lone_family_decisions(jury: Jury, reviewer_families: Iterable[ModelFamily], *, accept_threshold: float,
                          alpha_threshold: float) -> list[LoneFamilyDecision]:
    """Where a lone judge family (GLOSSARY.md) decides a jury outcome under `jury` (docs/adr/0015-lone-judge-family.md).

    The sets of judges read are those that can vote on a finding: every set of the jury's judge families that leaves out
    at least one of `reviewer_families` (a finding's finders and co-reporting families are reviewer families, and any
    missing independent seat requires a human decision), with at least two families and the jury's quorum. In each, each family votes
    in both passes the other way from all the others. It decides when the weighted score and agreement proxy score()
    measures accept the finding on its true positive, or leave it under `accept_threshold` on its false positive, with
    the agreement at or above `alpha_threshold` (below it a human decides). The other human reasons a finding may have
    only take a decision from the jury, so none is read.

    The decisions come in order of the sets' size, then of their families' names. Pure."""
    judges = sorted(jury.weights, key=lambda f: f.value)
    reviewers = set(reviewer_families)
    out = []
    for k in range(max(2, jury.min_independent_judges), len(judges) + 1):
        for judging in itertools.combinations(judges, k):
            if set(judges) - reviewers - set(judging):
                continue  # a judge that never reviews is always independent and must be present
            if reviewers <= set(judging):
                continue  # no family left to have found the finding
            for lone, (lone_vote, other_vote, decision) in itertools.product(judging, _LONE_VOTES):
                votes = [JudgeVote(finding_id="lone", verdict=lone_vote if f == lone else other_vote, severity_band="High",
                                   reason="", judge_family=f, judge_model="", presentation_order=0, pass_id=pass_id)
                         for f in judging for pass_id in ("forward", "reverse")]
                score = weighted_consensus(votes, jury.weights, jury.self_judge_discount)[0]
                alpha = _agreement_proxy(votes)
                assert alpha is not None  # two families or more
                if alpha >= alpha_threshold and (score >= accept_threshold) == (lone_vote == "true_positive"):
                    out.append(LoneFamilyDecision(lone, tuple(f for f in judging if f != lone), decision))
    return out


def attainable_agreement(judge_families: int) -> tuple[float, ...]:
    """Every value the agreement proxy can take on a finding that `judge_families` families voted on, lowest first; none
    for fewer than two, where it is undefined. Each family gives one of three labels, so the values are few: 0.25 and
    1.0 for two families, 0.0, 0.5 and 1.0 for three. A threshold moved between two neighbouring values changes no
    outcome (mara.policy.inert_tightening)."""
    if judge_families < 2:
        return ()
    lowest_modal = -(-judge_families // 3)  # the modal label of n votes over three labels holds at least ceil(n / 3)
    return tuple(round((modal / judge_families - 1 / 3) / (1 - 1 / 3), 3) for modal in range(lowest_modal, judge_families + 1))


def _agreement_proxy(votes: list[JudgeVote]) -> float | None:
    """Agreement among judges on one finding, treating each (judge, pass) as a rater over the
    two-unit set {this finding forward, this finding reverse} is degenerate; instead we report
    the simple share of the modal verdict as a bounded proxy when alpha is undefined."""
    if len(votes) < 2:
        return None

    # one verdict per family: a family whose two passes differ counts as sending the finding to a human
    per_family = defaultdict(set)
    for v in votes:
        per_family[v.judge_family].add(v.verdict)
    if len(per_family) < 2:
        # a single rater family agreeing with itself is not "perfect agreement": undefined, like
        # alpha with fewer than two raters; quorum reasons still gate the acceptance
        return None
    c = Counter(next(iter(values)) if len(values) == 1 else "needs_human" for values in per_family.values())
    modal = c.most_common(1)[0][1]
    return round((modal / len(per_family) - 1 / 3) / (1 - 1 / 3), 3)  # chance-corrected for 3 categories


def alpha_units(finding_ids: Iterable[str], votes: Iterable[JudgeVote]) -> dict[str, list[str]]:
    """Krippendorff units, keyed by finding id, which a review's alpha and a calibration's pooled alpha (GLOSSARY.md:
    Pooled alpha) are both taken over: one label per judge family per finding, the verdict both of its passes gave.
    The forward and reverse passes are the same rater seen twice (they exist to measure position bias, counted as
    position_flips); counted as two raters, a family's agreement with itself passed for agreement between families
    (two self-consistent families that always disagree scored -0.17 instead of -0.5). A family whose passes differ has
    no single label for that finding and is missing there, which alpha allows."""
    by_finding: dict[str, dict[ModelFamily, list[JudgeVote]]] = defaultdict(lambda: defaultdict(list))
    for v in votes:
        by_finding[v.finding_id][v.judge_family].append(v)
    units: dict[str, list[str]] = {}
    for fid in finding_ids:
        labels: list[str] = []
        for vs in by_finding[fid].values():
            passes = {v.pass_id: v.verdict for v in vs}
            if (len(vs) == 2 and vs[0].judge_model == vs[1].judge_model
                    and set(passes) == {"forward", "reverse"} and passes["forward"] == passes["reverse"]):
                labels.append(passes["forward"])
        units[fid] = labels
    return units
