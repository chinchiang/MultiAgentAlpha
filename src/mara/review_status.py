"""The review status, its incomplete reasons and the gate, decided from the facts a review gathered; and the secret
preflight that decides whether source may leave the host (docs/adr/0007-review-status-and-gate.md). Pure functions:
the pipeline runs the tools and cosign and passes in only what they found."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, get_args

from .audit import INCOMPLETE_COUNTERS
from .identity import norm_path
from .schemas import BlockingReason, ConsensusResult, DimensionScore, GateReason
from .scoring.outcome import OutcomePolicy
from .tools.evidence import blocks
from .tools.runner import ToolRun
from .tools.sarif import ToolResult

if TYPE_CHECKING:
    from .config import MaraConfig, RolloutPhase
    from .invocation import ProviderMode


@dataclass(frozen=True)
class GatePolicy:
    """What the gate alone reads: which tiers and severities block, and the minimum dimension score."""

    block_on_tiers: frozenset[str]
    block_on_severity: frozenset[str]
    min_dimension_score: float

    @classmethod
    def from_config(cls, cfg: MaraConfig) -> GatePolicy:
        g = cfg.gate
        return cls(block_on_tiers=frozenset(g.block_on_tiers), block_on_severity=frozenset(g.block_on_severity),
                   min_dimension_score=g.min_dimension_score)


@dataclass(frozen=True)
class SecretPreflight:
    blocked: bool
    exempted: tuple[ToolResult, ...] = ()  # seeded secrets a calibration sample's answer key declares
    unexplained: tuple[ToolResult, ...] = ()  # every other secret found


def secret_preflight(provider_mode: ProviderMode, secret_runs: list[ToolRun], answer_key: list[dict] | None) -> SecretPreflight:
    """Live source egress is blocked before any provider sees data when the trusted local secret scan (gitleaks) is
    missing, did not run, or found a secret. Calibration only (`answer_key`, mara.invocation.calibration_answer_key): a
    seeded secret the sample's answer key declares at the same file and line is expected and does not block; anything
    else the scan finds still does."""
    found = [res for run in secret_runs for res in run.results]
    exempted = tuple(res for res in found if answer_key is not None and _declared_secret(res, answer_key))
    unexplained = tuple(res for res in found if res not in exempted)
    blocked = provider_mode == "live" and (not secret_runs or any(not r.ran for r in secret_runs) or bool(unexplained))
    return SecretPreflight(blocked=blocked, exempted=exempted, unexplained=unexplained)


def _declared_secret(res: ToolResult, answer_key: list[dict]) -> bool:
    return any(norm_path(str(lab["file"])) == norm_path(res.file) and int(lab["line"]) == res.line for lab in answer_key)


def egress_blocked(report: Mapping[str, Any]) -> bool:
    """Whether a review's report.json records that the secret preflight blocked its source egress: SOURCE_EGRESS_BLOCKED
    among its `incomplete_reasons`. No model saw such a review's source."""
    return SOURCE_EGRESS_BLOCKED in (report.get("incomplete_reasons") or [])


@dataclass(frozen=True)
class ReviewFacts:
    """The review facts (GLOSSARY.md) a review's stages handed in: the pipeline runs the tools and cosign, assess() only
    reads results."""

    context_complete: bool  # every file in scope reached the bundle
    egress_blocked: bool  # secret_preflight blocked source egress
    required_tools_ran: bool  # every tool the reviewed dimensions need ran, and none failed
    ml_bom_signature: bool | None  # cosign verified the ML-BOM signature; None when the config does not require one
    context_view_missing: bool  # a context role is configured and produced no view
    incomplete_counters: tuple[str, ...]  # the audit counters that make the review incomplete (Audit.incomplete_reasons)
    rollout_phase: RolloutPhase  # G-10
    fail_on_gate: bool  # `mara review --fail-on-gate`: enforce a blocked gate for this review in any phase
    exchange_limit_reached: bool = False  # the reviewer round was not asked for it, or a call was refused (mara.providers.budget)


@dataclass(frozen=True)
class Assessment:
    review_status: Literal["complete", "incomplete"]
    incomplete_reasons: tuple[str, ...]
    gate_passed: bool
    gate_reasons: tuple[GateReason, ...]
    gate_enforced: bool
    overall_score: float | None  # null when the review is incomplete
    tier_c_blocked_while_tightened: int


# The incomplete reasons this module writes itself, and OWN_INCOMPLETE_REASONS the order a review writes them in; the
# audit's INCOMPLETE_COUNTERS come after the first four. Together they are INCOMPLETE_REASONS, every incomplete reason,
# which the score summary's allowlist imports (docs/adr/0004-score-summary.md).
CONTEXT_COVERAGE_INCOMPLETE = "context_coverage_incomplete"
SOURCE_EGRESS_BLOCKED = "source_egress_blocked_by_secret_preflight"
EXCHANGE_LIMIT_REACHED = "exchange_limit_reached"
REQUIRED_TOOL_INCOMPLETE = "required_tool_incomplete"
ML_BOM_SIGNATURE_UNVERIFIED = "ml_bom_signature_unverified"
CONTEXT_VIEW_INCOMPLETE = "context_view_incomplete"
UNRESOLVED_HUMAN_REVIEW = "unresolved_human_review"
UNRESOLVED_TOOL_FINDINGS = "unresolved_tool_findings"
OWN_INCOMPLETE_REASONS = (CONTEXT_COVERAGE_INCOMPLETE, SOURCE_EGRESS_BLOCKED, EXCHANGE_LIMIT_REACHED, REQUIRED_TOOL_INCOMPLETE,
                          ML_BOM_SIGNATURE_UNVERIFIED,
                          CONTEXT_VIEW_INCOMPLETE, UNRESOLVED_HUMAN_REVIEW, UNRESOLVED_TOOL_FINDINGS)
INCOMPLETE_REASONS = frozenset(OWN_INCOMPLETE_REASONS) | frozenset(INCOMPLETE_COUNTERS)

# The gate reasons, and GATE_REASONS their fixed order in a report, which is schemas.GateReason's. The two finding codes
# this module writes are also each blocking finding's blocking_reason (schemas.BlockingReason, which still holds
# `tier_c_while_tightened`, written by an older MARA: docs/adr/0007-review-status-and-gate.md, amended 2026-11-30).
REVIEW_INCOMPLETE: GateReason = "review_incomplete"
BLOCKING_TIER_AND_SEVERITY: BlockingReason = "blocking_tier_and_severity"
TIER_C_WHILE_TIGHTENED: BlockingReason = "tier_c_while_tightened"
HUMAN_CONFIRMED_AT_BLOCKING_SEVERITY: BlockingReason = "human_confirmed_at_blocking_severity"
DIMENSION_BELOW_MINIMUM: GateReason = "dimension_below_minimum"
GATE_REASONS: tuple[GateReason, ...] = get_args(GateReason)


def assess(facts: ReviewFacts, consensus: list[ConsensusResult], tool_results: list[ToolResult], dimensions: list[DimensionScore],
           outcome_policy: OutcomePolicy, gate_policy: GatePolicy) -> Assessment:
    if not dimensions:
        # the config requires at least one dimension (MaraConfig.dimensions); a review that scored nothing has no score
        raise ValueError("a review needs at least one dimension to score")
    reasons = _incomplete_reasons(facts, consensus, tool_results)
    blocking = blocking_reasons(consensus, outcome_policy, gate_policy)
    applies: dict[str, bool] = {REVIEW_INCOMPLETE: bool(reasons), **dict.fromkeys(blocking.values(), True),
                                DIMENSION_BELOW_MINIMUM: any(d.score < gate_policy.min_dimension_score for d in dimensions)}
    gate_reasons = tuple(code for code in GATE_REASONS if applies.get(code))
    overall = None if reasons else round(sum(d.score for d in dimensions) / len(dimensions), 1)
    return Assessment(review_status="incomplete" if reasons else "complete", incomplete_reasons=reasons,
                      gate_passed=not gate_reasons, gate_reasons=gate_reasons,
                      gate_enforced=bool(gate_reasons) and (facts.rollout_phase == "blocking" or facts.fail_on_gate), overall_score=overall,
                      tier_c_blocked_while_tightened=sum(why == TIER_C_WHILE_TIGHTENED for why in blocking.values()))


def blocking_reasons(consensus: list[ConsensusResult], outcome_policy: OutcomePolicy, gate_policy: GatePolicy) -> dict[str, BlockingReason]:
    """The blocking findings of `consensus` and why each blocks, by finding id. They depend on no fact of the review,
    only on the rows' final outcomes and the policies, so they can be decided as soon as the rows are settled."""
    return {c.finding_id: why for c in consensus if (why := _blocking_reason(c, outcome_policy, gate_policy))}


def _blocking_reason(c: ConsensusResult, outcome_policy: OutcomePolicy, gate_policy: GatePolicy) -> BlockingReason | None:
    """Why a finding blocks the gate, or None. Only a finding whose final outcome is accepted blocks (a human ruling
    outranks the jury): at a tier and severity the gate blocks on. A tier C finding never blocks for being tier C
    (policy S3), also while the human queue is tightened and no longer queues it (tighten_exclude_tier_c): tightening
    cuts human work, and what the queue no longer shows passes as the jury settled it. A finding a human confirmed as
    a true positive blocks at a severity the gate blocks on whatever its tier: the tier says how much the pipeline's own
    evidence supports a finding, and a human's ruling that it is real is stronger than any of it. The severity read is
    the gate severity (schemas.ConsensusResult.gate_severity)."""
    if c.final_outcome != "accepted":
        return None
    if c.tier.value in gate_policy.block_on_tiers and c.gate_severity in gate_policy.block_on_severity:
        return BLOCKING_TIER_AND_SEVERITY
    if c.human_confirmed and c.gate_severity in gate_policy.block_on_severity:
        return HUMAN_CONFIRMED_AT_BLOCKING_SEVERITY
    return None


def _incomplete_reasons(facts: ReviewFacts, consensus: list[ConsensusResult], tool_results: list[ToolResult]) -> tuple[str, ...]:
    out = []
    if not facts.context_complete:
        out.append(CONTEXT_COVERAGE_INCOMPLETE)
    if facts.egress_blocked:
        out.append(SOURCE_EGRESS_BLOCKED)
    if facts.exchange_limit_reached:
        out.append(EXCHANGE_LIMIT_REACHED)
    if not facts.required_tools_ran:
        out.append(REQUIRED_TOOL_INCOMPLETE)
    out.extend(facts.incomplete_counters)
    if facts.ml_bom_signature is False:
        out.append(ML_BOM_SIGNATURE_UNVERIFIED)
    # no context call is made when egress is blocked, and none may have been when the exchange limit was reached
    if facts.context_view_missing and not facts.egress_blocked and not facts.exchange_limit_reached:
        out.append(CONTEXT_VIEW_INCOMPLETE)
    if any(c.final_outcome == "needs_human" for c in consensus):
        out.append(UNRESOLVED_HUMAN_REVIEW)
    # Tool evidence remains visible independently of model output. A model's silence or rejection never clears an
    # tool alert; a person's tool triage does (mara.tool_triage), and the alert stays in the report.
    if any(blocks(t) for t in tool_results):
        out.append(UNRESOLVED_TOOL_FINDINGS)
    return tuple(out)
