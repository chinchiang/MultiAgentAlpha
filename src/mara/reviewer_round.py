"""The reviewer round (GLOSSARY.md: reviewer round, extraction role, ballot round): every reviewer reports findings on
each batch of the bundle for each dimension, one exchange each with a canary of its own (mara.agents.base). The
findings are numbered in content order and their unknown standard references stripped, then the findings of one
dimension at one place (mara.identity.same_place), equally verified, are merged into the one with the highest-scoring
vector, kept whole with the families that found the place and the co-reporting families (GLOSSARY.md) of the findings
kept apart from it there (docs/adr/0011-claim-identity.md), and spliced (GLOSSARY.md) when any of them was
(docs/adr/0013-spliced-findings.md). Every reply is counted through mara.audit
(docs/adr/0008-reply-accounting.md). Its result, the reviewers'
findings, is what the ballot round (mara.ballot_round) rules on. Not pure: run asks the reviewers' providers, counts
in the audit, logs through `say` and reports to `progress`; dedupe is pure.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from itertools import combinations

from pydantic import TypeAdapter

from .agents import reviewer
from .agents.context_agent import ContextView
from .audit import Audit, Count, ReplyRecord, log_tags
from .checkpoints import ProviderOutage
from .config import MaraConfig
from .context.repo_map import RepoContext
from .identity import norm_path, same_place
from .progress import Progress
from .providers.base import Provider
from .schemas import Finding, ModelFamily
from .scoring import cvss4
from .scoring.idcheck import check_finding_refs


@dataclass(frozen=True)
class ReviewerFindings:
    """What the reviewers stage hands in: how many findings the reviewers reported, and the deduplicated findings, each
    with the families that found it (`Finding.finder_families`)."""

    raw_count: int
    findings: list[Finding]


def run(ctx: RepoContext, context_view: ContextView | None, *, cfg: MaraConfig, providers: Mapping[str, Provider],
        audit: Audit, say: Callable[[str], None], progress: Progress, egress_blocked: bool,
        over_exchange_limit: bool = False) -> ReviewerFindings:
    """The reviewer round over the bundle `ctx`, the reviewers shown `context_view` when there is one; none of them is
    asked when the secret preflight blocked source egress (`egress_blocked`) or when the round would pass the review's
    exchange limit (`over_exchange_limit`: a round asked in part would leave some of the bundle unread by some
    reviewer), and the reviewers stage is then reported as skipped. The replies are counted in `audit`, with the raw
    and deduplicated finding counts; every pipeline log line goes to `say`."""
    skipped = egress_blocked or over_exchange_limit
    if skipped:
        progress.skip("reviewers", "source egress blocked by the secret preflight" if egress_blocked
                      else f"the {planned_exchanges(ctx, cfg)} context and reviewer exchanges would pass the exchange limit")
        raw = []
    else:
        progress.begin("reviewers")
        raw = _review(ctx, context_view, cfg=cfg, providers=providers, audit=audit, say=say)
    findings = dedupe(raw)
    if not skipped:
        progress.done("reviewers", f"{len(raw)} raw finding(s), {len(findings)} after deduplication")
    audit.set(Count.FINDINGS_RAW, len(raw))
    audit.set(Count.FINDINGS_DEDUPED, len(findings))
    return ReviewerFindings(raw_count=len(raw), findings=findings)


def planned_exchanges(ctx: RepoContext, cfg: MaraConfig) -> int:
    """The exchanges the reviewer round makes over `ctx` under `cfg`, and before it the context agent when a context
    role is configured: for each batch, one for the context agent (mara.agents.context_agent.run_context_agent) and one
    for each dimension and reviewer."""
    batches = sum(1 for _ in ctx.batches())
    return batches * (int(bool(cfg.roles.context)) + len(cfg.dimensions) * len(cfg.roles.reviewers))


def _review(ctx: RepoContext, context_view: ContextView | None, *, cfg: MaraConfig, providers: Mapping[str, Provider],
            audit: Audit, say: Callable[[str], None]) -> list[Finding]:
    """Every reviewer's findings on each batch of `ctx` for each dimension of `cfg`, numbered in content order, with
    their unknown standard references stripped. Distinct reviewer models run concurrently across families (one worker
    per reviewer, so no provider is called concurrently), and replies are recorded in deterministic batch/dimension/
    reviewer order."""
    reviewers = list(cfg.roles.reviewers)

    def _ask_reviewer(batch: RepoContext, name: str):
        prov = providers[name]
        return [reviewer.review_dimension(prov, batch, dim, context_view=context_view,
                                          context_dimensions=cfg.context_dimensions, verify_ctx=ctx)
                for dim in cfg.dimensions]

    raw: list[Finding] = []
    with ExitStack() as stack:
        pool = None
        if len(reviewers) > 1 and cfg.dimensions:
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=len(reviewers)))
        state = ctx.checkpoints
        panel = [providers[n] for n in reviewers]
        codec = TypeAdapter(list[list[tuple[list[Finding], ReplyRecord]]]) if state else None
        view = context_view.model_dump_json() if state and context_view else ""
        for batch in ctx.batches():
            key = state.name("reviewers", batch, view) if state else ""
            calls = len(reviewers) * len(cfg.dimensions)
            answers = state.restore(key, codec, panel, calls) if state and codec else None
            if answers is None:
                ask = partial(_ask_reviewer, batch)
                answers = list(pool.map(ask, reviewers)) if pool else list(map(ask, reviewers))
                if state and codec and all(rec.kind != "error" for group in answers for _, rec in group):
                    state.save(key, codec, panel, answers)
            for idx, dim in enumerate(cfg.dimensions):
                for name, replies in zip(reviewers, answers, strict=True):
                    prov = providers[name]
                    findings, rec = replies[idx]
                    audit.record(rec)
                    raw.extend(findings)
                    say(f"L2: {dim} × {prov.family.value}: {len(findings)} finding(s)" + log_tags(rec))
            if state and any(rec.kind == "error" for group in answers for _, rec in group):
                raise ProviderOutage("reviewer provider failed, resume with the same checkpoint directory after recovery")
    # assign ids and strip unknown standard references. Ids are content-ordered (file, line,
    # cwe, dimension, title) rather than call-ordered: consecutive ids no longer reveal which
    # findings shared a reviewer call, so the blinded view leaks no grouping (judge.md promises
    # no source identity; id clusters are a subtle channel back to it).
    raw.sort(key=place_order)
    out: list[Finding] = []
    for i, f in enumerate(raw, 1):
        f = f.model_copy(update={"id": f"F-{i:04d}"})
        ref = check_finding_refs(f)
        audit.count(Count.STANDARD_REFS_STRIPPED, len(ref.stripped))
        audit.count(Count.UNKNOWN_CWE, int(ref.unknown_cwe))
        out.append(ref.finding)
    return out


def place_order(f: Finding) -> tuple[str, int, str, str, str]:
    """The order of findings by their place: file, line, weakness, dimension and title. The reviewer round numbers
    findings in it, and dedupe reads them in it."""
    return (norm_path(f.provenance[0].file), f.provenance[0].line, f.cwe, f.dimension, f.title)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge findings of one dimension at one place (mara.identity.same_place: one file, one CWE, lines at most
    NEAR_LINES apart), read in place order (`place_order`) whatever order they are given in; ties of the whole order
    keep the first given. A finding is merged into the first merged finding it is at one place with. Read in place
    order, a merged finding takes no member after the first member of a later merged finding of its dimension, weakness
    and verification, so the two never lie at one line and never share a v3 key (docs/adr/0011-claim-identity.md). The
    merged finding is the member with the highest-scoring CVSS vector, the first of them in place order on a tie, kept
    whole: its title, provenance, quote and vector together, with the families that found the place as its
    `finder_families`, sorted by name. Keeping the member whole, not the first member's text under the highest vector,
    means the judges rule on the claim that carries the severity: a weak claim at the same place can no longer keep its
    own title on a stronger finding's severity and take that finding down when the judges read the weak claim. An
    unverified finding (possibly fabricated) is never merged into a verified one, nor a verified one into an unverified
    one: it would inherit the other's acceptance and hide the fabrication. Each merged finding names, as its
    `co_reporter_families` sorted by name, the families of the merged findings kept apart from it by that rule alone
    (same dimension, a member of each at one place, the other verification) that are not among its own finders: they
    made the same claim, so they are not independent of it. A merged finding is spliced when any finding merged into it
    was (docs/adr/0013-spliced-findings.md)."""
    reps: list[Finding] = []
    members: list[list[Finding]] = []
    finders: list[set[ModelFamily]] = []
    for f in sorted(findings, key=place_order):
        p = f.provenance[0]
        match = None
        for i, k in enumerate(reps):
            q = k.provenance[0]
            if k.dimension == f.dimension and k.quote_verified == f.quote_verified and same_place(q.file, q.line, k.cwe, p.file, p.line, f.cwe):
                match = i
                break
        if match is None:
            reps.append(f)
            members.append([f])
            finders.append({f.source_family})
        else:
            members[match].append(f)
            finders[match].add(f.source_family)
            if cvss4.score(f.cvss4_vector) > cvss4.score(reps[match].cvss4_vector):
                reps[match] = f  # the stronger claim becomes the merged finding, its text and its severity together
    co: list[set[ModelFamily]] = [set() for _ in reps]
    for i, j in combinations(range(len(reps)), 2):
        if reps[i].dimension == reps[j].dimension and reps[i].quote_verified != reps[j].quote_verified and any(
                same_place(a.provenance[0].file, a.provenance[0].line, a.cwe, b.provenance[0].file, b.provenance[0].line, b.cwe)
                for a in members[i] for b in members[j]):
            co[i] |= finders[j]
            co[j] |= finders[i]
    return [k.model_copy(update={"finder_families": sorted(fam, key=lambda x: x.value),
                                 "co_reporter_families": sorted(c - fam, key=lambda x: x.value),
                                 "canary_spliced": any(m.canary_spliced for m in group)})
            for k, fam, c, group in zip(reps, finders, co, members, strict=True)]
