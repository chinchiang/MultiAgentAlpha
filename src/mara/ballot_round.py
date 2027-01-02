"""The ballot round (GLOSSARY.md): every ballot role rules on the deduplicated findings. The skeptic first, then the
red team on the findings the skeptic did not refute, then each judge in a forward and a mirrored reverse pass. A
voided reply worth it (mara.audit.worth_retrying) is asked once more, and every reply used is counted through
mara.audit (docs/adr/0008-reply-accounting.md). Its result, the ballots, is what the jury outcome is scored from.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from typing import TypeVar

from .agents import judge, redteam, skeptic
from .audit import Audit, Count, ReplyRecord, log_tags, worth_retrying
from .bias.blinding import blinded_batches
from .bias.diversity import not_independent_of, pick_independent
from .config import MaraConfig
from .context.repo_map import MAX_TOTAL_CHARS, RepoContext, bundle_cost
from .deadline import propagated
from .progress import Progress
from .providers.base import Provider
from .schemas import Finding, JudgeVote, ModelFamily, RedTeamNote, SkepticVerdict
from .scoring import jury

T = TypeVar("T")

# A ballot role's exchanges are bounded like the reviewer's: the skeptic and red team read the evidence files of
# every finding they get, the judges one blinded view per finding. Unbatched, one model's whole share of
# a large review went into one exchange, overflowed its window or output budget, and left every one of
# those findings unchallenged.
MAX_EXCHANGE_FINDINGS = 20  # findings per skeptic or red-team exchange
MAX_PASS_FINDINGS = 25  # findings per judge pass


@dataclass(frozen=True)
class Ballots:
    """The skeptic's verdicts and the red team's notes by finding id, the findings no usable skeptic verdict reached
    (unchallenged), and the judges' votes of both passes."""

    skeptic: dict[str, SkepticVerdict]
    unchallenged: frozenset[str]
    redteam: dict[str, RedTeamNote]
    votes: list[JudgeVote]


def run(ctx: RepoContext, findings: list[Finding], *, cfg: MaraConfig,
        providers: Mapping[str, Provider], audit: Audit, say: Callable[[str], None], progress: Progress) -> Ballots:
    """The ballot round over `findings`, each found by its `finder_families` and judged outside them and its
    `co_reporter_families` where it can be (a finding without finders raises ValueError before any model is asked:
    mara.bias.diversity.not_independent_of). The replies used and the discarded
    attempts are counted in `audit`, every pipeline log line goes to `say`, and the skeptic, red team and jury
    stages are reported to `progress`."""
    not_independent = not_independent_of(findings)
    rounds = _Round(cfg, providers, audit, say)
    progress.begin("skeptic")
    sk, unchallenged = rounds.skeptics(ctx, findings, not_independent)
    sk_by_id = {v.finding_id: v for v in sk}
    survivors = [f for f in findings if sk_by_id.get(f.id, None) is None or sk_by_id[f.id].verdict != "refuted"]
    progress.done("skeptic", f"{len(sk)} verdict(s) on {len(findings)} finding(s), {len(findings) - len(survivors)} refuted")
    progress.begin("redteam")
    rt = rounds.redteam(ctx, survivors, not_independent)
    summary = f"{len(rt)}/{len(survivors)} note(s)"
    progress.done("redteam", summary + (f", {sum(n.exploitable == 'yes' for n in rt)} exploitable" if rt else ""))
    progress.begin("jury")
    votes = rounds.judges(ctx, findings, sk_by_id, not_independent)
    progress.done("jury", f"{len(votes)} vote(s) over the forward and reverse passes")
    return Ballots(skeptic=sk_by_id, unchallenged=unchallenged, redteam={n.finding_id: n for n in rt}, votes=votes)


def exchange_chunks(ctx: RepoContext, findings: list[Finding]) -> list[list[Finding]]:
    """Consecutive runs of `findings` whose evidence files fit one exchange (MAX_TOTAL_CHARS, the reviewer
    bound) and that hold at most MAX_EXCHANGE_FINDINGS findings. A file shared by several findings is counted
    once per chunk; a finding whose own files exceed the bound still gets a chunk of its own."""
    chunks: list[list[Finding]] = []
    cur: list[Finding] = []
    files: set[str] = set()
    size = 0
    for f in findings:
        own = {p.file for p in f.provenance if p.file in ctx.content}
        new = own - files
        cost = sum(bundle_cost(rel, ctx.content[rel]) for rel in new)
        if cur and (len(cur) >= MAX_EXCHANGE_FINDINGS or size + cost > MAX_TOTAL_CHARS):
            chunks.append(cur)
            cur, files, size = [], set(), 0
            new = own
            cost = sum(bundle_cost(rel, ctx.content[rel]) for rel in new)
        cur.append(f)
        files |= new
        size += cost
    if cur:
        chunks.append(cur)
    return chunks


def pass_chunks(order: list) -> list[list]:
    """`order` cut into the fewest judge chunks of at most MAX_PASS_FINDINGS, of near-equal size. Fixed slices of
    25 left 26 findings as 25 + 1, and a one-finding chunk's reverse pass is its forward pass: that finding was
    judged twice in the same position, so position bias could never show for it."""
    if not order:
        return []
    n = -(-len(order) // MAX_PASS_FINDINGS)
    size, extra = divmod(len(order), n)
    out, start = [], 0
    for i in range(n):
        end = start + size + (1 if i < extra else 0)
        out.append(order[start:end])
        start = end
    return out


class _Round:
    """One review's ballot round: the skeptic's, the red team's and the judges' exchanges, over its panel, audit and log."""

    def __init__(self, cfg: MaraConfig, providers: Mapping[str, Provider], audit: Audit, say: Callable[[str], None]):
        self.cfg = cfg
        self.providers = providers
        self.audit = audit
        self.say = say

    def _ask_once_more(
        self, ask: Callable[[], tuple[list[T], ReplyRecord | None]]
    ) -> tuple[list[T], ReplyRecord | None, ReplyRecord | None]:
        """`ask()` -> (items, reply record, discarded retry record) of one exchange, asked once more when the reply is
        worth it (mara.audit.worth_retrying). Pure of audit/log writes so distinct model families can run concurrently
        and the main thread records retries and used replies in deterministic order."""
        out, rec = ask()
        if rec is not None and worth_retrying(rec):
            out2, rec2 = ask()
            return out2, rec2, rec
        return out, rec, None

    def _record_retry(self, rec: ReplyRecord | None) -> None:
        if rec is None:
            return
        self.audit.retried(rec)
        why = ", ".join(sorted(set(rec.log_codes))) or rec.kind
        self.say(f"L3/L4: {rec.role} {rec.family} reply rejected ({why}); asked once more")

    def _count_and_tag(self, *recs: ReplyRecord | None) -> str:
        """Count the replies used (mara.audit) and give their log tags, each tag once."""
        used = [rec for rec in recs if rec is not None]
        for rec in used:
            self.audit.record(rec)
        return log_tags(*used)

    # ------------------------------------------------------------------ skeptic and red team
    def skeptics(
        self, ctx: RepoContext, findings: list[Finding], not_independent: dict[str, set[ModelFamily]]
    ) -> tuple[list[SkepticVerdict], frozenset[str]]:
        groups: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            # a skeptic independent of the finding where pick_independent finds one, else the skeptic named, its
            # fallback counted below
            spec, independent = pick_independent(self.cfg, self.cfg.roles.skeptic, not_independent[f.id])
            if not independent:
                self.audit.count(Count.SKEPTIC_SAME_FAMILY)
                self.say(f"L3: no skeptic outside the finder and co-reporting families of {f.id}; {spec.family.value} reviews it")
            groups[spec.name].append(f)
        plans = [(name, exchange_chunks(ctx, group)) for name, group in groups.items()]

        def _run_group(plan: tuple[str, list[list[Finding]]]):
            name, chunks = plan
            prov = self.providers[name]
            return [(fs, *self._ask_once_more(partial(skeptic.run_skeptic, prov, ctx, fs))) for fs in chunks]

        if len(plans) > 1:
            with ThreadPoolExecutor(max_workers=len(plans)) as pool:
                results = list(pool.map(propagated(_run_group), plans))
        else:
            results = [_run_group(p) for p in plans]
        verdicts: list[SkepticVerdict] = []
        unchallenged: set[str] = set()
        for (name, _chunks), group_res in zip(plans, results, strict=True):
            fam = self.providers[name].family.value
            for fs, v, rec, retried in group_res:
                self._record_retry(retried)
                tags = self._count_and_tag(rec)
                unverified = rec.count("unverified_controls") if rec else 0
                if not v:
                    # no usable verdict for this group - a refusal, a provider failure, or a reply the
                    # agent rejected (unparseable, schema-invalid, or not covering every finding exactly
                    # once): the findings went unchallenged, so none of them may reach tier B on the
                    # skeptic's strength, and the counters above keep the run incomplete
                    unchallenged.update(f.id for f in fs)
                verdicts.extend(v)
                self.say(
                    f"L3: skeptic {fam}: {len(v)}/{len(fs)} verdict(s)"
                    + (f", {sum(x.verdict == 'refuted' for x in v)} refuted" if v else "")
                    + (f", {unverified} unverifiable control citation(s) downgraded" if unverified else "")
                    + tags
                )
        return verdicts, frozenset(unchallenged)

    def redteam(self, ctx: RepoContext, findings: list[Finding], not_independent: dict[str, set[ModelFamily]]) -> list[RedTeamNote]:
        groups: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            spec, independent = pick_independent(self.cfg, self.cfg.roles.redteam, not_independent[f.id])
            if not independent:
                self.audit.count(Count.REDTEAM_SAME_FAMILY)
                self.say(f"L3: no red team outside the finder and co-reporting families of {f.id}; {spec.family.value} reviews it")
            groups[spec.name].append(f)
        plans = [(name, exchange_chunks(ctx, group)) for name, group in groups.items()]

        def _run_group(plan: tuple[str, list[list[Finding]]]):
            name, chunks = plan
            prov = self.providers[name]
            return [(fs, *self._ask_once_more(partial(redteam.run_redteam, prov, ctx, fs))) for fs in chunks]

        if len(plans) > 1:
            with ThreadPoolExecutor(max_workers=len(plans)) as pool:
                results = list(pool.map(propagated(_run_group), plans))
        else:
            results = [_run_group(p) for p in plans]
        notes: list[RedTeamNote] = []
        for (name, _chunks), group_res in zip(plans, results, strict=True):
            fam = self.providers[name].family.value
            for fs, n, rec, retried in group_res:
                self._record_retry(retried)
                tags = self._count_and_tag(rec)
                stripped = rec.count("exploit_code_stripped") if rec else 0
                notes.extend(n)
                self.say(f"L3: red team {fam}: {len(n)}/{len(fs)} note(s)"
                         + (f", {sum(x.exploitable == 'yes' for x in n)} exploitable" if n else "")
                         + (f", {stripped} preconditions had exploit code removed" if stripped else "") + tags)
        return notes

    # ------------------------------------------------------------------ judges
    def judges(
        self, ctx: RepoContext, findings: list[Finding], skeptic_by_id: dict[str, SkepticVerdict], not_independent: dict[str, set[ModelFamily]]
    ) -> list[JudgeVote]:
        votes: list[JudgeVote] = []
        judge_fams = [self.providers[n].family for n in self.cfg.roles.judges]
        min_ind = self.cfg.gate.min_independent_judges

        def independent(f: Finding) -> int:
            return sum(1 for fam in judge_fams if fam not in not_independent[f.id])

        def left_to_its_independent_judges(f: Finding) -> bool:
            # finder corroboration (mara.scoring.jury.corroborable), counted on the finders alone: the families not
            # independent of the finding are not asked, so that it stands or goes to a human on its independent judges
            # alone and no discounted vote of theirs is in its score
            return jury.corroborable(len(f.finder_families), independent(f), min_ind, self.cfg.gate.finder_corroboration)

        plans: list[tuple[str, str, set[str], list[list[dict]]]] = []
        for name in self.cfg.roles.judges:
            prov = self.providers[name]
            fam = prov.family.value
            # anti self-preference: a family not independent of the finding (one of its finders or co-reporting
            # families) judges it only when fewer independent judges remain than the quorum asks for and the finding is
            # not left to them (finder corroboration, above); it then votes with a discounted weight (self_family), and
            # is otherwise excluded and counted.
            eligible, self_ids = [], set()
            for f in findings:
                if prov.family not in not_independent[f.id]:
                    eligible.append(f)
                elif independent(f) < min_ind and not left_to_its_independent_judges(f):
                    eligible.append(f)
                    self_ids.add(f.id)
                else:
                    self.audit.count(Count.SELF_PREFERENCE_EXCLUSIONS)
            self.audit.count(Count.SELF_FAMILY_FALLBACK_VOTES, len(self_ids))
            if not eligible:
                continue
            # one seeded order over all eligible findings, cut into bounded chunks; each chunk's reverse
            # pass is that chunk mirrored, so every finding is still seen in two mirrored positions
            order, _ = blinded_batches(eligible, skeptic_by_id, ctx.content_hash + prov.family.value)
            plans.append((name, fam, self_ids, pass_chunks(order)))

        def _run_judge(plan: tuple[str, str, set[str], list[list[dict]]]):
            name, _fam, self_ids, chunks = plan
            prov = self.providers[name]
            out = []
            for fwd in chunks:
                rev = list(reversed(fwd))
                v1, r1, rt1 = self._ask_once_more(partial(judge.run_judge, prov, fwd, "forward", self_ids))
                v2, r2, rt2 = self._ask_once_more(partial(judge.run_judge, prov, rev, "reverse", self_ids))
                out.append((fwd, v1, r1, rt1, v2, r2, rt2))
            return out

        if len(plans) > 1:
            with ThreadPoolExecutor(max_workers=len(plans)) as pool:
                results = list(pool.map(propagated(_run_judge), plans))
        else:
            results = [_run_judge(p) for p in plans]
        for (_name, fam, self_ids, _chunks), judge_res in zip(plans, results, strict=True):
            for fwd, v1, r1, rt1, v2, r2, rt2 in judge_res:
                self._record_retry(rt1)
                self._record_retry(rt2)
                tags = self._count_and_tag(r1, r2)
                votes.extend(v1 + v2)
                self.say(
                    f"L4: judge {fam}: {len(fwd)} finding(s) ({len(self_ids & {b['finding_id'] for b in fwd})} self-family)"
                    f" × 2 passes → {len(v1) + len(v2)} votes" + tags
                )
        return votes
