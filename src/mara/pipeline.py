"""Orchestrator: L0 tools -> L1 context -> L2 reviewers -> L3 skeptic/red team -> L4 blinded jury
-> L5 deterministic scoring and reports. No layer talks to another except through validated
schemas; reviewers never see each other's output; judges never see model identity.
"""

from __future__ import annotations

import datetime as dt
import functools
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import ballot_round, context_window, exchange, reviewer_round, settlement
from .agents import context_agent
from .agents.context_agent import ContextView
from .audit import Audit, Count, log_tags
from .config import MaraConfig
from .context import repo_map
from .context.repo_map import RepoContext, build_context, bundle_cost, restrict_to_increment
from .deadline import timed
from .decisions import Selection
from .invocation import ProviderMode, calibration_answer_key, check_base, check_increment_head, check_provider_mode
from .progress import Progress
from .providers import make_provider
from .providers.base import Provider
from .providers.budget import ExchangeBudget, Limited
from .report.assembly import ReportMetadata, assemble
from .review_status import Assessment, GatePolicy, ReviewFacts, SecretPreflight, assess, secret_preflight
from .reviewed_content import ReviewedContent
from .reviewer_round import ReviewerFindings
from .schemas import (
    DimensionScore,
    MlBomEntry,
    ModelEvalStatus,
    ReviewReport,
)
from .scoring import jury
from .scoring.dimension_score import score_dimension
from .scoring.outcome import OutcomePolicy
from .tools.evidence import ToolEvidence
from .tools.runner import ToolRun, load_prerecorded, run_all
from .workspace import Workspace, check_outside
from .workspace import root as environment_root


@dataclass(frozen=True)
class Stages:
    """What a review's stages handed in, up to its jury scoring and dimension scores: the bundle, the tool evidence, the
    secret preflight's decision on source egress, the context view, the reviewers' findings, the ballots, the jury
    scoring (its rows carry the human decisions applied), the dimension scores, the reviewed content and the base of an
    incremental review."""

    ctx: RepoContext
    tools: ToolEvidence
    egress: SecretPreflight
    context_view: ContextView | None
    reviewed: ReviewerFindings
    ballots: ballot_round.Ballots
    scoring: jury.JuryScoring
    dimensions: list[DimensionScore]
    content: ReviewedContent
    base_ref: str | None
    over_exchange_limit: bool = False  # the context and reviewer calls were not made: they would pass the exchange limit


class Pipeline:
    def __init__(self, cfg: MaraConfig, *, mock_fixtures: str | None = None, out_dir: Path | None = None,
                 progress: Progress | None = None, run_tools: Callable[..., list[ToolRun]] | None = None,
                 root: Path | None = None, report_dir: Path | None = None):
        self.cfg = cfg
        # the MARA workspace MARA's own evidence is read from (mara.workspace), fixed here for the whole review: the
        # ticket backlog, the ML-BOM, the decision files and training register, the signature bundle, the model
        # evaluations and the calibration samples; MARA_HOME (else the working directory) when none is given
        self.root = (Path(root) if root is not None else environment_root()).resolve()
        # that root as a Workspace, with the tool directory and trivy cache the environment names now: fixed here, like the
        # root, for the tool runner below and for the check that none of them lies inside the target
        self.workspace = Workspace.from_env(root=self.root)
        # a runner with run_all's signature (mara.tools.runner), for the main tool run and the live secret preflight; one
        # that is not given is run_all of this workspace
        self._run_tools = run_tools if run_tools is not None else functools.partial(run_all, workspace=self.workspace,
                                                                                     in_country=cfg.site != "global")
        # the live view `mara serve` draws (mara.progress); a no-op unless `mara review --progress-file` is given
        self.progress = progress if progress is not None else Progress()
        self.out_dir = out_dir or self.root / "out"  # below the root, like `mara review --out`
        self.report_dir = report_dir or self.out_dir  # the CLI stages context.json with the reports
        self.tool_dir = self.out_dir / "tool-runs" / uuid.uuid4().hex if report_dir else self.out_dir
        self.providers: dict[str, Provider] = {m.name: make_provider(m, mock_fixtures) for m in cfg.models}
        # the exchanges this review may make (GLOSSARY.md: exchange limit); run() puts every provider under it
        from threading import Event

        self.cancel = Event()
        self.receipt: dict = {}
        self.checkpoint: Path | None = None
        self.budget = ExchangeBudget(cfg.limits.max_exchanges)
        # Counters (default 0) and the jury's statistics; becomes the report's bias_audit (GLOSSARY.md: bias audit)
        self.audit = Audit()
        self.log: list[str] = []
        # G-11: the human queue tightens when its ticket backlog is over the limit (it queues fewer findings, tier C ones included)
        from .decisions import read_backlog
        from .human_queue import tightening

        self.tightening = tightening(cfg, read_backlog(cfg, self.root))
        # read once and held only here: the jury outcome, the gate, the audit and the log see the same tightening
        # (docs/adr/0007-review-status-and-gate.md)
        self.outcome_policy = OutcomePolicy.from_config(cfg, alpha_threshold=self.tightening.alpha_threshold,
                                                        exclude_tier_c=self.tightening.exclude_tier_c)
        self.gate_policy = GatePolicy.from_config(cfg)
        self.jury = jury.Jury.from_config(cfg)
        from .mlbom import status_for_config

        self.ml_bom_status = status_for_config(cfg, self.root)

    @property
    def backlog(self) -> int | None:
        return self.tightening.backlog

    @property
    def queue_tightened(self) -> bool:
        return self.tightening.tightened

    # ------------------------------------------------------------------ helpers
    def _p(self, name: str) -> Provider:
        return self.providers[name]

    def _say(self, msg: str) -> None:
        self.log.append(msg)
        self.progress.log(msg)

    # ------------------------------------------------------------------ L1
    def run_context(self, ctx: RepoContext) -> ContextView | None:
        """C4-lite architecture view from a dedicated context agent (assessment #19).

        Every fact must cite a verbatim file:line quote; unverified items are dropped and
        counted. A refused, empty or echoed call yields no view: reviewers then run without
        context facts and the run is marked incomplete (fail-closed, never fabricated).
        """
        name = self.cfg.roles.context
        if not name:
            return None
        prov = self._p(name)
        fam = prov.family.value
        view, records = context_agent.run_context_agent(prov, ctx)
        for rec in records:
            self.audit.record(rec)
        self._say(f"L1: context {fam}: {len(view.items) if view else 0} fact(s)" + log_tags(*records))
        return view

    def select_decisions(self, content: ReviewedContent) -> Selection:
        """The decision files of the workspace, selected against `content`, the reviewed content of this review: the
        decisions usable on it, and why each of the others is not (mara.decisions)."""
        from .decisions import TrainingRequirement, select
        from .decisions import load as load_decisions

        loaded = load_decisions(self.root / "calib" / "decisions")
        return select(loaded.decisions, content, TrainingRequirement.from_config(self.cfg.training, self.root))

    # ------------------------------------------------------------------ run
    def _context_windows(self, ctx: RepoContext) -> bool:
        """An L2 line for each model that reads the bundle (the reviewers and the context model) whose endpoint was asked
        or said a window: its context window against what the largest batch's prompt needs (mara.context_window), a
        warning when it is smaller, never a refusal. When a model reports a smaller window, tightens ctx.max_batch_chars
        so subsequent batches fit that window and returns True."""
        sizes = [sum(bundle_cost(path, text) for path, text in batch.content.items()) for batch in ctx.batches()]
        if not sizes:
            return False
        readers = dict.fromkeys([*self.cfg.roles.reviewers, *([self.cfg.roles.context] if self.cfg.roles.context else [])])
        windows = [context_window.Window(name, self.providers[name].asks_context_window, self.providers[name].context_window())
                   for name in readers]
        for line in context_window.lines(windows, max(sizes)):
            self._say(line)
        current = ctx.max_batch_chars if ctx.max_batch_chars is not None else repo_map.MAX_TOTAL_CHARS
        limit = context_window.batch_char_limit(windows, current)
        if limit < current:
            ctx.max_batch_chars = limit
            new_batches = sum(1 for _ in ctx.batches())
            self._say(f"L2: batching: tightened batch size to {limit:,} chars ({new_batches} batch(es))")
            return True
        return False

    @timed
    def run(self, target: str | Path, *, sarif_dir: Path | None = None, provider_mode: ProviderMode = ProviderMode.live,
            base_ref: str | None = None, calibration_sample: bool = False, psirt_event: dict | None = None,
            fail_on_gate: bool = False) -> ReviewReport:
        # the providers it will call, not the config's models: tests replace self.providers after Pipeline(cfg)
        check_provider_mode({p.spec.provider for p in self.providers.values()}, provider_mode)
        controlled = self.checkpoint is not None or self.cfg.limits.model_dump(exclude_none=True, exclude={"max_exchanges"})
        if self.budget.limit is not None or controlled:
            # here, not in __init__: the providers a review calls are the ones in place when it starts, and every call
            # of each then counts against the one budget, whoever makes it (mara.providers.budget)
            self.providers = {n: p if isinstance(p, Limited) else Limited(p, self.budget) for n, p in self.providers.items()}
        if self.cfg.site != "global":
            self._say(f"L0: site {self.cfg.site}: an in-country review under policy P9, nothing of it is to leave the country: "
                      "osv-scanner checks the offline OSV database (the packages the target lists, no transitive ones) "
                      "and zizmor runs offline")
        target = Path(target).resolve()
        # before anything runs: the tools come from, and P8/the backlog were read from, the MARA
        # workspace; none of it may be supplied by the repository under review
        check_outside(target, workspace=self.workspace)
        from .journal import validate_storage

        validate_storage(self.checkpoint, target, self.out_dir, self.cfg.limits.daily_cost_microusd,
                         strict=provider_mode == ProviderMode.live and self.cfg.rollout.phase == "blocking")
        answer_key = calibration_answer_key(target, self.root) if calibration_sample else None
        if base_ref:  # an empty one is no base; a refused one leaves no output directory behind
            check_base(target, base_ref)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        signed: bool | None = None
        deployment: dict = {}
        signature: str | None = None  # the report's ml_bom_signature
        if self.cfg.ml_bom.require_signature:
            # P7 checked offline that the bundle belongs to the BOM; here cosign verifies the signature and its signer
            from .mlbom import verify_signature

            if self.cfg.ml_bom.deployments:
                from .mlbom import verify_deployments

                deployment = verify_deployments(self.cfg, self.root)
                signed, why = True, ""
            else:
                signed, why = verify_signature(self.cfg, self.root)
            signature = "verified" if signed else f"failed: {why}"
        from .attestation import serving

        self.receipt = serving(self.cfg, deployment, dt.datetime.now(dt.UTC)) if provider_mode == ProviderMode.live else {}
        ctx = self._bundle(target, base_ref)
        tools, egress = self._tools(target, sarif_dir, provider_mode, answer_key)
        if base_ref:
            check_increment_head(target, ctx.commit)
        # The context calls and the reviewer round are counted before any is made: a round asked in part leaves some
        # of the bundle unread by some reviewer, at the cost of every exchange it did make. What the ballot round needs
        # depends on the findings, so it is held by the budget alone, call by call.
        if controlled and signed is not False and not egress.blocked:
            import hashlib

            from . import __version__
            from .providers.controls import Controls

            fixtures = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for provider in self.providers.values()
                        if isinstance(provider, Limited) and hasattr(provider.inner, "fixtures")
                        for path in provider.inner.fixtures.glob("*.json")}
            identity = [__version__, fixtures, self.cfg.model_dump(mode="json"), str(ReviewedContent.of_bundle(ctx)), str(target), base_ref,
                        str(provider_mode), calibration_sample, exchange.EXCHANGE_VERSION, deployment, self.receipt]
            self.budget.controls = Controls(self.budget, self.cfg.limits, self.checkpoint, identity)
        if self.cfg.limits.daily_cost_microusd is not None and self.budget.controls:
            ledger = self.budget.controls.daily
            if ledger.resolve() != ledger or ledger.is_relative_to(target) or ledger.is_relative_to(self.out_dir.resolve()):
                raise ValueError("daily ledger must be separate from target and reports")
        planned = reviewer_round.planned_exchanges(ctx, self.cfg)
        controls = self.budget.controls
        over_limit = not egress.blocked and not (controls and controls.resuming) and not self.budget.covers(planned)
        if over_limit:
            self._say(f"L2: the context and reviewer calls need {planned} exchange(s), the exchange limit is {self.budget.limit}: none is made")
        if signed is False:
            self.progress.skip("context", "ML-BOM signature unverified")
            self.progress.skip("reviewers", "ML-BOM signature unverified")
            context_view = None
            reviewed = ReviewerFindings(raw_count=0, findings=[])
        else:
            context_view, reviewed, over_limit = self._review_models(ctx, egress, planned, over_limit)
        ballots = ballot_round.run(ctx, reviewed.findings, cfg=self.cfg, providers=self.providers, audit=self.audit,
                                   say=self._say, progress=self.progress)
        if self.receipt and serving(self.cfg, deployment, dt.datetime.now(dt.UTC)) != self.receipt:
            raise ValueError("serving identity changed during review")
        if controls:
            controls.check()
        if self.budget.refused:
            self.audit.set(Count.EXCHANGES_REFUSED_AT_LIMIT, self.budget.refused)
            why = str(dict(controls.reasons)) if controls else f"the exchange limit of {self.budget.limit} was reached"
            self._say(f"L5: {self.budget.refused} exchange(s) refused: {why}")
        stages = self._score(ctx, tools, egress, context_view, reviewed, ballots, base_ref, over_limit)
        assessment = self._assess(stages, fail_on_gate, signed)
        self.progress.begin("report")
        report = assemble(stages, assessment, self._metadata(signature), cfg=self.cfg, target=target, provider_mode=provider_mode,
                          generated_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                          provider_manifest=self._provider_manifest(),
                          bias_audit={**self.audit, Count.EXCHANGE_VERSION.value: exchange.EXCHANGE_VERSION}, psirt_event=psirt_event)
        self._say(
            f"L5: human queue: {len(report.human_queue)} item(s)"
            + (
                f" [TIGHTENED: backlog {self.tightening.backlog} > {self.cfg.human_queue.backlog_limit}, "
                f"alpha threshold {self.outcome_policy.alpha_threshold}"
                f"{', tier C not queued' if self.outcome_policy.exclude_tier_c else ''}]"
                if self.queue_tightened
                else ""
            )
        )
        if controls:
            report.execution = controls.summary()
        if self.receipt:
            report.execution["serving"] = self.receipt
        if self.identity_conflicts:
            report.execution["identity_conflicts"] = self.identity_conflicts
        if deployment:
            report.execution["deployments"] = deployment
        if report.ml_bom:
            self._say("L0: ML-BOM: " + ", ".join(f"{n} {v.status}" for n, v in report.ml_bom.items()))
        self._say(f"L5: PSIRT hand-off: {len(report.psirt)} finding(s)" if self.cfg.psirt.enabled else "L5: PSIRT hand-off disabled")
        self.progress.done("report", f"{len(report.human_queue)} human-queue item(s), {len(report.psirt)} PSIRT payload(s)")
        return report

    # ------------------------------------------------------------------ stages
    def _review_models(self, ctx: RepoContext, egress: SecretPreflight, planned: int, over_limit: bool
                       ) -> tuple[ContextView | None, ReviewerFindings, bool]:
        if not egress.blocked and not over_limit:  # only a review that will send its bundle asks
            if self._context_windows(ctx):
                planned = reviewer_round.planned_exchanges(ctx, self.cfg)
                if not (self.budget.controls and self.budget.controls.resuming) and not self.budget.covers(planned):
                    over_limit = True
                    self._say(f"L2: the context and reviewer calls need {planned} exchange(s), "
                              f"the exchange limit is {self.budget.limit}: none is made")
        context_view = self._context(ctx, egress, over_limit)
        reviewed = reviewer_round.run(ctx, context_view, cfg=self.cfg, providers=self.providers, audit=self.audit, say=self._say,
                                      progress=self.progress, egress_blocked=egress.blocked, over_exchange_limit=over_limit)
        return context_view, reviewed, over_limit

    def _bundle(self, target: Path, base_ref: str | None) -> RepoContext:
        prog = self.progress
        prog.begin("bundle")
        ctx = build_context(target)
        if base_ref:
            # incremental review (assessment #14): keep the changed files, their import
            # neighbours and every build and dependency file; everything else is excluded, not silently kept
            changed, related = restrict_to_increment(ctx, base_ref)
            self.audit.set(Count.BUNDLE_FILES_CHANGED, len(changed))
            self.audit.set(Count.BUNDLE_FILES_RELATED, len(related))
            self._say(f"L1: incremental review vs {base_ref}: {len(changed)} changed, {len(related)} related file(s) in bundle")
        for prov in self.providers.values():
            prov.bind_target(ctx.root)
        self._say(f"L1: {ctx.summary()}")
        prog.done("bundle", f"{len(ctx.content)} file(s) in the bundle, {len(ctx.omitted)} omitted, {len(ctx.excluded)} excluded")
        return ctx

    def _tools(self, target: Path, sarif_dir: Path | None, provider_mode: ProviderMode,
               answer_key: list[dict] | None) -> tuple[ToolEvidence, SecretPreflight]:
        prog = self.progress
        prog.begin("tools")
        prerecorded = bool(sarif_dir and sarif_dir.is_dir())
        if prerecorded and sarif_dir is not None:
            tool_runs = load_prerecorded(sarif_dir)
            self._say(f"L0: ingested {len(tool_runs)} pre-recorded SARIF file(s) from {sarif_dir}")
        else:
            tool_runs = self._run_tools(target, self.tool_dir / "tools")
            for r in tool_runs:
                self._say(f"L0: {r.tool}: {'ran' if r.ran else 'skipped'} {r.note} ({len(r.results)} results)")
        if provider_mode == "live" and prerecorded:
            # Pre-recorded SARIF cannot authorize egress from the current working tree.
            preflight = self._run_tools(target, self.tool_dir / "live-secret-preflight", enabled=["gitleaks"])
            tool_runs = [r for r in tool_runs if r.tool != "gitleaks"] + preflight
        tools = ToolEvidence(runs=tool_runs)
        # Live source egress is blocked before any provider sees data if the trusted local
        # secret scan is unavailable or reports secrets (mara.review_status). The masked manifest remains reviewable.
        egress = secret_preflight(provider_mode, tools.runs_of("gitleaks"), answer_key)
        if answer_key is not None and (egress.exempted or egress.unexplained):
            self.audit.set(Count.SECRET_PREFLIGHT_CALIBRATION_EXEMPTED, len(egress.exempted))
            self._say(f"L0: secret preflight: {len(egress.exempted)} seeded secret(s) declared by the calibration answer key, "
                      f"{len(egress.unexplained)} other finding(s)")
        prog.done("tools", f"{len(tools.ran)} of {len(tool_runs)} tool(s) ran, {len(tools.results)} result(s)"
                  + ("; source egress blocked by the secret preflight" if egress.blocked else ""))
        return tools, egress

    def _context(self, ctx: RepoContext, egress: SecretPreflight, over_exchange_limit: bool = False) -> ContextView | None:
        prog = self.progress
        # L1.5: the C4-lite context view takes one exchange per batch; it must not run when egress is blocked, nor when it and
        # the reviewer round together would pass the exchange limit
        if egress.blocked or over_exchange_limit or not self.cfg.roles.context:
            prog.skip("context", "source egress blocked by the secret preflight" if egress.blocked
                      else "the exchange limit would be passed" if over_exchange_limit else "no context role configured")
            context_view = None
        else:
            prog.begin("context")
            context_view = self.run_context(ctx)
            prog.done("context", f"{len(context_view.items) if context_view else 0} verified fact(s)")
        if context_view is not None:
            (self.report_dir / "context.json").write_text(context_view.model_dump_json(indent=2), encoding="utf-8")
            self.audit.set(Count.CONTEXT_VIEW_ITEMS, len(context_view.items))
        return context_view

    def _score(self, ctx: RepoContext, tools: ToolEvidence, egress: SecretPreflight, context_view: ContextView | None,
               reviewed: ReviewerFindings, ballots: ballot_round.Ballots, base_ref: str | None,
               over_exchange_limit: bool = False) -> Stages:
        """The jury scoring with its rows finished (mara.settlement) by the usable decisions on the reviewed content, and
        the dimension scores, with everything the stages before handed in. Before the scoring, the tool triage is applied
        to the tool alerts (_triage_tools, which counts what it did in the audit). The audit counts the rows a decision
        settled and, by why, the decisions not usable on this content (a decision on other content is not counted)."""
        self.progress.begin("scoring")
        findings = reviewed.findings
        content = ReviewedContent.of_bundle(ctx)
        self._triage_tools(ctx, tools, content)  # before scoring: an alert ruled a false positive corroborates nothing
        from dataclasses import replace
        from urllib.parse import urlsplit

        from .bias.diversity import identity_conflicts

        seats = self._provider_manifest()
        for seat in seats:
            provider = self.providers[seat["name"]]
            seat["host"] = urlsplit(provider.spec.base_url or "").hostname
            seat["identity_missing"] = getattr(provider, "identity_missing", False)
            if receipt := self.receipt.get(seat["name"]):
                seat.update(deployment=receipt["deployment"], weights=receipt["weights"])
                if any(model != receipt["served"] for model in seat["served_models"]):
                    seat["identity_missing"] = True
            elif provider.model in self.cfg.ml_bom.deployments and any(name != provider.model for name in seat["served_models"]):
                seat["identity_missing"] = True
        conflicts = identity_conflicts(seats)
        self.identity_conflicts = sorted(conflicts)
        panel = replace(self.jury, identity_conflicts=frozenset(conflicts))
        scoring = jury.score(findings, ballots, tools.corroborating_results, jury=panel, policy=self.outcome_policy,
                             tool_path_prefix=ctx.repo_prefix, internet_exposed=self.cfg.gate.internet_exposed)
        self.audit.set(Count.POSITION_FLIPS, scoring.position_flips)
        self.audit.set(Count.FINDER_CORROBORATED_QUORUMS, sum(c.finder_corroborated for c in scoring.rows))
        selection = self.select_decisions(content)
        self.audit.set(Count.HUMAN_DECISIONS_APPLIED, settlement.finish(findings, scoring.rows, selection, content,
                                                                        outcome_policy=self.outcome_policy, gate_policy=self.gate_policy))
        for why, n in selection.by_reason().items():
            if why != "unbound":
                self.audit.set_reason(Count.HUMAN_DECISIONS_NOT_USABLE, why, n)
        cons_by_id = scoring.rows_by_id()
        dims = []
        for d in self.cfg.dimensions:
            dims.append(score_dimension(d, findings, cons_by_id, tools.ran_for(d)))
        return Stages(ctx=ctx, tools=tools, egress=egress, context_view=context_view, reviewed=reviewed, ballots=ballots, scoring=scoring,
                      dimensions=dims, content=content, base_ref=base_ref, over_exchange_limit=over_exchange_limit)

    def _triage_tools(self, ctx: RepoContext, tools: ToolEvidence, content: ReviewedContent) -> None:
        """Apply the workspace's tool triage (GLOSSARY.md) to this review's tool alerts when the config enables it: each
        alert gets its fingerprint, and each one a usable entry rules on carries the ruling from here on. A triage file
        that lies inside the target, whatever the config calls it (a symbolic link, a workspace that holds the target),
        is not read: the target's rulings on itself count for nothing. A target with no name of its own takes no
        ruling (mara.tool_triage.apply). The audit counts the alerts triaged, the entries for this target that are not
        usable, by why, and the usable ones that matched nothing."""
        cfg = self.cfg.tool_triage
        if not cfg.enabled:
            return
        import datetime as dt
        import json

        from . import tool_triage
        from .decisions import TrainingRequirement
        from .workspace import resolve

        tool_triage.stamp(tools.results, ctx.content, ctx.repo_prefix)
        path = resolve(cfg.file, self.root).resolve()
        if path.is_relative_to(Path(ctx.root).resolve()):
            self.audit.set_reason(Count.TOOL_TRIAGE_NOT_USABLE, tool_triage.FILE_INSIDE_TARGET, 1)
            self._say(f"L0: tool triage: {cfg.file} lies inside the target and is not read")
            return
        try:
            named = json.loads(ctx.identity)[0] == "git"  # mara.context.repo_map.target_identity: "git" or "path"
        except (ValueError, IndexError, TypeError):
            named = False
        loaded = tool_triage.load(path)
        applied = tool_triage.apply(tools.results, loaded, target_id=content.target_id, target_named=named, today=dt.date.today(),
                                    max_days=cfg.max_days, training=TrainingRequirement.from_config(self.cfg.training, self.root))
        self.audit.set(Count.TOOL_ALERTS_TRIAGED, applied.triaged)
        self.audit.set(Count.TOOL_TRIAGE_STALE, applied.stale)
        for why, n in applied.not_usable.items():
            self.audit.set_reason(Count.TOOL_TRIAGE_NOT_USABLE, why, n)
        for problem in loaded.malformed:
            self._say(f"L0: tool triage: {problem}")
        self._say(f"L0: tool triage: {applied.triaged} alert(s) triaged, {sum(applied.not_usable.values())} entr(ies) not usable, "
                  f"{applied.stale} stale")

    def _assess(self, stages: Stages, fail_on_gate: bool, signed: bool | None) -> Assessment:
        """The review facts the stages handed in, the ML-BOM signature check among them, and the review status and gate
        decided from them."""
        tools = stages.tools
        incomplete = tuple(self.audit.incomplete_reasons())
        if self.identity_conflicts:
            incomplete += ("model_identity_conflict",)
        facts = ReviewFacts(context_complete=stages.ctx.complete, egress_blocked=stages.egress.blocked,
                            required_tools_ran=tools.complete_for(self.cfg.dimensions), ml_bom_signature=signed,
                            context_view_missing=bool(self.cfg.roles.context) and stages.context_view is None,
                            incomplete_counters=incomplete,
                            rollout_phase=self.cfg.rollout.phase, fail_on_gate=fail_on_gate,
                            exchange_limit_reached=stages.over_exchange_limit or self.budget.refused > 0)
        consensus = stages.scoring.rows
        assessment = assess(facts, consensus, tools.results, stages.dimensions, self.outcome_policy, self.gate_policy)
        if assessment.tier_c_blocked_while_tightened:
            self.audit.set(Count.TIER_C_BLOCKED_WHILE_TIGHTENED, assessment.tier_c_blocked_while_tightened)
        self.audit.set_alpha(stages.scoring.global_alpha)
        for k, v in stages.scoring.family_agreement.items():
            self.audit.set_pair(Count.JUDGE_AGREEMENT, k, v)
        self.progress.done("scoring", f"review {assessment.review_status}, gate {'passed' if assessment.gate_passed else 'blocked'}")
        return assessment

    def _metadata(self, signature: str | None) -> ReportMetadata:
        """The report metadata (GLOSSARY.md) as this review ran under them."""
        # G-8: latest red-team evaluation verdict per family (garak / CyberSecEval), 'none' until one has run
        from .model_eval import family_eval_status

        evaluated = sorted({m.family.value for m in self.cfg.models if m.provider != "mock"})
        return ReportMetadata(
            rollout_phase=self.cfg.rollout.phase,
            human_queue_tightening=self.tightening.record(),
            # G-7: which self-hosted weights the report was produced with, as the ML-BOM knows them
            ml_bom={n: MlBomEntry(model_id=st.model_id, status=st.status, component=st.component_name, version=st.component_version,
                                  sha256=st.digest)
                    for n, st in self.ml_bom_status.items()},
            ml_bom_signature=signature,
            model_eval={fam: ModelEvalStatus(**v) for fam, v in family_eval_status(self.root, evaluated).items()},
        )

    def _provider_manifest(self) -> list[dict]:
        """Every provider, the models it served in this review and the code of each of its failed calls with how many
        (mara.exchange.call; only the codes is_provider_error admits), for the report's provider manifest."""
        return [{"name": n, "type": p.spec.provider, "family": p.family.value, "model": p.model,
                 "served_models": sorted(getattr(p, "served_models", ())),
                 "error_codes": dict(sorted(getattr(p, "error_codes", {}).items()))} for n, p in self.providers.items()]
