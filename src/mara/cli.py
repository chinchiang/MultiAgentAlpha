from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table
from typer.core import TyperGroup

from .invocation import (
    EXIT_GATE,
    EXIT_PSIRT,
    AdmittedInvocation,
    InvocationError,
    ProviderMode,
    ReviewInvocation,
    admit,
    exit_code,
)
from .pipeline import Pipeline
from .report.markdown_out import enforcement_wording, write_markdown
from .report.publication import STAGING_PREFIX, publish
from .report.sarif_out import write_sarif
from .schemas import DIMENSION_LABELS, ReviewReport

app = typer.Typer(add_completion=False,
                  help="MARA - Multi-Agent Review Architecture. `mara` alone starts the local web workbench, as `mara serve` does.")
console = Console()


def _version(value: bool) -> None:
    """--version: print the package version (mara.__version__) and exit, before any command runs."""
    if value:
        from . import __version__
        console.print(__version__)
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context,
         version: bool = typer.Option(False, "--version", callback=_version, is_eager=True,
                                      help="Show the MARA version and exit")) -> None:
    """Without a command, start the workbench as `mara serve` with no options does."""
    if ctx.invoked_subcommand is None:
        # serve's own command parses an empty argument list, so its options' defaults are the ones used (ctx.invoke on
        # the command would parse sys.argv; on the bare function it would pass Typer's OptionInfo objects as the values)
        serve_cmd = cast(TyperGroup, ctx.command).commands["serve"]
        with serve_cmd.make_context("serve", [], parent=ctx) as sub:
            serve_cmd.invoke(sub)


@contextmanager
def _usage_errors() -> Iterator[None]:
    """A review invocation's usage error (mara.invocation) as click's, on the option it names."""
    try:
        yield
    except InvocationError as e:
        raise typer.BadParameter(str(e), param_hint=e.param) from e


@app.command()
def review(
    target: Path = typer.Argument(..., help="Repository or directory to review"),
    config: Path | None = typer.Option(None, "--config", "-c", show_default=False,
                                       help="default: <workspace>/config/mara.yaml (config/mara.mock.yaml with --provider mock)"),
    provider: ProviderMode = typer.Option(ProviderMode.live, "--provider"),
    out: Path | None = typer.Option(None, "--out", "-o", show_default=False, help="default: <workspace>/out"),
    publication_id: UUID | None = typer.Option(None, "--publication-id", help="Caller-assigned UUID for this report publication"),
    sarif_dir: Path | None = typer.Option(None, "--sarif-dir", help="Ingest pre-recorded L0 SARIF instead of running tools"),
    mock_fixtures: Path | None = typer.Option(None, "--mock-fixtures"),
    fail_on_gate: bool = typer.Option(False, "--fail-on-gate", help="Exit 2 when the gate blocks (implied by rollout.phase: blocking)"),
    notify_psirt: bool = typer.Option(False, "--notify-psirt", help="POST internal PSIRT hand-off payloads to the configured PSIRT webhook"),
    psirt_event: Path | None = typer.Option(None, "--psirt-event", help="PSIRT-confirmed incident event JSON for legal clock anchors"),
    psirt_resend: bool = typer.Option(False, "--psirt-resend", help="With --notify-psirt: send even findings the ledger says were already delivered"),
    base: str | None = typer.Option(None, "--base",
                                    help="Incremental review: files changed since this git ref, plus import neighbours and every "
                                         "build and dependency file"),
    calibration_sample: bool = typer.Option(False, "--calibration-sample",
                                            help="The target is a labelled sample under <workspace>/calib/samples/: the secrets its "
                                                 "answer key declares (CWE-798) do not block live egress; any other secret still does"),
    progress_file: Path | None = typer.Option(None, "--progress-file",
                                              help="Write the review's live progress (stages, log lines) to this JSON file; `mara serve` reads it"),
):
    """Run the six-layer review and write out/report.sarif, out/report.md, out/report.json."""
    from .workspace import Workspace

    # The defaults are MARA's own files, so they resolve against the workspace (MARA_HOME, else the working
    # directory) like every other trust anchor: with MARA_HOME set and the job running inside the target,
    # a relative default would let the reviewed repository supply the config (models, endpoints, gate).
    workspace = Workspace.from_env()  # the one place this command reads the environment; the rest is handed this value
    out = out if out is not None else workspace.root / "out"
    inv = ReviewInvocation(target=target, config=config, provider=provider, out=out, sarif_dir=sarif_dir, mock_fixtures=mock_fixtures,
                           fail_on_gate=fail_on_gate, notify_psirt=notify_psirt, psirt_event=psirt_event, psirt_resend=psirt_resend,
                           publication_id=publication_id.hex if publication_id else None,
                           base=base, calibration_sample=calibration_sample, progress_file=progress_file)
    with _usage_errors():
        # the paths before the config is even read; the pipeline repeats the workspace, tool and trivy checks
        # pre-recorded SARIF is tool evidence, mock fixtures are the models' answers and a PSIRT event
        # starts legal clocks: from inside the target, the reviewed repository would supply its own verdict
        # the progress file is an output: inside the target it would be bundled into the next review
        admitted = admit(inv, workspace.root)
    progress = admitted.progress  # a no-op without --progress-file; admit leaves it failed on a usage error of its own
    try:
        report, psirt_failed = _review(admitted)
    except BaseException as e:
        # the reports were not all written: the workbench must not read a usage error's exit 2 as a blocked gate
        progress.finish(ok=False, error=type(e).__name__)
        raise
    progress.finish(ok=True)
    # an internal hand-off that did not arrive is an operational failure (EU CRA Article 14 clocks may depend on it):
    # never a green run, and its 3 outranks an enforced gate's 2. The reports are written either way.
    # G-10: whether a blocked gate is enforced (the blocking phase, or --fail-on-gate) was decided by mara.review_status
    # and recorded in report.json; the gate's message says which, and the exit code the command ends with
    code = exit_code(psirt_failed, bool(report.gate_enforced))
    why = {EXIT_PSIRT: ": the PSIRT hand-off failed" + (", which outranks the gate" if report.gate_enforced else ""),
           EXIT_GATE: ""}.get(code, ", G-10")
    if not report.gate_passed:
        console.print(f"rollout phase [bold]{admitted.config.rollout.phase}[/bold]: the gate blocked: "
                      f"{enforcement_wording(bool(report.gate_enforced))} (exit {code}{why})")
    if psirt_failed:
        console.print("[bold red]PSIRT hand-off failed for at least one finding; see the ledger and retry with --notify-psirt[/bold red]")
    if code:
        raise typer.Exit(code=code)


def _review(admitted: AdmittedInvocation) -> tuple[ReviewReport, bool]:
    """Run the review of the admitted invocation `admitted` and write every report; returns (report, PSIRT send
    failed). These are click's usage errors, each on the option it names: a usage error of the pipeline's own checks,
    a --psirt-event that is not a readable JSON event, and a workspace inside the target (on TARGET). Any other
    exception is not."""
    out = admitted.invocation.out
    out.mkdir(parents=True, exist_ok=True)
    import sqlite3

    from .deadline import deadline
    from .recovery import recovery

    try:
        with recovery(admitted.invocation.target, out) as checkpoint, TemporaryDirectory(prefix=STAGING_PREFIX, dir=out) as staging:
            with deadline(admitted.config.limits.max_seconds, checkpoint):
                return _review_staged(admitted, Path(staging), checkpoint)
    except (OSError, ValueError, sqlite3.Error) as e:
        if os.environ.get("MARA_RECOVERY_DIR") or admitted.config.ml_bom.deployments or admitted.config.limits.daily_cost_microusd is not None:
            raise typer.BadParameter(str(e)) from e
        raise


def _review_staged(admitted: AdmittedInvocation, staging: Path, checkpoint: Path | None) -> tuple[ReviewReport, bool]:
    """Stage and publish the reports, then perform any requested PSIRT hand-off."""
    from .providers.base import ProviderConfigError
    from .workspace import WorkspaceInsideTarget, resolve

    inv, cfg, progress = admitted.invocation, admitted.config, admitted.progress
    target, out, psirt_event, base = inv.target, inv.out, inv.psirt_event, inv.base
    try:
        pipe = Pipeline(cfg, mock_fixtures=str(inv.mock_fixtures) if inv.mock_fixtures else None, out_dir=out, progress=progress,
                        root=admitted.root, report_dir=staging)
    except ProviderConfigError as e:
        # a provider is not ready in this environment (a configured CA bundle whose file is absent, a key variable that
        # holds no key): one clear line, not a traceback. check-config passes on policies and never builds a provider,
        # so the review is where it shows.
        raise typer.BadParameter(str(e), param_hint="--config") from e
    if checkpoint:
        from .recovery import publication

        publication_id = publication(checkpoint, out, inv.publication_id)
        pipe.checkpoint = checkpoint
    event = None
    if psirt_event:
        # read before the review, and handed to it: the notifications are built once, and the report's psirt holds these
        try:
            event = json.loads(psirt_event.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise typer.BadParameter(f"{psirt_event}: not a readable JSON event ({type(e).__name__})", param_hint="--psirt-event") from e
    try:
        with _usage_errors():
            report = pipe.run(target, sarif_dir=inv.sarif_dir, provider_mode=inv.provider, base_ref=base,
                              calibration_sample=inv.calibration_sample, psirt_event=event, fail_on_gate=inv.fail_on_gate)
    except WorkspaceInsideTarget as e:
        raise typer.BadParameter(str(e), param_hint="TARGET") from e
    write_sarif(report, staging / "report.sarif")
    write_markdown(report, staging / "report.md")
    (staging / "report.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    (staging / "pipeline.log").write_text("\n".join(pipe.log) + "\n", encoding="utf-8")
    if cfg.human_queue.enabled:
        from .report.human_queue_out import write_human_queue

        write_human_queue(report, staging)
    psirt_failed = False
    if cfg.psirt.enabled:
        from .report.psirt_out import send_psirt, write_psirt

        write_psirt(report.psirt, staging / "psirt-notifications.json")
    if checkpoint:
        from .recovery import close_job

        close_job(checkpoint)
        publish(staging, out, publication_id=publication_id)
    else:
        publish(staging, out, publication_id=inv.publication_id)
    if checkpoint and pipe.budget.controls:
        (checkpoint / "published").touch(exist_ok=False)
    if cfg.psirt.enabled:
        if inv.notify_psirt and report.psirt:
            for s in send_psirt(report.psirt, cfg, ledger_path=resolve(cfg.psirt.ledger_file, admitted.root), resend=inv.psirt_resend):
                if s.get("skipped"):
                    console.print(f"PSIRT {s['finding_id']} [{s['dedupe_key']}]: skipped, {s['reason']} (ledger {cfg.psirt.ledger_file})")
                else:
                    psirt_failed |= not s["ok"]
                    status = f"HTTP {s['status_code']}" if s["status_code"] is not None else s.get("error", "no response")
                    console.print(f"PSIRT {s['finding_id']} [{s['dedupe_key']}]: {status} {'ok' if s['ok'] else 'FAILED'}")

    overall = f"{report.overall_score}/100" if report.overall_score is not None else "unavailable (review incomplete)"
    t = Table(title=f"MARA · {target} · overall {overall} · gate {'PASSED' if report.gate_passed else 'BLOCKED'}")
    for col in ("Dimension", "Score", "Accepted", "Rejected", "Awaiting decision", "Tool"):
        t.add_column(col)
    for d in report.dimensions:
        t.add_row(DIMENSION_LABELS[d.dimension], str(d.score), str(d.accepted_findings), str(d.rejected_findings),
                  str(d.human_queue), "yes" if d.tool_ran else "no")
    console.print(t)
    if report.gate_reasons:
        console.print(f"gate reasons: {', '.join(report.gate_reasons)}")
    console.print(f"[bold]wrote[/bold] {out/'report.sarif'}, {out/'report.md'}, {out/'report.json'}"
                  + (f", {out/'human_queue.md'} ({len(report.human_queue)} item(s))" if cfg.human_queue.enabled else "")
                  + (f", {out/'psirt-notifications.json'} ({len(report.psirt)} PSIRT payload(s))" if cfg.psirt.enabled else ""))
    return report, psirt_failed


@app.command()
def export_summary(
    report: Path = typer.Argument(..., exists=True, dir_okay=False, help="report.json written by mara review"),
    out: Path | None = typer.Option(None, "--out", "-o", show_default=False, help="default: <workspace>/out/score-summary.json"),
    label: str | None = typer.Option(None, "--label", help="Target name for the receiving team, chosen by the operator (one line, 1-80 chars)"),
    allow_mock: bool = typer.Option(False, "--allow-mock", help="Export a mock-mode report (tests and demonstrations only)"),
):
    """Write the score summary of a review report (CN-3): its aggregates and facts about the review and the
    export, no finding detail (mara.report.summary_out, GLOSSARY.md: Score summary).
    MARA's ids of the target and revision cross only as pseudonyms keyed by MARA_SUMMARY_KEY, which stays in the
    country; a --label, the operator's choice, is the only name of the target that crosses."""
    from .report.summary_out import SummaryRefused, build_summary, check_destination, load_report, write_summary
    from .workspace import Workspace

    out = out if out is not None else Workspace.from_env().root / "out" / "score-summary.json"
    try:
        source = report.read_bytes()
    except OSError as e:
        raise typer.BadParameter(f"cannot read {report} ({type(e).__name__})", param_hint="REPORT") from e
    try:
        parsed = load_report(source)
        check_destination(out, report, parsed)
        summary = build_summary(parsed, source, key=os.environ.get("MARA_SUMMARY_KEY", ""), label=label, allow_mock=allow_mock)
    except SummaryRefused as e:
        raise typer.BadParameter(str(e), param_hint=e.param_hint) from e
    write_summary(summary, out)
    console.print(f"[bold]wrote[/bold] {out}")


@app.command()
def cvss(vector: str):
    """Score a CVSS 4.0 vector with the FIRST-equivalent calculator."""
    from .scoring import cvss4

    try:
        s = cvss4.score(vector)
    except cvss4.CVSS4Error as e:
        raise typer.BadParameter(str(e), param_hint="VECTOR") from e
    # JSON goes to stdout as is: the rich console would colour it and wrap long strings, which breaks a parser
    typer.echo(json.dumps({"vector": vector, "score": s, "severity": cvss4.severity(s), "nomenclature": cvss4.nomenclature(vector)}))


@app.command()
def check_config(
    config: Path | None = typer.Argument(None, show_default=False, help="default: <workspace>/config/mara.yaml"),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output"),
):
    """Check a config file: its structure, then every configuration policy (P1-P9); exit non-zero when the structure is
    invalid or any policy fails."""
    from rich.markup import escape

    from .credentials import credential_rows
    from .policy import check_config_file
    from .workspace import Workspace

    workspace = Workspace.from_env()
    config = config if config is not None else workspace.root / "config" / "mara.yaml"
    if not config.is_file():
        raise typer.BadParameter(f"config file not found: {config} (run from the MARA workspace, set MARA_HOME or pass the path)",
                                 param_hint="CONFIG")
    # The one check of a config file (policy.check_config_file), the one the workbench's environment page lists too: its
    # structure in full (fields, cross-field checks, unknown keys; a file that is not YAML is an invalid structure) so
    # check-config can never report "policies pass" for a file load_config would refuse, and the policies separately
    # instead of failing the whole validation. The error holds square brackets, which the console must not read as markup.
    check = check_config_file(config, workspace)
    cfg, results = check.config, check.policies
    if cfg is None:
        console.print(f"[red]invalid config structure:[/red] {escape(check.error)}")
        raise typer.Exit(code=1)
    if as_json:
        typer.echo(json.dumps([r.__dict__ for r in results], ensure_ascii=False, indent=1))
    else:
        t = Table(title=f"MARA policy check · {config}")
        for col in ("Policy", "Status", "Reason"):
            t.add_column(col)
        for r in results:
            t.add_row(f"{r.id} {r.name}", "[green]PASS[/green]" if r.passed else "[red]FAIL[/red]", r.reason)
        console.print(t)
    # each model's credential by the variable's name and whether it is set, never its value: after the policies and
    # before the summary, which scripts/calibration_run.py reads as stdout's last line; with --json, on stderr
    rows = credential_rows(cfg.models, os.environ)
    if as_json:
        for row in rows:
            typer.echo(f"credential: {row.model} {row.variable} {row.status}", err=True)
    else:
        t = Table(title="Credentials (names only, never values)",
                  caption="not set: the variable is unset or empty; an anthropic model with no api_key_env may still find an "
                          "ant auth login profile, a bedrock model an AWS profile or role")
        for col in ("Model", "Variable", "Status"):
            t.add_column(col)
        for row in rows:  # a model's name, and its variable when it is the config's api_key_env, come from the config: never read as markup
            t.add_row(escape(row.model), escape(row.variable), f"[yellow]{row.status}[/yellow]" if row.status == "not set" else row.status)
        console.print(t)
    failed = [r for r in results if not r.passed]
    summary = f"{len(results) - len(failed)}/{len(results)} policies pass; families {sorted({m.family.value for m in cfg.models})}"
    if as_json:
        typer.echo(summary, err=True)  # stdout stays one JSON document
        for w in check.warnings:
            typer.echo(f"warning: {w}", err=True)
    else:
        console.print(summary)
        for w in check.warnings:  # a setting that changes nothing: said, never a failure (policy.config_warnings)
            console.print(f"[yellow]warning:[/yellow] {escape(w)}")
    if failed:
        raise typer.Exit(code=1)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Loopback address to listen on: 127.0.0.1, localhost or ::1"),
    port: int = typer.Option(8765, "--port", min=0, max=65535, help="TCP port; 0 picks a free one"),
    out: Path | None = typer.Option(None, "--out", "-o", show_default=False,
                                    help="Where runs and jobs are kept (runs/<id>/, jobs/<id>/); default: <workspace>/out"),
    no_browser: bool = typer.Option(False, "--no-browser", help="Print the URL without opening a browser"),
):
    """Start the local web workbench: launch reviews, follow their stages, read findings, roles and models, check the tools.
    Loopback only; the printed URL carries this server's session token (docs/adr/0006-local-web-workbench.md)."""
    from .web.server import LOOPBACK_HOSTS
    from .web.server import serve as run_server
    from .workspace import Workspace

    if host not in LOOPBACK_HOSTS:
        # finding detail must stay where the review ran (CN-3); reach a remote workbench through an SSH tunnel instead
        raise typer.BadParameter(f"{host}: the workbench listens on a loopback address only ({', '.join(LOOPBACK_HOSTS)}); "
                                 "use an SSH tunnel (ssh -L 8765:127.0.0.1:8765 host) to open it from another machine",
                                 param_hint="--host")
    try:
        workspace = Workspace.from_env()
        run_server(host=host, port=port, root=workspace.root, out_dir=out if out is not None else workspace.root / "out",
                   open_browser=not no_browser, echo=console.print)
    except OSError as e:
        console.print(f"[red]cannot listen on {host}:{port}:[/red] {e}")
        raise typer.Exit(code=1) from e


if __name__ == "__main__":
    app()
