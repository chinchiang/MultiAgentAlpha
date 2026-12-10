"""Runs of the workbench (GLOSSARY.md: run, progress record, workbench; docs/adr/0006-local-web-workbench.md): one
`mara review` subprocess per run, one directory per run under `<out>/runs/<run-id>/`.

A launch is checked first for what only the workbench asks (a target directory, a config `configs` allows, evidence
inputs inside the workspace), then admitted as the command line admits it (`invocation.admit`; GLOSSARY.md: Admitted
invocation), against the workbench's workspace. A browser is told why a launch is refused instead of seeing a failed
run, and the subprocess admits it again. `run.json` is the
record of a run: the request as given, the argv, the roles and models of the config at launch (the config file may
change later, and the report keeps only the provider manifest), status and exit code. The exit code alone is ambiguous
(2 is a usage error and an enforced gate alike), so a run counts as finished only when its progress record says the
reports were written. Whether the gate was enforced and whether the PSIRT hand-off failed are not in it: `get` derives them
at each read from the report's own `gate_enforced` and the exit code (`invocation.outcome`), `None` where neither says.

The config is one `configs` allows, the configs the page lists (`configs.allowed`); `resolve_config` and
`resolve_path` turn a request's value into it, and a check_config job resolves its config with them too.

PSIRT hand-off options (`--notify-psirt`, `--psirt-event`) are not offered: they start EU CRA Article 14 clocks
and stay a deliberate command-line step.

Not pure: it starts and stops children through `procs.Children`, whose waiter threads record each exit through it,
reads the config and the workspace, and reads and writes the files under `<out>/runs/`.
"""

from __future__ import annotations

import dataclasses
import json
import sys
import threading
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .. import progress as progress_mod
from ..invocation import (
    REVIEW_ARTIFACTS,
    FinishedReview,
    InvocationError,
    ProviderMode,
    ReviewInvocation,
    admit,
    default_config,
    option,
    outcome,
    review_args,
)
from ..schemas import ReviewReport
from . import configs, panel, procs, views
from .admission import LaunchError

ARTIFACTS = (*REVIEW_ARTIFACTS, "run.log")
IMPORTED_ID = "workspace-out"  # a review written by `mara review` into <workspace>/out, shown read-only


class LaunchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=4096, description="Directory to review, absolute or relative to the workspace")
    provider: Literal["mock", "live"] = "mock"
    config: str = Field(default="", max_length=512, description="config/*.yaml or config/examples/*.yaml; empty: the default for the provider")
    sarif_dir: str = Field(default="", max_length=4096, description="Pre-recorded L0 SARIF instead of running the tools (inside the workspace)")
    mock_fixtures: str = Field(default="", max_length=4096, description="Another set of mock responses (inside the workspace)")
    base: str = Field(default="", max_length=200, description="Incremental review against this git ref")
    fail_on_gate: bool = False
    calibration_sample: bool = False
    title: str = Field(default="", max_length=120)


def clean_title(text: str) -> str:
    """One line of printable text: control and format characters removed, whitespace collapsed."""
    kept = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C")
    return " ".join(kept.split())[:120]


def resolve_path(root: Path, value: str) -> Path:
    """`value` resolved, relative to `root` unless absolute; LaunchError bad_path when it is not a usable path."""
    if "\x00" in value:  # Path.resolve refuses a NUL byte on POSIX but lets it pass on Windows: the same answer on both
        raise LaunchError("bad_path", f"{value[:200]!r}: not a usable path (a NUL byte)")
    try:
        p = Path(value.strip()).expanduser()
        return (p if p.is_absolute() else root / p).resolve()
    except (ValueError, RuntimeError, OSError) as e:  # a symlink loop, an unknown ~user
        raise LaunchError("bad_path", f"{value[:200]!r}: not a usable path ({type(e).__name__})") from e


def resolve_config(root: Path, value: str, provider: ProviderMode) -> Path:
    """The config file `value` names, or the provider's default when it is empty, if `configs.allowed()` accepts it;
    LaunchError config_not_found otherwise (bad_path, from resolve_path)."""
    if value:
        cfg_path = resolve_path(root, value)
    else:
        cfg_path = default_config(provider, root).resolve()
    if not configs.allowed(root, cfg_path):
        raise LaunchError("config_not_found", f"{value or cfg_path}: not a config file under config/ or config/examples/")
    return cfg_path


MAX_CACHED_REPORTS = 64
MAX_LIST_RUNS = 100


class RunRegistry:
    def __init__(self, root: Path, out_dir: Path, *, start: Callable[..., Any] | None = None,
                 table: procs.ChildTable | None = None) -> None:
        self.root = root.resolve()
        self.out_dir = out_dir.resolve()
        self.runs_dir = self.out_dir / "runs"
        self.children = procs.Children("run", self._record_exit, start=start, table=table)
        self._reports_lock = threading.Lock()
        self._reports: dict[str, tuple[int, int, ReviewReport]] = {}
        self._recorded_gates: dict[str, tuple[int, int, bool | None]] = {}

    # ------------------------------------------------------------------ validation
    def _inside_workspace(self, p: Path) -> bool:
        return p == self.root or self.root in p.parents

    def prepare(self, req: LaunchRequest) -> tuple[ReviewInvocation, dict[str, Any]]:
        """The review invocation (its output directory the runs directory, until create gives the run its own) and the
        manifest fields of a valid request; LaunchError otherwise."""
        target = resolve_path(self.root, req.target)
        if not target.is_dir():
            raise LaunchError("target_not_dir", f"{target}: not a directory")
        provider = ProviderMode(req.provider)
        cfg_path = resolve_config(self.root, req.config, provider)
        dirs: dict[str, Path] = {}
        for field, code in (("sarif_dir", "sarif_dir_not_dir"), ("mock_fixtures", "mock_fixtures_not_dir")):  # evidence inputs
            if value := getattr(req, field):
                p = resolve_path(self.root, value)
                if not p.is_dir():
                    raise LaunchError(code, f"{p}: not a directory")
                if not self._inside_workspace(p):
                    raise LaunchError("path_outside_workspace",
                                      f"{option(field)} {p}: evidence inputs must lie inside the workspace {self.root}")
                dirs[field] = p
        base = req.base.strip()
        inv = ReviewInvocation(target=target, config=cfg_path, provider=provider, out=self.runs_dir, sarif_dir=dirs.get("sarif_dir"),
                               mock_fixtures=dirs.get("mock_fixtures"), fail_on_gate=req.fail_on_gate, base=base or None,
                               calibration_sample=req.calibration_sample)
        try:
            cfg = admit(inv, self.root).config  # inv has no progress file yet: admit writes no record
        except InvocationError as e:  # the command line would refuse the same launch, on e.param
            message = {"provider_mismatch": f"{cfg_path.name}: {e}", "config_invalid": str(e)[:800]}.get(e.kind, str(e))
            raise LaunchError(e.kind, message) from e
        models = [{**panel.model_row(m), "api_key_env": m.api_key_env} for m in cfg.models]
        fields = {
            "target": str(target),
            "config": cfg_path.relative_to(self.root).as_posix(),
            "provider": req.provider,
            "roles": panel.roles_row(cfg.roles),
            "models": models,
            "dimensions": list(cfg.dimensions),
            "rollout_phase": cfg.rollout.phase,
            "gate": {"min_dimension_score": cfg.gate.min_dimension_score, "block_on_tiers": list(cfg.gate.block_on_tiers),
                     "block_on_severity": list(cfg.gate.block_on_severity), "accept_threshold": cfg.gate.accept_threshold},
        }
        return inv, fields

    # ------------------------------------------------------------------ lifecycle
    def busy(self) -> bool:
        return self.children.any_running()

    def create(self, req: LaunchRequest) -> dict[str, Any]:
        inv, fields = self.prepare(req)

        def record(run_id: str, run_dir: Path) -> tuple[list[str], dict[str, Any]]:
            run_inv = dataclasses.replace(inv, out=run_dir, progress_file=run_dir / "progress.json")
            argv = [sys.executable, "-m", "mara.cli", *review_args(run_inv)]
            return argv, {
                "id": run_id,
                "title": clean_title(req.title) or Path(fields["target"]).name,
                **fields,
                "request": req.model_dump(),
                "argv": argv,
                "status": "running",
                "started_at": procs.now(),
                "finished_at": None,
                "exit_code": None,
                "pid": None,
            }

        run_id, manifest = self.children.launch("run", self.runs_dir, record="run.json", log="run.log", cwd=self.root,
                                                env=procs.child_env(self.root), prepare=record)
        return self.get(run_id) or manifest

    def _record_exit(self, run_id: str, code: int, stopped: bool) -> None:
        run_dir = self.runs_dir / run_id
        manifest = procs.read_json(run_dir / "run.json") or {"id": run_id}
        prog = progress_mod.read(run_dir / "progress.json")
        finished = bool(prog and prog.get("status") == "finished")
        status = "cancelled" if stopped else "finished" if finished else "failed"
        if not finished:
            progress_mod.close_abandoned(run_dir / "progress.json", "cancelled" if status == "cancelled" else f"exit {code}")
        manifest.update(status=status, exit_code=code, finished_at=procs.now())
        procs.write_json(run_dir / "run.json", manifest)

    def stop_survivors(self, grace: float = procs.STOP_GRACE_SECONDS) -> list[str]:
        """Stop every run a server that has ended left running (procs.left_by_a_server_that_ended: its record says
        running and names a server that runs no more, and its pid still runs with the record's command line; a run of
        another server still serving is left alone), and record it interrupted, its progress
        record closed. Left alone, such a review ran on beside the next one this server admitted, or under an
        environment job replacing the tools it was using, and could not be cancelled. Returns the runs stopped."""
        stopped = []
        for d in sorted(self.runs_dir.iterdir()) if self.runs_dir.is_dir() else []:
            manifest = procs.read_json(d / "run.json")
            if manifest is None or manifest.get("status") != "running" or self.children.running(d.name):
                continue
            if procs.left_by_a_server_that_ended(manifest) and procs.stop_survivor(manifest.get("pid"), manifest.get("argv"), grace):
                progress_mod.close_abandoned(d / "progress.json", "stopped: the server that started it had ended")
                manifest.update(status="interrupted", finished_at=procs.now())
                procs.write_json(d / "run.json", manifest)
                stopped.append(d.name)
        return stopped

    def cancel(self, run_id: str) -> dict[str, Any]:
        # a run whose child exited by itself has nothing to stop and is not cancelled: stop() waits for its exit to be recorded
        if self.children.stop(run_id) != "stopped":
            raise LaunchError("not_running", f"run {run_id} is not running", status=409)
        return self.get(run_id) or {"id": run_id, "status": "cancelled"}

    def rerun(self, run_id: str) -> dict[str, Any]:
        manifest = self._manifest(run_id)
        if manifest is None or not isinstance(manifest.get("request"), dict):
            raise LaunchError("not_found", f"run {run_id} has no request to repeat", status=404)
        return self.create(LaunchRequest.model_validate(manifest["request"]))

    # ------------------------------------------------------------------ reading
    def run_dir(self, run_id: str) -> Path | None:
        if run_id == IMPORTED_ID:
            d = self.root / "out"
            return d if (d / "report.json").is_file() else None
        if not procs.ID_RE.match(run_id):
            return None
        d = self.runs_dir / run_id
        return d if (d / "run.json").is_file() else None

    def _manifest(self, run_id: str) -> dict[str, Any] | None:
        d = self.run_dir(run_id)
        if d is None:
            return None
        if run_id == IMPORTED_ID:
            return {"id": IMPORTED_ID, "imported": True, "title": "out/report.json", "status": "finished", "provider": None,
                    "target": None, "started_at": None, "finished_at": None, "exit_code": None, "argv": [], "roles": {}, "models": []}
        return procs.read_json(d / "run.json")

    def progress(self, run_id: str) -> dict[str, Any] | None:
        d = self.run_dir(run_id)
        return progress_mod.read(d / "progress.json") if d is not None else None

    def report(self, run_id: str) -> ReviewReport | None:
        """The run's report.json, validated (so the outcome properties are those of mara.schemas); None when absent or
        unreadable. Cached until the file changes."""
        d = self.run_dir(run_id)
        if d is None:
            return None
        path = d / "report.json"
        try:
            st = path.stat()
        except OSError:
            return None
        with self._reports_lock:
            cached = self._reports.get(run_id)
            if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                self._reports[run_id] = self._reports.pop(run_id)
                return cached[2]
        try:
            report = ReviewReport.model_validate_json(path.read_bytes())
        except (OSError, ValueError):
            return None
        with self._reports_lock:
            self._reports.pop(run_id, None)
            self._reports[run_id] = (st.st_mtime_ns, st.st_size, report)
            while len(self._reports) > MAX_CACHED_REPORTS:
                self._reports.pop(next(iter(self._reports)))
        return report

    def _gate_enforced(self, run_id: str) -> bool | None:
        """The gate_enforced the run's report.json records, read from the file as it is, so a report the model of
        mara.schemas does not validate still tells; None when the file is absent, unreadable, or records none (a report
        written before the field). Cached until the file changes."""
        d = self.run_dir(run_id)
        if d is None:
            return None
        path = d / "report.json"
        try:
            st = path.stat()
        except OSError:
            return None
        with self._reports_lock:
            cached = self._recorded_gates.get(run_id)
            if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                self._recorded_gates[run_id] = self._recorded_gates.pop(run_id)
                return cached[2]
        try:
            doc = json.loads(path.read_bytes())
        except (OSError, ValueError):
            return None
        recorded = doc.get("gate_enforced") if isinstance(doc, dict) else None
        value = recorded if isinstance(recorded, bool) else None
        with self._reports_lock:
            self._recorded_gates.pop(run_id, None)
            self._recorded_gates[run_id] = (st.st_mtime_ns, st.st_size, value)
            while len(self._recorded_gates) > MAX_CACHED_REPORTS:
                self._recorded_gates.pop(next(iter(self._recorded_gates)))
        return value

    def get(self, run_id: str) -> dict[str, Any] | None:
        d = self.run_dir(run_id)
        if run_id == IMPORTED_ID or d is None:
            manifest, owned = self._manifest(run_id), False
        else:  # run.json and whether the run is running, read in one step under the lock its exit is recorded under
            manifest, owned = self.children.read(run_id, d / "run.json")
        if manifest is None:
            return None
        prog = self.progress(run_id)
        if manifest.get("status") == "running" and not owned:
            # a run of an earlier server, or one whose waiter stopped without recording its exit: the progress record decides
            st = (prog or {}).get("status")
            manifest["status"] = "finished" if st == "finished" else "failed" if st == "failed" else "interrupted"
        # read now, never stored: a finished run's gate and PSIRT hand-off, from its report and its exit code when it has one
        finished = manifest.get("status") == "finished"
        end = outcome(manifest.get("exit_code"), self._gate_enforced(run_id)) if finished else FinishedReview(False, False)
        manifest["gate_enforced"], manifest["psirt_failed"] = end
        manifest["current_stage"] = (prog or {}).get("current")
        manifest["stages_done"] = sum(1 for s in (prog or {}).get("stages", []) if s.get("status") in ("done", "skipped"))
        report = self.report(run_id)
        manifest["has_report"] = report is not None
        manifest["summary"] = views.summary(report) if report is not None else None
        if run_id == IMPORTED_ID and report is not None:
            manifest.update(target=report.target, provider=report.provider_mode, finished_at=report.generated_at,
                            started_at=report.generated_at)
        d = self.run_dir(run_id)
        manifest["artifacts"] = [n for n in ARTIFACTS if d is not None and (d / n).is_file()]
        return manifest

    def list(self, limit: int = MAX_LIST_RUNS) -> list[dict[str, Any]]:
        ids = []
        if self.runs_dir.is_dir():
            ids = sorted((d.name for d in self.runs_dir.iterdir() if procs.ID_RE.match(d.name) and (d / "run.json").is_file()),
                         reverse=True)[:limit]
        if self.run_dir(IMPORTED_ID) is not None:
            ids.append(IMPORTED_ID)
        return [m for m in (self.get(i) for i in ids) if m is not None]

    def view(self, run_id: str) -> dict[str, Any] | None:
        manifest = self.get(run_id)
        report = self.report(run_id)
        if manifest is None or report is None:
            return None
        return views.report_view(manifest, report, self.progress(run_id))

    def log(self, run_id: str, lines: int = 400) -> dict[str, Any] | None:
        d = self.run_dir(run_id)
        if d is None:
            return None
        prog = self.progress(run_id) or {}
        return {"run_log": procs.tail(d / "run.log", lines=lines), "pipeline_log": procs.tail(d / "pipeline.log", lines=lines),
                "progress_log": list(prog.get("log") or [])[-lines:]}

    def artifact(self, run_id: str, name: str) -> Path | None:
        d = self.run_dir(run_id)
        if d is None or name not in ARTIFACTS:
            return None
        p = d / name
        return p if p.is_file() else None
