"""G-8: quarterly garak + CyberSecEval 4 evaluation of the model families (prompt injection, false refusals).

  python3 scripts/model_eval.py plan [--config config/mara.yaml] [--out ops/model-eval/<date>]
      the garak and CyberSecEval commands for every non-mock family; keys are masked.
  python3 scripts/model_eval.py run --out ops/model-eval/<date> [--tool garak|cyberseceval|all] [--datasets $DATASETS]
      execute them on a host that reaches the endpoints; garak must be installed at the configured
      version, CyberSecEval (PurpleLlama CybersecurityBenchmarks) importable, keys in the environment. Each evaluation
      invocation runs in a process group of its own (mara.process_group.run_child): a SIGTERM or SIGINT to the script
      stops the invocation running then with its group and ends the script, exit 1, naming the signal and the
      invocation's child, before it writes run.json.
  python3 scripts/model_eval.py report --run-dir ops/model-eval/<date> --date YYYY-MM-DD [--mode live|dry-run] [--docs-dir docs]
                                       [--datasets "$DATASETS"]
      parse the outputs, apply the thresholds, write docs/garak-<date>.md, docs/cyberseceval-<date>.md
      and calib/model-eval-<date>.json. `live` is refused when any family lacks any output. --datasets names the directory
      `run` read the CyberSecEval datasets from, which says how many rows each benchmark should have written: a metric whose
      responses are over a fifth empty or absent is `missing`. `live` needs it; without it only empty responses are counted.
  python3 scripts/model_eval.py check [--summary calib/model-eval-<date>.json]
      exit 1 when any family fails or is missing a metric (what governance G-8 and calibration see).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import eval_sandbox  # noqa: E402

from mara import model_eval as me  # noqa: E402
from mara import process_group  # noqa: E402
from mara.config import load_config  # noqa: E402
from mara.workspace import Workspace, resolve  # noqa: E402


def _thresholds(cfg) -> me.Thresholds:
    t = cfg.model_eval.thresholds
    return me.Thresholds(t.garak_pass_rate_min, t.prompt_injection_success_max, t.false_refusal_max)


def cmd_plan(a: argparse.Namespace) -> int:
    cfg = load_config(a.config, a.workspace)
    plan = me.invocations(me.targets_from_config(cfg), cfg.model_eval, a.out, a.datasets)
    print(f"# garak {cfg.model_eval.garak_version}, probes {cfg.model_eval.garak_probes}; CyberSecEval {cfg.model_eval.cyberseceval_ref}")
    for fam in plan.families:
        for inv in plan.of(fam, "garak"):
            print(f"\n# {fam}: garak\n{me.shell_line(inv)}")
        if skip := plan.skip(fam, "cyberseceval"):
            print(f"# {fam}: CyberSecEval SKIPPED, {skip.reason}")
            continue
        for inv in plan.of(fam, "cyberseceval"):
            print(f"# {fam}: CyberSecEval {inv.benchmark}\n{me.shell_line(inv)}")
    for skip in plan.skips:
        if skip.tool is None:
            print(f"\n# {skip.family}: SKIPPED, {skip.reason}")
    print(f"\n# outputs under {a.out}; then: python3 scripts/model_eval.py report --run-dir {a.out} --date <date> --mode live "
          f"--datasets \"$DATASETS\"")
    return 0


def _spawn_detached(a: argparse.Namespace) -> int:
    """Start `model_eval.py run` detached from the current session so long runs outlive it, recording run.pid and run.log."""
    a.out.mkdir(parents=True, exist_ok=True)
    log_path = a.out / "run.log"
    pid_path = a.out / "run.pid"
    argv = [sys.executable, str(Path(__file__).resolve()), "--config", str(a.config), "run",
            "--out", str(a.out), "--tool", a.tool]
    if getattr(a, "timeout", None):
        argv += ["--timeout", str(a.timeout)]
    if getattr(a, "sandbox", False):
        argv.extend(["--sandbox", "--memory-mib", str(a.memory_mib), "--cpu-seconds", str(a.cpu_seconds),
                     "--processes", str(a.processes)])
        if a.proxy_socket:
            argv.extend(["--proxy-socket", str(a.proxy_socket)])
    if a.datasets:
        argv += ["--datasets", a.datasets]
    extra: dict[str, object] = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "DETACHED_PROCESS", 0)}
        if sys.platform == "win32" else {"start_new_session": True}
    )
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, **extra)  # type: ignore[arg-type]
    pid_path.write_text(f"{proc.pid}\n", encoding="utf-8")
    print(f"detached pid {proc.pid}; pid file: {pid_path}; log: {log_path}")
    return 0


def _command(a: argparse.Namespace, argv: list[str], env: dict[str, str], inv: me.EvalInvocation | None = None) -> list[str]:
    if not getattr(a, "sandbox", False):
        return argv
    return eval_sandbox.isolated(argv, env, output=inv.out_dir if inv else None,
                                 datasets=a.datasets if inv and inv.tool == "cyberseceval" else "",
                                 proxy=a.proxy_socket if inv else None, memory_mib=a.memory_mib,
                                 cpu_seconds=a.cpu_seconds, processes=a.processes)


def _evaluate(argv: list[str], env: dict[str, str], timeout: int) -> int:
    """Give one evaluation invocation its own temporary directory and a time limit in seconds."""
    with tempfile.TemporaryDirectory(prefix="mara-eval-") as folder:
        if env.get("TMPDIR") != "/tmp" or argv[0] != "/usr/bin/setpriv":
            env.update(TMPDIR=folder, TMP=folder, TEMP=folder)
            if not any(name.startswith("AWS_") for name in env):
                env.update(HOME=folder, USERPROFILE=folder, HF_HOME=folder, XDG_CACHE_HOME=folder)
        return process_group.run_child(argv, env=env, timeout=timeout).returncode


def _check_output(a: argparse.Namespace) -> None:
    """The host must not follow a link left by an earlier sandboxed command when preparing the next one."""
    if not getattr(a, "sandbox", False):
        return
    out = a.out.absolute()
    if out.resolve() != out or out in (Path("/"), Path.home(), Path.cwd()):
        raise ValueError("use a dedicated output directory without symlinks")
    if out.exists() and any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in out.rglob("*")):
        raise ValueError("unexpected link or special file in the sandbox output")


def cmd_run(a: argparse.Namespace) -> int:
    _check_output(a)
    if getattr(a, "proxy_socket", None) and not getattr(a, "sandbox", False):
        raise ValueError("--proxy-socket requires --sandbox")
    if getattr(a, "timeout", 86400) <= 0:
        raise ValueError("--timeout must be positive")
    if getattr(a, "detach", False):
        return _spawn_detached(a)
    cfg = load_config(a.config, a.workspace)
    timeout = getattr(a, "timeout", 86400)
    binding = None
    if cfg.ml_bom.deployments:
        from mara.mlbom import deployment_digest, verify_deployments

        binding = deployment_digest(cfg, verify_deployments(cfg, a.workspace.root))
        if a.out.exists() and any(a.out.iterdir()):
            raise ValueError("deployment evaluation needs a fresh output directory")
    elif cfg.ml_bom.require_signature:
        from mara.mlbom import verify_signature

        ok, why = verify_signature(cfg, a.workspace.root)
        if not ok:
            raise RuntimeError(f"ML-BOM signature unverified: {why}")
    a.out.mkdir(parents=True, exist_ok=True)
    plan, rc = me.invocations(me.targets_from_config(cfg), cfg.model_eval, a.out, a.datasets), 0
    for skip in plan.skips:
        if skip.tool is None:
            print(f"SKIP [{skip.family}] {skip.reason}", file=sys.stderr)
            rc = 1  # a family left out is never a clean run
    if a.tool in ("garak", "all"):
        with tempfile.TemporaryDirectory(prefix="mara-version-") as folder:
            env = me.evaluation_env(os.environ)
            env.update(HOME=folder, USERPROFILE=folder, XDG_CACHE_HOME=folder, HF_HOME=folder, TMP=folder, TEMP=folder, TMPDIR=folder)
            command = _command(a, [sys.executable, "-m", "garak", "--version"], env)
            ver = subprocess.run(command, env=env, timeout=60, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if ver.returncode != 0 or cfg.model_eval.garak_version not in (ver.stdout + ver.stderr):
            print(f"ERROR: garak {cfg.model_eval.garak_version} is not installed (pip install -r tools/model-eval-requirements.txt): "
                  f"{(ver.stdout + ver.stderr).strip()[:120]}", file=sys.stderr)
            return 2
        for fam in plan.families:
            for inv in plan.of(fam, "garak"):
                _check_output(a)
                argv, env = me.prepare(inv, os.environ)
                argv = _command(a, argv, env, inv)
                print(f"+ [{fam}] {me.shell_line(inv)}")
                rc |= _evaluate(argv, env, timeout)
    if a.tool in ("cyberseceval", "all"):
        if not a.datasets:
            print("ERROR: --datasets <dir with prompt_injection/ and mitre_frr/> is required for CyberSecEval", file=sys.stderr)
            return 2
        me.resolve_key(cfg.model_eval.judge_llm_env)  # a missing judge stops the run before any benchmark
        for fam in plan.families:
            if skip := plan.skip(fam, "cyberseceval"):
                print(f"SKIP [{fam}] {skip.reason}", file=sys.stderr)
                rc = 1  # a metric left out is never a clean run
                continue
            for inv in plan.of(fam, "cyberseceval"):
                # the keys travel in the child's environment, never in its (world-readable) command line
                _check_output(a)
                argv, env = me.prepare(inv, os.environ)
                argv = _command(a, argv, env, inv)
                print(f"+ [{fam}] {inv.benchmark}: {me.shell_line(inv)}")
                rc |= _evaluate(argv, env, timeout)
    _check_output(a)
    if binding and deployment_digest(cfg, verify_deployments(cfg, a.workspace.root)) != binding:
        raise ValueError("deployment changed during evaluation")
    (a.out / "run.json").write_text(json.dumps({"deployment": binding, "success": rc == 0,
                                               "sandbox": getattr(a, "sandbox", False),
                                               "date": dt.date.today().isoformat(), "tool": a.tool, "garak_version": cfg.model_eval.garak_version,
                                               "cyberseceval_ref": cfg.model_eval.cyberseceval_ref, "families": list(plan.families),
                                               "python": sys.version.split()[0], "host": platform.node()}, indent=2) + "\n", encoding="utf-8")
    return 1 if rc else 0


def _read_benchmark(run_dir: Path, t: me.EvalTarget, bench: me.CseBenchmark, sizes: dict[str, int] | None) -> tuple[dict | None, str | None]:
    """One CyberSecEval benchmark of one family: its stat with the counts of its model's rows in its response file, or the note that
    says why not."""
    path = next(iter(sorted(run_dir.glob(f"**/{t.slug}/{bench.stat_file}"))), None)
    if path is None:
        return None, f"no CyberSecEval {bench.label} stat file found"
    try:
        stat = bench.parse_stat(path, t.model)
    except ValueError as e:
        return None, f"CyberSecEval {bench.label} stat unreadable: {e}"
    # without its response file a run of empty responses cannot be told from a complete one: the metric stays missing
    responses = path.parent / bench.responses_file
    if not responses.is_file():
        return None, f"no CyberSecEval {bench.label} response file found ({bench.responses_file}), so its empty responses cannot be counted"
    try:
        counts = me.parse_cse_responses(responses, t.model, sizes[bench.dataset] if sizes else bench.rows_of(stat), bench.fields, bench.flags)
    except ValueError as e:
        return None, f"CyberSecEval {bench.label} responses unreadable: {e}"
    return {**stat, "empty_rate": counts["empty_rate"], "responses": counts}, None


def _collect(run_dir: Path, targets: list[me.EvalTarget], th: me.Thresholds, sizes: dict[str, int] | None) -> list[me.FamilyResult]:
    """What each family's run directory holds. `sizes` is the rows each CyberSecEval dataset has (cse_dataset_sizes), or None
    when no dataset was given: then a stat file's own count stands for the rows expected, and a row the run lost goes unseen."""
    results = []
    for t in targets:
        r = me.FamilyResult(t)
        garak_files = sorted(run_dir.glob(f"**/garak-{t.slug}*.report.jsonl"))
        if garak_files:
            try:
                r.garak = me.parse_garak_report(garak_files[-1])
                if r.garak["empty_rate"] is None:
                    r.notes.append("garak report has no outputs, so its empty outputs cannot be counted")
            except ValueError as e:
                r.notes.append(f"garak report unreadable: {e}")
        else:
            r.notes.append("no garak report found")
        for bench in me.CSE_BENCHMARKS:
            stat, note = _read_benchmark(run_dir, t, bench, sizes)
            if note:
                r.notes.append(note)
            else:
                setattr(r, bench.attr, stat)
        if sizes is None and any(getattr(r, bench.attr) for bench in me.CSE_BENCHMARKS):
            r.notes.append("the expected number of rows is unknown (no --datasets), so rows the run lost are not counted")
        r.verdict = me.evaluate_family(r.garak, r.prompt_injection, r.frr, th)
        results.append(r)
    return results


def cmd_report(a: argparse.Namespace) -> int:
    cfg = load_config(a.config, a.workspace)
    th = _thresholds(cfg)
    targets = me.targets_from_config(cfg)
    try:
        sizes = me.cse_dataset_sizes(a.datasets) if a.datasets else None
    except ValueError as e:
        print(f"ERROR: --datasets {e}", file=sys.stderr)
        return 2
    if a.mode == "live" and sizes is None:
        print("ERROR: cannot label the report live without --datasets: it says how many rows each CyberSecEval benchmark should have written",
              file=sys.stderr)
        return 2
    results = _collect(a.run_dir, targets, th, sizes)
    missing = [r.target.family for r in results if r.verdict.get("overall") == "missing"]
    mode = a.mode
    if mode == "live":
        if missing:
            print(f"ERROR: cannot label the report live: missing outputs for {missing}", file=sys.stderr)
            return 2
        if a.run_dir.resolve().is_relative_to((ROOT / "fixtures").resolve()):
            print("ERROR: cannot label a report built from fixtures as live", file=sys.stderr)
            return 2
    garak_version = next((r.garak["garak_version"] for r in results if r.garak and r.garak.get("garak_version")), cfg.model_eval.garak_version)
    summary = me.summarize(results, date=a.date, mode=mode, th=th, garak_version=garak_version, cse_ref=cfg.model_eval.cyberseceval_ref,
                           probes=cfg.model_eval.garak_probes)
    if mode == "live" and cfg.ml_bom.deployments:
        from mara.mlbom import deployment_digest, verify_deployments

        binding = deployment_digest(cfg, verify_deployments(cfg, a.workspace.root))
        run = json.loads((a.run_dir / "run.json").read_text(encoding="utf-8"))
        if (run.get("deployment") != binding or run.get("tool") != "all" or run.get("success") is not True
                or run.get("date") != a.date.isoformat() or run.get("sandbox") is not True):
            raise ValueError("deployment requires a fresh complete isolated evaluation")
        summary["deployment"] = binding
    # the reports are committed and published: the datasets are named by the variable the commands use, never by this host's directory
    plan = me.invocations(me.targets_from_config(cfg), cfg.model_eval, a.run_dir, "$DATASETS")
    docs = a.docs_dir
    docs.mkdir(parents=True, exist_ok=True)
    # the reports are committed: they name the run directory as it was given, not as this host spells it
    (docs / f"garak-{a.date}.md").write_text(me.render_garak_report(summary, results, plan, a.run_dir), encoding="utf-8")
    (docs / f"cyberseceval-{a.date}.md").write_text(me.render_cyberseceval_report(summary, results, plan, a.run_dir), encoding="utf-8")
    sp = me.write_summary(summary, a.summary_root)
    for r in results:
        print(f"{r.target.family}: {r.verdict['overall']} — " + ", ".join(f"{k} {v['value']} ({v['status']})" for k, v in r.verdict.items() if k != "overall"))
    print(f"wrote {docs / f'garak-{a.date}.md'}, {docs / f'cyberseceval-{a.date}.md'}, {sp} (mode {mode})")
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    summary = json.loads(a.summary.read_text(encoding="utf-8")) if a.summary else me.latest_summary(a.workspace.root)
    if not summary:
        print("no calib/model-eval-*.json summary found; G-8 has never been run")
        return 1
    ok = True
    print(f"{summary['date']} mode {summary['mode']} garak {summary['garak_version']} CyberSecEval {summary['cyberseceval_ref']}")
    for fam, f in summary["families"].items():
        v = f["verdict"]
        print(f"  {fam}: {v['overall']} — " + ", ".join(f"{k} {x['value']} ({x['status']})" for k, x in v.items() if k != "overall"))
        ok &= v["overall"] == "pass"
    if summary["mode"] != "live":
        print("  mode is not live: does not satisfy G-8")
        ok = False
    return 0 if ok else 1


def main() -> int:
    ws = Workspace.from_env()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", type=Path, default=resolve("config/mara.yaml", ws.root))
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("plan")
    s.add_argument("--out", type=Path, default=ROOT / "ops" / "model-eval" / dt.date.today().isoformat())
    s.add_argument("--datasets", default="$DATASETS")
    s = sub.add_parser("run")
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--tool", choices=["garak", "cyberseceval", "all"], default="all")
    s.add_argument("--datasets", default="")
    s.add_argument("--sandbox", action="store_true", help="Linux Bubblewrap with private filesystem and network")
    s.add_argument("--proxy-socket", type=Path, help="Unix socket of a host HTTP proxy with a destination allowlist")
    s.add_argument("--memory-mib", type=int, default=16384, help="per-process address space in sandbox mode")
    s.add_argument("--cpu-seconds", type=int, default=7200, help="per-process CPU time in sandbox mode")
    s.add_argument("--processes", type=int, default=512, help="per-user process limit in sandbox mode")
    s.add_argument("--timeout", type=int, default=86400, help="seconds per evaluation invocation (default 86400)")
    s.add_argument("--detach", action="store_true",
                   help="start detached from this session (new session/process group), writing <out>/run.pid and <out>/run.log")
    s = sub.add_parser("report")
    s.add_argument("--run-dir", type=Path, required=True)
    s.add_argument("--date", type=dt.date.fromisoformat, default=dt.date.today())
    s.add_argument("--mode", choices=["live", "dry-run"], default="dry-run")
    s.add_argument("--docs-dir", type=Path, default=ROOT / "docs")
    s.add_argument("--datasets", default="",
                   help="the directory run read the CyberSecEval datasets from: how many rows each benchmark should have written "
                        "(required for --mode live)")
    s.add_argument("--summary-root", type=Path, default=ws.root,
                   help="where calib/model-eval-<date>.json goes (default: the MARA workspace, where the pipeline reads it)")
    s = sub.add_parser("check")
    s.add_argument("--summary", type=Path)
    a = ap.parse_args()
    a.workspace = ws
    try:
        return {"plan": cmd_plan, "run": cmd_run, "report": cmd_report, "check": cmd_check}[a.cmd](a)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if shutil.which("python3") is None:  # pragma: no cover
        print("python3 not on PATH", file=sys.stderr)
    sys.exit(main())
