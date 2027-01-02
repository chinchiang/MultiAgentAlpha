"""G-9: run the calibration loop end to end and write docs/calibration-<date>.md.

  python3 scripts/calibration_run.py --mode mock [--date YYYY-MM-DD] [--report <path>]
      reproducible locally: the label-driven mock families review every calib/samples/* target.
  python3 scripts/calibration_run.py --mode live --config config/local/mara.yaml [--date ...]
      on a host that reaches the three families' endpoints: `mara check-config`, then `mara review`
      on every sample with the live config, then scripts/calibrate.py --mode live. Refused when the
      config contains a mock provider, so a mock run can never be labelled live.

Before the first sample, a live run makes the install checks of gitleaks in the workspace
(mara.tools.runner.install_check): installed, at the version the workspace's tools/versions.lock pins, its binary the
one the installer recorded. When one fails, gitleaks would not run, the secret preflight
(mara.review_status.secret_preflight) would block source egress in every sample, and the run stops, exit 1, naming the
reason, before any model is called. A mock run makes no such check.

Before each live sample's review: with Bedrock, resolve the AWS credential chain, and stop, exit 1, when credentials
cannot be obtained (this check cannot guarantee that the session will last through the review); then make the Endpoint
check (GLOSSARY.md) of every model of the config, scripts/live_smoke.py's smoke given ENDPOINT_CHECK_SECONDS, and stop,
exit 1, at the first model that fails it, naming the sample, the model and the outcome smoke gives. A mock run makes
neither check.

After each sample's review that holds no failed call, in either mode, it prints one line (sample_line): the sample, how
long its review took, and per role its failed calls and its refusals and abstentions.

In either mode it stops, exit 1, at the first sample whose review holds a failed call (GLOSSARY.md, **Failed call**: any
`<role>_errors`, mara.audit.failed_calls), naming each role, family and provider code, before the next sample's review:
no tool runs, and no report, calib/history.json or calib/latest.json is written; the reviews already made stay under
calib-out/. Run it again from the first sample. It stops the same way at the first sample whose review the secret
preflight kept on the host (mara.review_status.egress_blocked), naming the sample: no model saw it. A mock review is
never blocked.

Every line it prints to stdout reaches it as it is printed, whether stdout is a terminal, a pipe or a file, so a run's
log shows each sample as it ends; so does each line to stderr, which Python writes a line at a time.

Each child (check-config, each review, calibrate.py) runs in a process group of its own (mara.process_group.run_child):
a SIGTERM or SIGINT to the runner stops the child running then with its group, and ends the runner, exit 1, naming the
signal and the child; no further child starts.

The report carries YAML front matter (mode, date, families, samples, labels, tool_labels, model_eval) that governance
check G-9 reads; calibrate.py also refuses --mode live on what its docstring names. After the reviews, the locked
deterministic tools (semgrep, osv-scanner, gitleaks) scan every sample and their SARIF is stored under
calib-out/<sample>/tools/ as a second reference label set for calibrate.py (assessment #10). After a live run, commit
the report and the evidence files that changed (scripts/calibrate.py). Policy P8 verifies calib/latest.json from the
repository.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from mara import process_group  # noqa: E402
from mara.audit import ROLES, failed_calls, read  # noqa: E402
from mara.config import load_config  # noqa: E402
from mara.review_quality import check_calibration  # noqa: E402
from mara.review_status import egress_blocked  # noqa: E402
from mara.tools import runner  # noqa: E402
from mara.workspace import Workspace, resolve  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
import live_smoke  # noqa: E402

# how long, at most, an Endpoint check's call waits in each phase, tried once (scripts/live_smoke.py, quick_provider)
ENDPOINT_CHECK_SECONDS = 30.0


def said(r: subprocess.CompletedProcess) -> str:
    """Every line a child said, its stdout's then its stderr's, for a failure to show what it said before the line that
    ends it."""
    return "\n".join([*r.stdout.strip().splitlines(), *r.stderr.strip().splitlines()])


def bedrock_credentials_ready() -> bool:
    """Resolve the AWS credential chain now, including deferred SSO credentials. May contact AWS.
    This does not call a model or check permission to invoke it.
    """
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        credentials = boto3.Session().get_credentials()
        if credentials is None:
            return False
        credentials.get_frozen_credentials()
    except (BotoCoreError, ClientError, OSError, RuntimeError):
        # An SDK error may contain details of a profile or token cache.
        return False
    return True


def sample_line(name: str, seconds: float, bias_audit: dict) -> str:
    """The line a sample's review gives: its name, how long the review took, and per role of mara.audit.ROLES, in that
    order, its failed calls (`<role>_errors`) and its `<role>_refusals` as the report's bias_audit holds them: the
    refusals, and for an extraction role the empty replies it reads as abstentions too (mara.audit.RoleCounters)."""
    minutes, secs = divmod(int(seconds), 60)
    roles = ", ".join(f"{role} {read(bias_audit, c.errors):g}/{read(bias_audit, c.refusals):g}" for role, c in ROLES.items())
    return f"{name}: review {minutes}m {secs:02d}s; failed calls / refusals and abstentions: {roles}"


def main() -> int:
    # a line at a time whatever stdout is, so a log it is redirected to (nohup … > log) shows each line as it is printed
    sys.stdout.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", choices=["mock", "live"], required=True)
    ap.add_argument("--config", type=Path, default=None, help="default: config/mara.mock.yaml for mock, config/mara.yaml for live")
    ap.add_argument("--samples-dir", type=Path, default=None, help="default: <workspace>/calib/samples")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "calib-out")
    ap.add_argument("--date", type=dt.date.fromisoformat, default=dt.date.today())
    ap.add_argument("--report", type=Path, default=None, help="default: docs/calibration-<date>.md")
    a = ap.parse_args()
    ws = Workspace.from_env()
    a.samples_dir = a.samples_dir or resolve("calib/samples", ws.root)
    config = a.config or (ROOT / "config" / ("mara.mock.yaml" if a.mode == "mock" else "mara.yaml"))
    cfg = load_config(config, ws)
    mock_models = [m.name for m in cfg.models if m.provider == "mock"]
    if a.mode == "live" and mock_models:
        print(f"ERROR: --mode live but {config} has mock providers: {mock_models}", file=sys.stderr)
        return 2
    if a.mode == "mock" and len(mock_models) != len(cfg.models):
        print(f"ERROR: --mode mock needs a config whose models all use provider: mock ({config})", file=sys.stderr)
        return 2
    # this interpreter and this checkout's code, never whatever `mara` an older install left on PATH
    base = [sys.executable, "-m", "mara.cli"]
    # this checkout's src/ first on the child's PYTHONPATH (what was there after it): the dev environment's `mara` is an editable
    # install of one checkout, which a git worktree's child would otherwise import
    inherited = [os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else []
    pythonpath = os.pathsep.join([str(ROOT / "src"), *inherited])
    # the CLI prints Unicode (rich tables): make the child write UTF-8 and read it back as UTF-8, or a
    # Windows console code page (cp950, cp1252) fails the decode and leaves stdout None
    io = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace",
          "env": {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": pythonpath}}
    r = process_group.run_child([*base, "check-config", str(config)], **io)
    # check-config ends with its summary, after the table that says which policy failed and why: a failed check prints
    # every line it said, on both streams; one that passed, its summary
    if r.returncode != 0:
        print(said(r))
        print("ERROR: check-config failed; fix the policies before calibrating", file=sys.stderr)
        return 2
    print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip()[-200:])
    samples = sorted(p for p in a.samples_dir.iterdir() if p.is_dir())
    if not samples:
        print(f"ERROR: no samples under {a.samples_dir}", file=sys.stderr)
        return 2
    try:
        check_calibration(ws.root, samples, live=a.mode == "live")
    except (OSError, ValueError):
        print("ERROR: invalid partition manifest or non-calibration snapshot", file=sys.stderr)
        return 2
    # the secret preflight (mara.review_status.secret_preflight) blocks live source egress unless gitleaks ran: a run
    # whose gitleaks would not run would review every sample without any model seeing it
    if a.mode == "live" and (problem := runner.install_check("gitleaks", workspace=ws).problem):
        print(f"ERROR: gitleaks would not run in the workspace {ws.root}: {problem}. The secret preflight would block source "
              "egress in every sample; make the workspace's gitleaks the one its tools/versions.lock pins, then run the "
              "calibration again.", file=sys.stderr)
        return 1
    bedrock = any(m.provider == "bedrock" for m in cfg.models)
    for s in samples:
        if bedrock and not bedrock_credentials_ready():
            print(f"ERROR: AWS credentials unavailable before {s.name}. Check the AWS credential chain "
                  "or run aws sso login for the selected SSO profile, then restart calibration.", file=sys.stderr)
            return 1
        # the Endpoint check (GLOSSARY.md): a model that does not answer would fail its calls only after their timeouts
        if a.mode == "live":
            for m in cfg.models:
                ok, outcome = live_smoke.smoke(m, seconds=ENDPOINT_CHECK_SECONDS)
                if not ok:
                    print(f"ERROR: endpoint check before {s.name}: {m.name} ({m.provider} {m.model}) failed its check: {outcome}. "
                          "Make its endpoint reachable, then run the calibration again from the first sample.", file=sys.stderr)
                    return 1
        out = a.out_dir / s.name
        # a previous run's report must never stand in for this one
        (out / "report.json").unlink(missing_ok=True)
        # --calibration-sample: the seeded secrets the sample's answer key declares must not block live egress.
        # Only for the labelled samples under calib/samples/; anything else (calib/corpora/...) keeps the strict preflight.
        seeded = resolve("calib/samples", ws.root).resolve() in s.resolve().parents
        cmd = [*base, "review", str(s), "--config", str(config), "--provider", a.mode, "--out", str(out)] + (["--calibration-sample"] if seeded else [])
        print(f"+ {' '.join(cmd)}")
        began = time.monotonic()
        r = process_group.run_child(cmd, **io)
        took = time.monotonic() - began
        # exit 2 is a blocked gate in the blocking phase, still a completed review - but a usage error
        # (typer/click) is exit 2 too, and writes no report: only a fresh report.json makes it a review
        if r.returncode not in (0, 2) or not (out / "report.json").is_file():
            print(said(r), file=sys.stderr)
            print(f"ERROR: review of {s.name} failed (exit {r.returncode}{', no report written' if r.returncode in (0, 2) else ''})",
                  file=sys.stderr)
            return 1
        # a failed call is no model's answer: its role's findings, context view, skeptic verdicts, red-team probes or
        # votes are missing, and calibration would take the outage for the panel. Stop before the next sample's calls.
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        failed = failed_calls(report)
        if failed:
            print(f"ERROR: the review of {s.name} holds failed calls:", file=sys.stderr)
            for f in failed:
                print(f"  {f}", file=sys.stderr)
            print("make every family's endpoint reachable, then run the calibration again from the first sample; "
                  "no report, calib/history.json or calib/latest.json is written", file=sys.stderr)
            return 1
        # a review whose source the secret preflight kept on the host was seen by no model: it measures none
        if egress_blocked(report):
            print(f"ERROR: the secret preflight blocked source egress in the review of {s.name}: no model saw it. Read the "
                  "gitleaks run in its report.json's tool_health, then run the calibration again from the first sample; "
                  "no report, calib/history.json or calib/latest.json is written", file=sys.stderr)
            return 1
        print(sample_line(s.name, took, report.get("bias_audit") or {}))

    # assessment #10: the calibration reference set must not rely on human labels alone. Run the
    # locked deterministic tools on every sample; calibrate.py uses their SARIF as a second
    # reference label set and reports each family's recall against it. The SARIF lives under
    # calib-out/<sample>/tools/ — never inside the sample directory, so the reference labels cannot
    # leak into a later review's bundle. A tool that cannot run is reported and skipped.
    for s in samples:
        for t in runner.run_all(s, a.out_dir / s.name / "tools", enabled=["semgrep", "osv-scanner", "gitleaks"], workspace=ws):
            print(f"  {s.name} · {t.tool}: {'ok' if t.ran else t.note}")
    report = a.report or ROOT / "docs" / f"calibration-{a.date}.md"
    cmd = [sys.executable, str(ROOT / "scripts" / "calibrate.py"), "--mode", a.mode, "--out-dir", str(a.out_dir), "--samples-dir", str(a.samples_dir),
           "--report", str(report), "--date", a.date.isoformat()]
    print(f"+ {' '.join(cmd)}")
    r = process_group.run_child(cmd, text=True)
    if a.mode == "live" and r.returncode == 0:
        # the docstring's commit policy, enforced as a reminder: policy P8 later verifies
        # calib/latest.json from the repository, and an uncommitted run wastes its AAT evidence
        # with a confusing check-config failure long after the run itself.
        evidence = [p for p in (resolve("calib/history.json", ws.root), resolve("calib/latest.json", ws.root), report) if p.is_file()]
        print("\nLIVE RUN COMMIT POLICY: commit together with the report:")
        for p in evidence:
            print(f"  git add {p.relative_to(ROOT) if p.resolve().is_relative_to(ROOT) else p}")
        if not resolve("calib/latest.json", ws.root).is_file():
            print("  WARNING: calib/latest.json was not written; policy P8 will refuse unsupervised_reject_allowed until a live run records it")
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
