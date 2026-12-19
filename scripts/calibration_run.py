"""G-9: run the calibration loop end to end and write docs/calibration-<date>.md.

  python3 scripts/calibration_run.py --mode mock [--date YYYY-MM-DD] [--report <path>]
      reproducible locally: the label-driven mock families review every calib/samples/* target.
  python3 scripts/calibration_run.py --mode live --config config/mara.yaml [--date ...]
      on a host that reaches the three families' endpoints: `mara check-config`, then `mara review`
      on every sample with the live config, then scripts/calibrate.py --mode live. Refused when the
      config contains a mock provider, so a mock run can never be labelled live.

In either mode it stops, exit 1, at the first sample whose review holds a failed call (GLOSSARY.md, **Failed call**:
any `<role>_errors`, mara.audit.failed_calls), naming each role, family and provider code, before the next sample's
review: no tool runs, and no report, calib/history.json or calib/latest.json is written; the reviews already made stay
under calib-out/. Run it again from the first sample.

Each child (check-config, each review, calibrate.py) runs in a process group of its own (mara.process_group.run_child):
a SIGTERM or SIGINT to the runner stops the child running then with its group, and ends the runner, exit 1, naming the
signal and the child; no further child starts.

The report carries YAML front matter (mode, date, families, samples, labels, tool_labels,
model_eval) that governance check G-9 reads; calibrate.py also refuses --mode live when any run's
provider_mode is not live, or when any review holds a failed call. After the reviews, the locked deterministic tools (semgrep, osv-scanner,
gitleaks) scan every sample and their SARIF is stored under calib-out/<sample>/tools/ as a second
reference label set for calibrate.py (assessment #10). After a live run, commit calib/history.json and calib/latest.json together with the report: policy P8 verifies calib/latest.json from the repository.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from mara import process_group  # noqa: E402
from mara.audit import failed_calls  # noqa: E402
from mara.config import load_config  # noqa: E402
from mara.workspace import Workspace, resolve  # noqa: E402


def said(r: subprocess.CompletedProcess) -> str:
    """Every line a child said, its stdout's then its stderr's, for a failure to show what it said before the line that
    ends it."""
    return "\n".join([*r.stdout.strip().splitlines(), *r.stderr.strip().splitlines()])


def live_inputs(cfg) -> list[str]:
    from mara.credentials import credential

    errors = []
    for m in cfg.models:
        if m.provider == "gemini" or (m.api_key_env and m.provider in {"anthropic", "openai_compatible"}):
            info = credential(m.provider, m.api_key_env, os.environ)
            if not info["present"]:
                errors.append(f"{m.name}: missing {info['env']}")
        if m.provider == "openai_compatible":
            host = (urlsplit(m.base_url or "").hostname or "").rstrip(".")
            if host in {"", "example", "invalid"} or host.endswith((".example", ".invalid")):
                errors.append(f"{m.name}: placeholder endpoint")
    return errors


def live_reports(samples: list[Path], out: Path, cfg, ids: dict[str, str]) -> None:
    from review_gate import published, verify_roster

    from mara.invocation import ProviderMode, ReviewInvocation

    if {p.parent.name for p in out.glob("*/report.json")} != set(ids):
        raise ValueError("unexpected sample reports")
    for sample in samples:
        inv = ReviewInvocation(sample, None, ProviderMode.live, out / sample.name, publication_id=ids[sample.name])
        report = published(inv, cfg)
        verify_roster(report, cfg)
        if report.coverage["complete"] is not True or report.coverage["omitted"]:
            raise ValueError(f"{sample.name}: incomplete coverage")


def main() -> int:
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
    a.out_dir = a.out_dir.resolve()
    a.samples_dir = a.samples_dir.resolve()
    samples = sorted(p for p in a.samples_dir.iterdir() if p.is_dir())
    if not samples:
        print(f"ERROR: no samples under {a.samples_dir}", file=sys.stderr)
        return 2
    ids = {s.name: uuid.uuid4().hex for s in samples}
    if a.mode == "live":
        errors = live_inputs(cfg)
        if a.out_dir.exists() and (not a.out_dir.is_dir() or any(a.out_dir.iterdir())):
            errors.append("use a new output directory")
        errors.extend(f"{s.name}: missing labels.json" for s in samples if not (s / "labels.json").is_file())
        if errors:
            print("ERROR: " + ", ".join(errors), file=sys.stderr)
            return 2
    for s in samples:
        out = a.out_dir / s.name
        # a previous run's report must never stand in for this one
        (out / "report.json").unlink(missing_ok=True)
        # --calibration-sample: the seeded secrets the sample's answer key declares must not block live egress.
        # Only for the labelled samples under calib/samples/; anything else (calib/corpora/...) keeps the strict preflight.
        seeded = resolve("calib/samples", ws.root).resolve() in s.resolve().parents
        cmd = [*base, "review", str(s), "--config", str(config), "--provider", a.mode, "--out", str(out)] + (["--calibration-sample"] if seeded else [])
        if a.mode == "live":
            cmd.extend(["--publication-id", ids[s.name]])
        print(f"+ {' '.join(cmd)}")
        r = process_group.run_child(cmd, **io)
        # exit 2 is a blocked gate in the blocking phase, still a completed review - but a usage error
        # (typer/click) is exit 2 too, and writes no report: only a fresh report.json makes it a review
        if r.returncode not in (0, 2) or not (out / "report.json").is_file():
            print(said(r), file=sys.stderr)
            print(f"ERROR: review of {s.name} failed (exit {r.returncode}{', no report written' if r.returncode in (0, 2) else ''})",
                  file=sys.stderr)
            return 1
        # a failed call is no model's answer: its role's findings, context view, skeptic verdicts, red-team probes or
        # votes are missing, and calibration would take the outage for the panel. Stop before the next sample's calls.
        failed = failed_calls(json.loads((out / "report.json").read_text(encoding="utf-8")))
        if failed:
            print(f"ERROR: the review of {s.name} holds failed calls:", file=sys.stderr)
            for f in failed:
                print(f"  {f}", file=sys.stderr)
            print("make every family's endpoint reachable, then run the calibration again from the first sample; "
                  "no report, calib/history.json or calib/latest.json is written", file=sys.stderr)
            return 1

    if a.mode == "live":
        try:
            live_reports(samples, a.out_dir, cfg, ids)
        except (ValueError, OSError, KeyError, TypeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    # assessment #10: the calibration reference set must not rely on human labels alone. Run the
    # locked deterministic tools on every sample; calibrate.py uses their SARIF as a second
    # reference label set and reports each family's recall against it. The SARIF lives under
    # calib-out/<sample>/tools/ — never inside the sample directory, so the reference labels cannot
    # leak into a later review's bundle. A tool that cannot run is reported and skipped.
    from mara.tools.runner import run_all

    for s in samples:
        for t in run_all(s, a.out_dir / s.name / "tools", enabled=["semgrep", "osv-scanner", "gitleaks"], workspace=ws):
            print(f"  {s.name} · {t.tool}: {'ok' if t.ran else t.note}")
    report = a.report or ROOT / "docs" / f"calibration-{a.date}.md"
    cmd = [sys.executable, str(ROOT / "scripts" / "calibrate.py"), "--mode", a.mode, "--out-dir", str(a.out_dir), "--samples-dir", str(a.samples_dir),
           "--report", str(report), "--date", a.date.isoformat()]
    if a.mode == "live":
        cmd.extend(["--config", str(config)])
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
