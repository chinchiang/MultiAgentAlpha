"""scripts/calibration_run.py: the processes it starts run this checkout's mara."""

from __future__ import annotations

import importlib.util
import inspect
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.child_signals import needs_proc

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("calibration_run", ROOT / "scripts" / "calibration_run.py")
assert spec and spec.loader
calibration_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(calibration_run)


def test_the_cli_it_starts_is_the_mara_of_its_own_checkout(tmp_path, monkeypatch, capsys):
    """The dev environment's `mara` is an editable install of one checkout; from a git worktree `python -m mara.cli` would read
    that checkout's code. A `mara` that refuses to be imported on the PYTHONPATH stands for the other checkout: the config check
    the script runs first must not reach it, and so goes on to the samples (there are none here)."""
    other = tmp_path / "other-checkout" / "mara"
    other.mkdir(parents=True)
    (other / "__init__.py").write_text("raise ImportError('the cli imported the mara of another checkout')\n", encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "other-checkout"))
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setattr(sys, "argv", ["calibration_run.py", "--mode", "mock", "--samples-dir", str(samples),
                                      "--out-dir", str(tmp_path / "out")])
    assert calibration_run.main() == 2
    err = capsys.readouterr().err
    assert "no samples under" in err and "check-config failed" not in err


SAID = tuple(f"the cli said {n:02}, a line long enough that forty of them pass 800 characters" for n in range(1, 41))


def _children(monkeypatch, fails: str | None) -> None:
    """The script's subprocess, standing in for the children it starts: `check-config` says SAID on stdout and `boom` on
    stderr, and the command named `fails` exits 1 (writing no report), the other 0."""
    def run(cmd, **kw):
        command = next(c for c in ("check-config", "review") if c in cmd)
        return subprocess.CompletedProcess(cmd, 1 if command == fails else 0, stdout="".join(f"{line}\n" for line in SAID),
                                           stderr="boom\n")
    monkeypatch.setattr(calibration_run, "process_group", SimpleNamespace(run_child=run))


def _calibrate(tmp_path: Path, monkeypatch, *samples: str) -> int:
    root = tmp_path / "samples"
    for s in samples:
        (root / s).mkdir(parents=True)
    root.mkdir(exist_ok=True)
    monkeypatch.setattr(sys, "argv", ["calibration_run.py", "--mode", "mock", "--samples-dir", str(root), "--out-dir", str(tmp_path / "out")])
    return calibration_run.main()


def _shown(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith(("the cli said", "boom"))]


def test_a_failed_config_check_prints_every_line_it_said(tmp_path, monkeypatch, capsys):
    """The policy that failed, and why, is in check-config's table, above its summary line: a failure shows all of it."""
    _children(monkeypatch, fails="check-config")
    assert _calibrate(tmp_path, monkeypatch) == 2
    out, err = capsys.readouterr()
    assert "check-config failed" in err and _shown(out) == [*SAID, "boom"]


def test_a_config_check_that_passes_still_prints_its_last_line_alone(tmp_path, monkeypatch, capsys):
    _children(monkeypatch, fails=None)
    assert _calibrate(tmp_path, monkeypatch) == 2  # no samples: it stops after the check
    out, err = capsys.readouterr()
    assert "no samples under" in err and _shown(out) == [SAID[-1]]


def test_a_failed_review_of_a_sample_prints_every_line_it_said(tmp_path, monkeypatch, capsys):
    _children(monkeypatch, fails="review")
    assert _calibrate(tmp_path, monkeypatch, "s1") == 1
    out, err = capsys.readouterr()
    assert "review of s1 failed (exit 1)" in err and _shown(err) == [*SAID, "boom"]


def _reviews_write(monkeypatch, bias_audit: dict, codes: dict) -> list[str]:
    """Stand-in children whose every review writes a report.json holding `bias_audit`, and GLM's provider counting
    `codes`, into the directory after `--out`; the locked tools stand in too. Returns what was started, in order."""
    import json

    import mara.tools.runner

    started: list[str] = []

    def run(cmd, **kw):
        # by whole arguments: a test's tmp_path holds its name, which may hold "review"
        started.append("check-config" if "check-config" in cmd else "calibrate.py" if Path(str(cmd[1])).name == "calibrate.py"
                       else f"review {Path(cmd[cmd.index('review') + 1]).name}" if "review" in cmd else str(cmd))
        if "review" in cmd:
            out = Path(cmd[cmd.index("--out") + 1])
            out.mkdir(parents=True, exist_ok=True)
            (out / "report.json").write_text(json.dumps({
                "bias_audit": bias_audit, "provider_manifest": [{"name": "glm-reviewer", "family": "glm", "error_codes": codes}]}),
                encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="9/9 policies pass\n", stderr="")
    monkeypatch.setattr(calibration_run, "process_group", SimpleNamespace(run_child=run))
    signature = inspect.signature(mara.tools.runner.run_all)

    def run_all(*a, **k):
        # a call that does not fit run_all's signature (a required argument left out, an unknown keyword, a positional too many)
        # fails here
        signature.bind(*a, **k)
        started.append("tools")
        return []
    monkeypatch.setattr(mara.tools.runner, "run_all", run_all)
    return started


def test_a_sample_whose_review_holds_failed_calls_stops_the_run_before_the_next_sample(tmp_path, monkeypatch, capsys):
    """2026-12-08: the VPN to GLM's endpoint dropped during s1; GLM's skeptic calls failed. The run stops there, naming
    what failed, and starts no further review, no tool and no calibrate.py, which writes the report."""
    started = _reviews_write(monkeypatch, {"skeptic_errors": 1, "skeptic_errors[glm]": 1}, {"provider_connection_failed": 1})
    assert _calibrate(tmp_path, monkeypatch, "s1", "s2") == 1
    assert started == ["check-config", "review s1"]
    err = capsys.readouterr().err
    assert all(w in err for w in ("s1", "skeptic", "glm", "provider_connection_failed")), err


def test_a_review_with_refusals_truncations_or_canary_echoes_and_no_failed_call_does_not_stop_the_run(tmp_path, monkeypatch):
    """What calibration measures of a model, a reply refused, cut short or echoing the canary, is no failed call: every
    sample is reviewed, the tools run and calibrate.py is started."""
    started = _reviews_write(monkeypatch, {"reviewer_refusals[glm]": 11, "judge_truncations[glm]": 2, "canary_echoes[glm]": 1,
                                           "reviewer_errors[glm]": 0}, {})
    assert _calibrate(tmp_path, monkeypatch, "s1", "s2") == 0
    assert started == ["check-config", "review s1", "review s2", "tools", "tools", "calibrate.py"]


def test_the_run_all_stand_in_refuses_a_call_that_does_not_fit_run_all_s_signature(monkeypatch):
    """The stand-in binds each call to run_all's own signature: a call without `workspace`, a required keyword, fails."""
    import pytest

    import mara.tools.runner

    _reviews_write(monkeypatch, {}, {})
    with pytest.raises(TypeError, match="workspace"):
        mara.tools.runner.run_all(Path("s1"), Path("out"), enabled=["semgrep"])
    mara.tools.runner.run_all(Path("s1"), Path("out"), enabled=["semgrep"], workspace=object())


# The runner as a parent: the review it starts is replaced by a child that runs until stopped; the runner's own
# run_child, from mara.process_group, runs it. A driver program loads the runner, since pytest's process takes no signal.
RUNNER_DRIVER = r'''
import importlib.util, subprocess, sys
from pathlib import Path
from types import SimpleNamespace
root, child, samples, pids = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("calibration_run", Path(root) / "scripts" / "calibration_run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
real = runner.process_group.run_child


def run_child(cmd, **kw):
    if "check-config" in cmd:
        return subprocess.CompletedProcess(cmd, 0, "9/9 policies pass\n", "")
    return real([sys.executable, "-c", child, pids] if "review" in cmd else cmd, **kw)


runner.process_group = SimpleNamespace(run_child=run_child)
plain_run = subprocess.run
# a child the runner ran without run_child would be the same child, in no group of its own and with no handler
subprocess.run = lambda cmd, **kw: plain_run([sys.executable, "-c", child, pids], **kw) if "review" in cmd else plain_run(cmd, **kw)
sys.argv = ["calibration_run.py", "--mode", "mock", "--samples-dir", samples, "--out-dir", samples + "-out", "--report", samples + "-r.md"]
sys.exit(runner.main())
'''


@needs_proc
@pytest.mark.parametrize("sig", ["SIGTERM", "SIGINT"])
def test_a_signal_to_the_runner_stops_the_review_it_runs_and_its_group(tmp_path, sig):
    import signal

    from tests.child_signals import CHILD, ended, left_nothing_running, start_driver, wait_gone

    (tmp_path / "samples" / "s1").mkdir(parents=True)
    driver, (child, grandchild) = start_driver(tmp_path, RUNNER_DRIVER, str(ROOT), CHILD, str(tmp_path / "samples"))
    with left_nothing_running(driver, child, grandchild):
        driver.send_signal(getattr(signal, sig))
        ended(driver)  # its pipes are read once the child is gone: one left running would hold them open
        assert wait_gone([child, grandchild]) == [], "the review or its grandchild outlived the runner"
        err = driver.stderr.read()
        assert driver.returncode != 0 and sig in err and f"the child {child}" in err, err
        assert not (tmp_path / "samples-r.md").exists()


@pytest.mark.parametrize("expired_after_refresh", [False, True])
def test_expired_bedrock_session_stops_before_the_next_sample(tmp_path, monkeypatch, capsys, expired_after_refresh):
    import boto3
    from botocore.exceptions import TokenRetrievalError

    samples = tmp_path / "samples"
    for name in ("s1", "s2"):
        (samples / name).mkdir(parents=True)
    out = tmp_path / "out"
    calls = []

    def freeze():
        if calls:
            if expired_after_refresh:
                raise RuntimeError("PRIVATE DETAIL")
            raise TokenRetrievalError(provider="sso", error_msg="PRIVATE DETAIL")

    def run(cmd, **kw):
        if "review" in cmd:
            sample = Path(cmd[cmd.index("review") + 1]).name
            calls.append(sample)
            if sample == "s2":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected second review")
            (out / sample).mkdir(parents=True)
            (out / sample / "report.json").write_text('{"bias_audit": {}}', encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(boto3, "Session", lambda: SimpleNamespace(get_credentials=lambda: SimpleNamespace(get_frozen_credentials=freeze)))
    monkeypatch.setattr(calibration_run, "process_group", SimpleNamespace(run_child=run))
    monkeypatch.setattr(sys, "argv", ["calibration_run.py", "--mode", "live", "--samples-dir", str(samples), "--out-dir", str(out)])
    code = calibration_run.main()
    assert calls == ["s1"]
    captured = capsys.readouterr()
    assert code == 1 and "s2" in captured.err and "aws sso login" in captured.err
    assert "PRIVATE DETAIL" not in captured.err + captured.out
