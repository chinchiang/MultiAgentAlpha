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


def _reviews_write(monkeypatch, bias_audit: dict, codes: dict, incomplete_reasons: tuple[str, ...] = ()) -> list[str]:
    """Stand-in children whose every review writes a report.json holding `bias_audit`, GLM's provider counting `codes`
    and `incomplete_reasons`, into the directory after `--out`; the locked tools stand in too. Returns what was started,
    in order."""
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
                "bias_audit": bias_audit, "provider_manifest": [{"name": "glm-reviewer", "family": "glm", "error_codes": codes}],
                "incomplete_reasons": list(incomplete_reasons)}),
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


def test_a_live_sample_whose_source_egress_was_blocked_stops_the_run_before_the_next_sample(tmp_path, monkeypatch, capsys):
    """A review whose source the secret preflight kept on the host was seen by no model: the run stops there, naming the
    sample and the preflight, and starts no further review, no tool and no calibrate.py, which writes the report."""
    from mara.review_status import SOURCE_EGRESS_BLOCKED

    started = _reviews_write(monkeypatch, {}, {}, (SOURCE_EGRESS_BLOCKED,))
    models = _models()
    _endpoint_check(monkeypatch, started, fails=lambda spec, _: False)
    assert _live(tmp_path, monkeypatch, "s1", "s2") == 1
    assert started == ["check-config", *(f"check {m}" for m in models), "review s1"]
    err = capsys.readouterr().err
    assert "s1" in err and "secret preflight" in err, err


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
    order: list[str] = []

    def freeze():
        order.append("credentials")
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
    _endpoint_check(monkeypatch, order, fails=lambda spec, _: False)
    _tools_dir(tmp_path, monkeypatch)
    _register(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["calibration_run.py", "--mode", "live", "--samples-dir", str(samples), "--out-dir", str(out)])
    code = calibration_run.main()
    assert calls == ["s1"]
    assert order == ["credentials", *(f"check {m}" for m in _models()), "credentials"], "the credentials first, then the endpoints"
    captured = capsys.readouterr()
    assert code == 1 and "s2" in captured.err and "aws sso login" in captured.err
    assert "PRIVATE DETAIL" not in captured.err + captured.out


def test_a_sample_s_line_gives_its_review_s_duration_and_per_role_its_failed_calls_and_refusals_and_abstentions():
    """Each role's own counts, the totals over its families: a family's count (`[glm]`) is not added again."""
    bias_audit = {"reviewer_refusals": 11, "reviewer_refusals[glm]": 11, "context_refusals": 3, "skeptic_errors": 0,
                  "redteam_refusals": 7, "judge_refusals": 2, "judge_errors": 0, "judge_truncations": 4}
    assert calibration_run.sample_line("s1-fastapi-inventory", 1865.4, bias_audit) == (
        "s1-fastapi-inventory: review 31m 05s; failed calls / refusals and abstentions: reviewer 0/11, context 0/3, skeptic 0/0, redteam 0/7, "
        "judge 0/2")


def _endpoint_check(monkeypatch, started: list[str], fails) -> list[float | None]:
    """The runner's `live_smoke`, standing in for the Endpoint check: its smoke records `check <model>` in `started`,
    beside the children, and fails the model `fails(spec, started)` names, with a provider code. Returns the seconds
    each call was given, None for a call given none."""
    waits: list[float | None] = []

    def smoke(spec, seconds=None):
        waits.append(seconds)
        started.append(f"check {spec.name}")
        return (False, "provider_connection_failed (30.0 s)") if fails(spec, started) else (True, "ok (1.0 s)")
    monkeypatch.setattr(calibration_run, "live_smoke", SimpleNamespace(smoke=smoke))
    return waits


def _gitleaks_installed(tools_dir: Path, version: str | None = None) -> None:
    """A gitleaks under `tools_dir` as scripts/install_tools.py leaves it, its manifest recording it at `version` (the
    lock's when None) and its binary's SHA-256."""
    from tests import tool_installs

    gitleaks = tools_dir / "bin" / "gitleaks"
    gitleaks.parent.mkdir(parents=True, exist_ok=True)
    gitleaks.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    gitleaks.chmod(0o755)
    tool_installs.manifest(tools_dir, "gitleaks")
    if version is not None:
        import json

        record = json.loads((tools_dir / "manifest.json").read_text(encoding="utf-8"))
        record["tools"]["gitleaks"]["version"] = version
        (tools_dir / "manifest.json").write_text(json.dumps(record), encoding="utf-8")


def _tools_dir(tmp_path: Path, monkeypatch) -> None:
    """MARA_TOOLS_DIR at tmp_path/tools, holding the gitleaks the lock pins unless a test put one there first, and, unless
    a test set one, MARA_HOME at this checkout, whose tools/versions.lock pins it, wherever pytest runs from."""
    import os

    if "MARA_HOME" not in os.environ:
        monkeypatch.setenv("MARA_HOME", str(ROOT))
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    if not (tools / "manifest.json").exists():
        _gitleaks_installed(tools)
    monkeypatch.setenv("MARA_TOOLS_DIR", str(tools))


def _register(tmp_path: Path, monkeypatch) -> None:
    import json

    from mara.context.repo_map import build_context
    from mara.reviewed_content import ReviewedContent

    home = calibration_run.Workspace.from_env().root
    if home == ROOT:
        home = tmp_path / "registered"
        (home / "tools").mkdir(parents=True, exist_ok=True)
        (home / "tools/versions.lock").write_bytes((ROOT / "tools/versions.lock").read_bytes())
        monkeypatch.setenv("MARA_HOME", str(home))
    rows = []
    for sample in (tmp_path / "samples").iterdir():
        (sample / "code.py").write_text(sample.name)
        content = ReviewedContent.of_bundle(build_context(sample))
        rows.append(dict(sample=sample.name, project=sample.name, split="calibration", **vars(content)))
    (home / "calib").mkdir(exist_ok=True)
    (home / "calib/partitions.json").write_text(json.dumps(rows))


def _live(tmp_path: Path, monkeypatch, *samples: str) -> int:
    """The runner in --mode live on config/mara.yaml, the AWS credential chain resolving, its tool directory `_tools_dir`'s."""
    import boto3

    _tools_dir(tmp_path, monkeypatch)
    root = tmp_path / "samples"
    for s in samples:
        (root / s).mkdir(parents=True)
    monkeypatch.setattr(boto3, "Session", lambda: SimpleNamespace(get_credentials=lambda: SimpleNamespace(get_frozen_credentials=lambda: None)))
    _register(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["calibration_run.py", "--mode", "live", "--samples-dir", str(root), "--out-dir", str(tmp_path / "out"),
                                      "--report", str(tmp_path / "report.md")])
    return calibration_run.main()


def _models() -> list[str]:
    from mara.config import load_config
    from mara.workspace import Workspace

    return [m.name for m in load_config(ROOT / "config" / "mara.yaml", Workspace.from_env()).models]


def test_a_model_that_fails_its_endpoint_check_stops_the_run_before_the_sample_s_review(tmp_path, monkeypatch, capsys):
    """2026-12-24: the VPN to GLM's endpoint dropped during s2, and its calls waited out their timeouts. The run checks
    every model before each sample's review and stops at the first that fails its check, naming the sample, the model
    and why."""
    started = _reviews_write(monkeypatch, {}, {})
    models = _models()
    _endpoint_check(monkeypatch, started, fails=lambda spec, _: spec.name == models[-1])
    assert _live(tmp_path, monkeypatch, "s1", "s2") == 1
    assert started == ["check-config", *(f"check {m}" for m in models)], "no review starts"
    err = capsys.readouterr().err
    assert all(w in err for w in ("s1", models[-1], "provider_connection_failed")), err


def test_a_model_that_fails_its_endpoint_check_before_the_second_sample_starts_no_review_after_the_first(tmp_path, monkeypatch, capsys):
    started = _reviews_write(monkeypatch, {}, {})
    models = _models()
    _endpoint_check(monkeypatch, started, fails=lambda spec, seen: "review s1" in seen and spec.name == models[0])
    assert _live(tmp_path, monkeypatch, "s1", "s2") == 1
    assert started == ["check-config", *(f"check {m}" for m in models), "review s1", f"check {models[0]}"]
    assert "s2" in capsys.readouterr().err


def test_every_model_answering_its_endpoint_check_each_sample_is_reviewed_and_each_check_waits_30_s(tmp_path, monkeypatch):
    started = _reviews_write(monkeypatch, {}, {})
    models = _models()
    seconds = _endpoint_check(monkeypatch, started, fails=lambda spec, _: False)
    assert _live(tmp_path, monkeypatch, "s1", "s2") == 0
    checks = [f"check {m}" for m in models]
    assert started == ["check-config", *checks, "review s1", *checks, "review s2", "tools", "tools", "calibrate.py"]
    assert seconds == [30.0] * len(checks) * 2


@pytest.mark.parametrize("workspace", ["no lock", "another version"])
def test_a_live_run_whose_gitleaks_would_not_run_stops_before_any_model_is_called(tmp_path, monkeypatch, capsys, workspace):
    """2026-12-27, the first host trial of #741: its MARA_HOME held no tools/versions.lock, so gitleaks did not run, the
    secret preflight blocked live egress in every sample, and five reviews reached no model. A live run checks before the
    first sample that the workspace's gitleaks would run, and stops, naming gitleaks and why, before any Endpoint check."""
    started = _reviews_write(monkeypatch, {}, {})
    _endpoint_check(monkeypatch, started, fails=lambda spec, _: False)
    if workspace == "no lock":
        home = tmp_path / "home"
        (home / "calib").mkdir(parents=True)
        monkeypatch.setenv("MARA_HOME", str(home))
    else:
        _gitleaks_installed(tmp_path / "tools", version="0.0.1")
    assert _live(tmp_path, monkeypatch, "s1", "s2") == 1
    assert started == ["check-config"]
    err = capsys.readouterr().err
    assert "gitleaks" in err and "does not match tools/versions.lock" in err and ("''" if workspace == "no lock" else "'0.0.1'") in err, err


def test_a_mock_run_makes_no_gitleaks_check(tmp_path, monkeypatch):
    """A mock review sends nothing to any provider, so the secret preflight never blocks it: a mock run in a tool
    directory with no gitleaks reviews every sample."""
    started = _reviews_write(monkeypatch, {}, {})
    (tmp_path / "no-tools").mkdir()
    monkeypatch.setenv("MARA_TOOLS_DIR", str(tmp_path / "no-tools"))
    assert _calibrate(tmp_path, monkeypatch, "s1") == 0
    assert started == ["check-config", "review s1", "tools", "calibrate.py"]


def test_a_mock_run_makes_no_endpoint_check(tmp_path, monkeypatch):
    started = _reviews_write(monkeypatch, {}, {})
    _endpoint_check(monkeypatch, started, fails=lambda spec, _: True)
    assert _calibrate(tmp_path, monkeypatch, "s1") == 0
    assert started == ["check-config", "review s1", "tools", "calibrate.py"]


def test_each_sample_whose_review_holds_no_failed_call_prints_its_line_and_one_that_holds_one_does_not(tmp_path, monkeypatch, capsys):
    import re

    bias_audit = {"reviewer_refusals": 11, "reviewer_refusals[glm]": 11, "judge_refusals": 2}
    _reviews_write(monkeypatch, bias_audit, {})
    assert _calibrate(tmp_path, monkeypatch, "s1", "s2") == 0
    lines = [re.sub(r"review \d+m \d\ds;", "review <t>;", line) for line in capsys.readouterr().out.splitlines()
             if line.startswith(("s1:", "s2:"))]
    expected = calibration_run.sample_line("<s>", 0, bias_audit).replace("review 0m 00s;", "review <t>;")
    assert lines == [expected.replace("<s>", "s1"), expected.replace("<s>", "s2")]
    _reviews_write(monkeypatch, {"skeptic_errors": 1, "skeptic_errors[glm]": 1}, {"provider_connection_failed": 1})
    assert _calibrate(tmp_path / "again", monkeypatch, "s1") == 1
    assert not [line for line in capsys.readouterr().out.splitlines() if line.startswith("s1:")]


# the review the runner starts, for the test below: it writes its pid where the driver says, then sleeps until stopped
SLEEPING_REVIEW = "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(30)"


@needs_proc
def test_the_config_check_and_review_lines_reach_a_pipe_while_the_first_review_runs(tmp_path):
    """Its stdout a pipe, which like the file of `nohup … > log` is block-buffered unless the runner says otherwise: the
    config check's line and the first review's `+ …` line reach the reader while that review runs, not when the runner
    ends (#750). The review is replaced by a child that sleeps once it has written its pid; a SIGTERM then stops it and
    the runner, as the runner's handler does."""
    import threading

    from tests.child_signals import start_driver, wait_gone

    (tmp_path / "samples" / "s1").mkdir(parents=True)
    driver, (review,) = start_driver(tmp_path, RUNNER_DRIVER, str(ROOT), SLEEPING_REVIEW, str(tmp_path / "samples"))
    try:
        got: list[str] = []
        reader = threading.Thread(target=lambda: got.extend([driver.stdout.readline(), driver.stdout.readline()]), daemon=True)
        reader.start()
        reader.join(timeout=8)
        assert len(got) == 2 and driver.poll() is None, f"the lines did not reach the pipe while the review ran: {got}"
        assert got[0].strip() == "9/9 policies pass" and got[1].startswith("+ ") and " review " in got[1], got
    finally:
        driver.terminate()
        driver.wait(timeout=30)
    assert wait_gone([review]) == [], "the review outlived the runner"
