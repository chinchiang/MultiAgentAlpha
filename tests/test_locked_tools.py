"""tests of the `locked_tool` marker (tests.locked_tools): a test that needs a tool installed under .mara-tools skips
when it is missing, with the reason it names, unless MARA_REQUIRE_LOCKED_TOOLS is 1, as on the CI job that installs
the tools (#625), where it fails instead, naming what is missing. Each case runs pytest in a child process on a test
file of its own, with only the plugin loaded, so no conftest of this repository applies. The last test reads the
mara-review workflow: only the job that installs the tools sets the variable.

Not pure: it writes a test file under tmp_path, runs pytest on it, and reads the workflow file."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _run(tmp_path: Path, tool: Path, require: str | None) -> subprocess.CompletedProcess:
    (tmp_path / "test_needs_tool.py").write_text(
        "import pytest\n\n"
        f"@pytest.mark.locked_tool({str(tool)!r}, reason='locked x not installed under .mara-tools')\n"
        "def test_needs_x():\n    pass\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "MARA_REQUIRE_LOCKED_TOOLS"}
    if require is not None:
        env["MARA_REQUIRE_LOCKED_TOOLS"] = require
    return subprocess.run([sys.executable, "-m", "pytest", "-p", "tests.locked_tools", "-q", "-rs", "-p", "no:cacheprovider",
                           "--rootdir", str(tmp_path), str(tmp_path / "test_needs_tool.py")],
                          cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)


def test_a_missing_tool_skips_with_its_reason_when_nothing_requires_it(tmp_path):
    r = _run(tmp_path, tmp_path / "absent" / "x", None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "1 skipped" in r.stdout and "locked x not installed under .mara-tools" in r.stdout, r.stdout
    (line,) = [x for x in r.stdout.splitlines() if x.startswith("SKIPPED")]
    assert "test_needs_tool.py" in line, f"the skip names the plugin, not the test: {line}"


@pytest.mark.parametrize("value", ["0", ""])
def test_a_value_other_than_1_requires_nothing(tmp_path, value):
    r = _run(tmp_path, tmp_path / "absent" / "x", value)
    assert r.returncode == 0 and "1 skipped" in r.stdout, r.stdout + r.stderr


def test_a_missing_tool_fails_naming_its_path_when_the_locked_tools_are_required(tmp_path):
    missing = tmp_path / "absent" / "x"
    r = _run(tmp_path, missing, "1")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "skipped" not in r.stdout, r.stdout
    assert str(missing) in r.stdout and "locked x not installed under .mara-tools" in r.stdout, r.stdout


def test_a_present_tool_runs_the_test_whatever_is_required(tmp_path):
    tool = tmp_path / "x"
    tool.write_text("", encoding="utf-8")
    for require in (None, "1"):
        r = _run(tmp_path, tool, require)
        assert r.returncode == 0 and "1 passed" in r.stdout, r.stdout + r.stderr


def _pytest_step_env(job: dict) -> dict:
    (step,) = [s for s in job["steps"] if s.get("run", "").startswith("pytest")]
    return step.get("env") or {}


def test_only_the_ci_job_that_installs_the_tools_requires_them():
    import yaml
    jobs = yaml.safe_load((ROOT / ".github/workflows/mara-review.yml").read_text(encoding="utf-8"))["jobs"]
    assert _pytest_step_env(jobs["tests-and-mock-review"]).get("MARA_REQUIRE_LOCKED_TOOLS") == "1"
    for name in ("tests-py312", "tests-py313"):
        assert "MARA_REQUIRE_LOCKED_TOOLS" not in _pytest_step_env(jobs[name]), f"{name} installs no tools"
