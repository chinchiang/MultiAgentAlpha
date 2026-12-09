"""What scripts/gitleaks_ci.py prints of what gitleaks said: every line when gitleaks fails, its last lines when it
completes (no leaks, or leaks found: exit 2 is a result). A stand-in gitleaks, so these run without the locked one that
test_gitleaks_ci.py needs."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "gitleaks_ci.py"
sys.path.insert(0, str(ROOT / "scripts"))

from gitleaks_ci import locked_version  # noqa: E402

from tests.test_gitleaks_ci import _repo  # noqa: E402

SAID = tuple(f"gitleaks said {n:02}" for n in range(1, 21))  # more lines than a completed scan shows (its last 6)


def _fake_gitleaks(tools: Path, exit_code: int) -> None:
    """A gitleaks whose `version` answers the locked version, and whose scan writes each line of SAID to stderr, an empty
    SARIF to its --report-path and exits `exit_code`. A `stdin` scan also appends what it read to `tools/stdin.txt`, after a
    line `--- stdin` of its own."""
    (tools / "bin").mkdir(parents=True)
    (tools / "said.txt").write_text("".join(line + "\n" for line in SAID), encoding="utf-8")
    (tools / "canned.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), encoding="utf-8")
    py_script = tools / "bin" / "fake_gitleaks.py"
    py_script.write_text(f"""import shutil, sys
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ['version']:
    print({locked_version()!r})
    sys.exit(0)
if args[:1] == ['stdin']:
    with open({str(tools / 'stdin.txt')!r}, 'a', encoding='utf-8') as seen:
        seen.write('--- stdin\\n' + sys.stdin.read())
sys.stderr.write(Path({str(tools / 'said.txt')!r}).read_text(encoding='utf-8'))
for a in args:
    if a.startswith('--report-path='):
        shutil.copyfile(Path({str(tools / 'canned.sarif')!r}), a.split('=', 1)[1])
sys.exit({exit_code})
""", encoding="utf-8")
    if sys.platform == "win32":
        (tools / "bin" / "gitleaks.cmd").write_text(f'@"{sys.executable}" "{py_script}" %*\n', encoding="utf-8")
    else:
        exe = tools / "bin" / "gitleaks"
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8")
        exe.chmod(0o755)
    (tools / "manifest.json").write_text(json.dumps({"tools": {"gitleaks": {"version": locked_version()}}}), encoding="utf-8")


def _run(tmp_path: Path, exit_code: int) -> subprocess.CompletedProcess:
    repo = _repo(tmp_path)
    tools = tmp_path / "tools"
    _fake_gitleaks(tools, exit_code)
    return subprocess.run([sys.executable, str(SCRIPT), "--source", str(repo), "--report", str(tmp_path / "out.sarif"),
                           "--base", "", "--head", "HEAD"],
                          capture_output=True, text=True, env={**os.environ, "MARA_TOOLS_DIR": str(tools)})


def _said(r: subprocess.CompletedProcess) -> list[str]:
    return [line.strip() for line in r.stdout.splitlines() if line.strip().startswith("gitleaks said")]


def test_a_crash_prints_every_line_gitleaks_said(tmp_path):
    """The line that says why gitleaks crashed is rarely among its last: a failure shows every line it said."""
    r = _run(tmp_path, 1)
    assert r.returncode == 1 and "gitleaks exited 1" in r.stderr, r.stdout + r.stderr
    assert _said(r) == list(SAID)


@pytest.mark.parametrize("exit_code", [0, 2], ids=["no-leaks", "leaks"])
def test_a_completed_scan_still_shows_only_the_last_six_lines(tmp_path, exit_code):
    r = _run(tmp_path, exit_code)
    assert r.returncode == exit_code, r.stdout + r.stderr
    assert _said(r) == list(SAID[-6:])


def _worktree_run(tmp_path: Path, exit_code: int | None, base: str | None = None) -> tuple[subprocess.CompletedProcess, Path]:
    """`--worktree` over a repository whose tracked a.txt gains a line and which holds an untracked new.txt, with a stand-in
    gitleaks exiting `exit_code`, or none installed when it is None; `--base` is the repository's last commit, or `base`."""
    given = base
    repo = _repo(tmp_path)
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
    (repo / "a.txt").write_text("clean\nan added line\n", encoding="utf-8")
    (repo / "new.txt").write_text("an untracked line\n", encoding="utf-8")
    tools = tmp_path / "tools"
    if exit_code is None:
        tools.mkdir()
    else:
        _fake_gitleaks(tools, exit_code)
    r = subprocess.run([sys.executable, str(SCRIPT), "--source", str(repo), "--worktree", "--base", base if given is None else given],
                       capture_output=True, text=True, env={**os.environ, "MARA_TOOLS_DIR": str(tools)})
    return r, tools


def test_the_worktree_scan_sends_gitleaks_only_the_added_lines_of_each_file(tmp_path):
    r, tools = _worktree_run(tmp_path, 0)
    assert r.returncode == 0 and "no leaks found" in r.stdout, r.stdout + r.stderr
    sent = (tools / "stdin.txt").read_text(encoding="utf-8").split("--- stdin\n")[1:]
    assert sorted(sent) == ["an added line\n", "an untracked line\n"], "b.txt and a.txt's first line are in the base"


def test_a_crash_of_the_worktree_scan_prints_every_line_gitleaks_said_and_fails(tmp_path):
    r, _ = _worktree_run(tmp_path, 3)
    assert r.returncode == 1, r.stdout + r.stderr
    assert _said(r) == list(SAID)
    assert "ERROR: gitleaks exited 3 on " in r.stderr and "no leaks found" not in r.stdout


def test_the_worktree_scan_without_gitleaks_says_it_is_not_installed(tmp_path):
    r, tools = _worktree_run(tmp_path, None)
    assert r.returncode == 2 and f"ERROR: gitleaks is not installed under {tools / 'bin'}" in r.stderr, r.stdout + r.stderr


def test_a_worktree_scan_whose_base_is_not_a_commit_says_so_as_the_other_worktree_checks_do(tmp_path):
    r, _ = _worktree_run(tmp_path, 0, base="no-such-ref")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "ERROR: git merge-base no-such-ref failed for --base no-such-ref" in r.stderr and "Traceback" not in r.stderr


def test_a_worktree_report_that_is_not_a_list_of_hits_is_refused_as_a_crash(tmp_path):
    # the stand-in answers "leaks found" with a SARIF object where gitleaks's JSON report is a list of hits
    r, _ = _worktree_run(tmp_path, 2)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "ERROR: gitleaks's report for " in r.stderr and "is not a list of hits" in r.stderr and "Traceback" not in r.stderr
