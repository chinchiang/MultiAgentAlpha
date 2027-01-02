"""scripts/check_local.py: seven of the checks a pull request's CI runs, and on request its four osv-scanner scans, run
before the push with every output kept."""

from __future__ import annotations

import argparse
import ast
import importlib.metadata
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_local  # noqa: E402
from advisory_facts import read_lock  # noqa: E402

WORKFLOW = (ROOT / ".github" / "workflows" / "mara-review.yml").read_text(encoding="utf-8")
VENV_DRIFT = check_local.venv_drift  # the real one, which _no_environment_or_branch_warnings replaces for every test
UNVERSIONED = check_local.unversioned  # the real one, which _no_environment_or_branch_warnings replaces for every test
SHARE_TOOLS = check_local.share_tools  # the real one, which _no_environment_or_branch_warnings replaces for every test
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="the account's home comes from pwd; CI runs no Windows job")


@pytest.fixture(autouse=True)
def _no_environment_or_branch_warnings(monkeypatch, tmp_path):
    """main warns when this interpreter's environment differs from its dev requirements (venv_drift), and when the
    change since --base changes a file that may take a version with no CHANGELOG row (unversioned); a test of
    another part of the summary is not to see those warnings, whatever environment or branch runs it; nor is main to
    link .mara-tools into the checkout that runs the tests (share_tools)."""
    monkeypatch.setattr(check_local, "CHECK_LOCK", tmp_path / "checkout.lock")
    monkeypatch.setattr(check_local, "venv_drift", lambda: (None, []))
    monkeypatch.setattr(check_local, "unversioned", lambda base, root: [])
    monkeypatch.setattr(check_local, "share_tools", lambda root: "")


def test_the_lint_is_the_one_ci_runs():
    assert f"run: ruff check {' '.join(check_local.RUFF_PATHS)}\n" in WORKFLOW


def test_the_osv_scans_are_the_four_closure_scans_ci_runs_and_report_into_the_logs(tmp_path):
    """L0 scans each hash-locked closure with its own config; a lock or config changed there and not here fails."""
    def without_report(args):
        i = args.index("--report")
        return tuple(args[:i] + args[i + 2:]), args[i + 1]

    ci = {without_report(line.split())[0] for line in re.findall(r"run: python3 scripts/osv_ci\.py (--lockfile .*)\n", WORKFLOW)}
    here = set()
    for name in check_local.GROUPS["osv"]:
        argv, env, first = check_local.CHECKS[name](argparse.Namespace(logs=tmp_path))
        args, report = without_report(argv[argv.index(str(ROOT / "scripts" / "osv_ci.py")) + 1:])
        assert report == str(tmp_path / f"{name}.sarif") and env == {} and first is None
        here.add(args)
    assert len(ci) == 4 and here == ci


def test_the_semgrep_check_is_l0s_repository_scan_with_its_time_limit_reporting_into_the_logs(tmp_path):
    """The step that failed #196's first CI run: semgrep on the repository against tools/semgrep-triage.yaml, with the
    same --timeout as CI's step, SEMGREP_TIMEOUT, so neither scan gives semgrep less time on a rule for one file than
    the other. Only the report's path differs."""
    [ci] = re.findall(r"run: python3 scripts/semgrep_ci\.py (--target \. .*)\n", WORKFLOW)
    ci_args = ci.split()
    i = ci_args.index("--report")
    argv, env, first = check_local.CHECKS["semgrep"](argparse.Namespace(logs=tmp_path))
    here = argv[argv.index(str(ROOT / "scripts" / "semgrep_ci.py")) + 1:]
    j = here.index("--report")
    assert here[:j] + here[j + 2:] == ci_args[:i] + ci_args[i + 2:]
    assert here[here.index("--timeout") + 1] == str(check_local.SEMGREP_TIMEOUT) == "30"
    assert here[j + 1] == str(tmp_path / "semgrep.sarif") and env == {} and first is None


def test_the_suite_runs_with_the_options_ci_runs_it_with():
    """CI lists the skipped tests (-rs): a tool test skipping for a missing binary is seen, not passed over."""
    ci = set(re.findall(r"run: pytest(.*)\n", WORKFLOW))
    argv, env, _ = check_local.CHECKS["pytest"](None)
    assert len(ci) == 1 and argv[argv.index("pytest") + 1:] == ci.pop().split()
    assert env == {"GITHUB_ACTIONS": "true"}


def test_the_type_check_environment_is_the_closure_the_ci_type_check_job_installs_in_its_order():
    """The type-check job (CPython 3.12) installs three hash-pinned requirement files, the package itself between the
    second and the third; a local environment built from anything else would type-check against other versions."""
    job = WORKFLOW[:WORKFLOW.index("Type check (mypy")]
    steps = job[job.rindex("- name: Install"):]
    installed = re.findall(r"-r (tools/\S+\.txt)|(-e \.)", steps)
    assert [r or e for r, e in installed] == [*check_local.TYPECHECK_REQUIREMENTS[:2], "-e .", check_local.TYPECHECK_REQUIREMENTS[2]]
    assert "run: python3 -m mypy\n" in WORKFLOW


def test_a_failed_check_keeps_its_whole_output_and_the_summary_names_its_log(tmp_path, monkeypatch, capsys):
    """A failure read off a truncated run's last line could not be named afterwards; the log holds all of it."""
    lines = "; ".join(f"print('line {i}')" for i in range(50))
    monkeypatch.setattr(check_local, "CHECKS", {
        "passes": lambda a: ([sys.executable, "-c", "print('all good')"], {}, None),
        "fails": lambda a: ([sys.executable, "-c", f"{lines}; raise SystemExit(3)"], {}, None),
    })
    assert check_local.main(["--only", "passes", "fails", "--logs", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "ok   passes   all good" in out and "FAIL fails    line 49" in out
    assert f"failed: {tmp_path / 'fails.log'}" in out and "passes.log" not in out.split("logs:")[0].split("failed:", 1)[-1]
    logged = (tmp_path / "fails.log").read_text(encoding="utf-8").splitlines()
    assert logged[0].startswith("$ ") and logged[1:] == [f"line {i}" for i in range(50)], "the command, then all it printed"
    assert check_local.main(["--only", "passes", "--logs", str(tmp_path / "again")]) == 0


def test_a_run_holds_its_pid_in_its_logs_directory_while_it_goes_and_removes_it_at_its_end(tmp_path, monkeypatch):
    """A check reads the pid while the run goes; once the run ends, passed or failed, the pid is gone."""
    logs = tmp_path / "runs" / "one"
    reads = f"import pathlib; print(pathlib.Path({str(logs / 'pid')!r}).read_text())"
    monkeypatch.setattr(check_local, "CHECKS", {
        "reads": lambda a: ([sys.executable, "-c", reads], {}, None),
        "fails": lambda a: ([sys.executable, "-c", f"{reads}; raise SystemExit(1)"], {}, None),
    })
    assert check_local.main(["--only", "reads", "--logs", str(logs)]) == 0
    assert (logs / "reads.log").read_text(encoding="utf-8").splitlines()[-1] == str(os.getpid())
    assert not (logs / "pid").exists(), "the pid goes with the run"
    assert check_local.main(["--only", "fails", "--logs", str(logs)]) == 1
    assert not (logs / "pid").exists(), "a failed check does not keep it"


@pytest.mark.skipif(sys.platform == "win32", reason="busy reads no pid there")
def test_a_run_refuses_while_the_pid_of_another_beside_it_is_alive_and_runs_once_it_is_gone(tmp_path, monkeypatch, capsys):
    ran = tmp_path / "ran"
    monkeypatch.setattr(check_local, "CHECKS", {
        "marks": lambda a: ([sys.executable, "-c", f"import pathlib; pathlib.Path({str(ran)!r}).touch()"], {}, None)})
    other = tmp_path / "runs" / "other"
    other.mkdir(parents=True)
    (other / "pid").write_text(str(os.getpid()), encoding="utf-8")  # alive: this process
    assert check_local.main(["--only", "marks", "--logs", str(tmp_path / "runs" / "mine")]) == 2
    assert capsys.readouterr().err.splitlines()[-1] == f"ERROR: the run {other} is still going (pid {os.getpid()})"
    assert not ran.exists() and not (tmp_path / "runs" / "mine").exists(), "refused before any check, no directory made"
    gone = subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True, text=True, check=True)
    (other / "pid").write_text(gone.stdout.strip(), encoding="utf-8")  # that process has ended
    assert check_local.main(["--only", "marks", "--logs", str(tmp_path / "runs" / "mine")]) == 0
    assert ran.exists()


def test_a_check_that_cannot_be_set_up_fails_with_why(tmp_path, monkeypatch, capsys):
    def broken(a):
        raise OSError("python3.12 not found")

    monkeypatch.setattr(check_local, "CHECKS", {"broken": broken})
    assert check_local.main(["--only", "broken", "--logs", str(tmp_path)]) == 1
    assert "could not set up broken: python3.12 not found" in (tmp_path / "broken.log").read_text(encoding="utf-8")
    assert "FAIL broken" in capsys.readouterr().out


class _Unflushed:
    """A stdout that keeps what was written and not yet flushed, as a file or a pipe does until its buffer fills."""

    def __init__(self):
        self.written, self.pending = "", []

    def write(self, text):
        self.written += text
        self.pending.append(text)
        return len(text)

    def flush(self):
        self.pending.clear()


def test_a_result_line_is_flushed_before_the_next_check_starts(tmp_path, monkeypatch):
    """Redirected to a file, stdout is block-buffered: the lines of a run followed from outside came all at the end."""
    out = _Unflushed()
    monkeypatch.setattr(sys, "stdout", out)
    seen = []

    def second(a):
        seen.append("".join(out.pending))
        return [sys.executable, "-c", "pass"], {}, None

    monkeypatch.setattr(check_local, "CHECKS", {"one": lambda a: ([sys.executable, "-c", "print('done')"], {}, None), "two": second})
    assert check_local.main(["--only", "one", "two", "--logs", str(tmp_path)]) == 0
    assert seen == [""], f"check one's result line was not yet flushed when check two started: {seen!r}"


def test_everything_main_prints_is_flushed_when_it_returns(tmp_path, monkeypatch):
    """The result lines, the failed tests, the failed logs, the warning and the logs line: a watcher waits for each."""
    out = _Unflushed()
    monkeypatch.setattr(sys, "stdout", out)
    failing = "print('=' * 10, 'FAILURES', '=' * 10); print('_' * 5, 'test_x', '_' * 5); raise SystemExit(1)"
    monkeypatch.setattr(check_local, "CHECKS", {
        "pytest": lambda a: ([sys.executable, "-c", failing], {}, None),
        "lines": lambda a: ([sys.executable, "-c", "pass"], {}, None),
    })
    monkeypatch.setattr(check_local, "uncommitted", lambda root: [" M x"])
    assert check_local.main(["--only", "pytest", "lines", "--logs", str(tmp_path)]) == 1
    for line in ("FAIL pytest", "failed tests: test_x", "ok   lines", f"failed: {tmp_path / 'pytest.log'}", "WARNING:", "logs:"):
        assert line in out.written, line
    assert out.pending == [], f"printed and not flushed: {''.join(out.pending)!r}"


def _recording(monkeypatch, names):
    """CHECKS replaced by checks that pass, each recording its name when it runs; the names in the order they ran."""
    ran = []

    def check(name):
        def set_up(a):
            ran.append(name)
            return [sys.executable, "-c", "pass"], {}, None
        return set_up

    monkeypatch.setattr(check_local, "CHECKS", {name: check(name) for name in names})
    return ran


def test_a_repeated_only_runs_every_check_it_names_once(tmp_path, monkeypatch):
    """`--only a --only b` once ran b alone; a check named twice runs once."""
    ran = _recording(monkeypatch, ["a", "b", "c"])
    assert check_local.main(["--only", "b", "--only", "a", "--logs", str(tmp_path / "1")]) == 0
    assert check_local.main(["--only", "a", "--only", "a", "--logs", str(tmp_path / "2")]) == 0
    assert ran == ["b", "a", "a"]


ALL_CHECKS = ["ruff", "lines", "chars", "counts", "mypy", "semgrep", "pytest", "gitleaks", "osv-runtime", "osv-model-eval", "osv-cyberseceval",
              "osv-semgrep", "lines-worktree", "chars-worktree", "gitleaks-worktree", "pytest-worktree", "pytest-worktree-311"]


def test_only_osv_runs_the_four_osv_scans(tmp_path, monkeypatch):
    """`osv` names L0's four osv-scanner closure scans; a scan named again runs once."""
    ran = _recording(monkeypatch, ALL_CHECKS)
    assert check_local.main(["--only", "osv", "--logs", str(tmp_path / "1")]) == 0
    assert ran == ["osv-runtime", "osv-model-eval", "osv-cyberseceval", "osv-semgrep"]
    ran.clear()
    assert check_local.main(["--only", "osv", "--only", "osv-semgrep", "--only", "ruff", "--logs", str(tmp_path / "2")]) == 0
    assert ran == ["osv-runtime", "osv-model-eval", "osv-cyberseceval", "osv-semgrep", "ruff"]


def test_only_worktree_runs_the_seven_checks_of_the_working_tree(tmp_path, monkeypatch, capsys):
    """Before the first commit, in about two minutes: ruff, the width, control characters, the hits of gitleaks in what
    the working tree adds, mutation lists, SEAMS pointers and the UTF-8 rule of the working tree, the last three again
    under CPython 3.11, then semgrep, which scans the files as they are, untracked ones included, and takes longest. The
    summary pads every name to the longest it runs, so the last lines of the logs start in one column."""
    ran = _recording(monkeypatch, ALL_CHECKS)
    assert check_local.main(["--only", "worktree", "--logs", str(tmp_path)]) == 0
    assert ran == ["ruff", "lines-worktree", "chars-worktree", "gitleaks-worktree", "pytest-worktree", "pytest-worktree-311", "semgrep"]
    summary = [line for line in capsys.readouterr().out.splitlines() if line.startswith("ok")]
    assert [line[:25] for line in summary] == [f"ok   {name:19} " for name in ran]


def test_without_only_the_eight_checks_run_in_their_order_and_no_osv_scan(tmp_path, monkeypatch):
    """The osv scans need the network: they run when named, never by default. semgrep needs none, so it runs by default,
    after the static checks and before the suite; counts, which reads the branch's commits as lines and chars do, runs
    after them."""
    ran = _recording(monkeypatch, ALL_CHECKS)
    assert check_local.main(["--logs", str(tmp_path)]) == 0
    assert ran == ["ruff", "lines", "chars", "counts", "mypy", "semgrep", "pytest", "gitleaks"]


def test_counts_checks_each_commit_since_the_merge_base_with_base_and_is_blind_to_the_working_tree(tmp_path):
    """counts runs scripts/commit_counts.py over the branch's commits, so an uncommitted change is warned of as for the
    other checks that read them."""
    argv, env, first = check_local.CHECKS["counts"](argparse.Namespace(base="main", logs=tmp_path))
    assert argv == [sys.executable, str(check_local.ROOT / "scripts" / "commit_counts.py"), "--base", "main"]
    assert (env, first) == ({}, None)
    assert "counts" in check_local.COMMIT_CHECKS


def test_only_semgrep_runs_the_semgrep_check_alone(tmp_path, monkeypatch):
    ran = _recording(monkeypatch, ALL_CHECKS)
    assert check_local.main(["--only", "semgrep", "--logs", str(tmp_path)]) == 0
    assert ran == ["semgrep"]


def _git(repo, *args):
    return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=repo, capture_output=True, text=True, check=True).stdout


def _git_unconfigured(cwd, *args):
    """git under an empty global and system config, as CI's runners set filters this host does not."""
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                           *args], cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout


def _checkout_and_worktree(tmp_path, name):
    """A repository with one commit at tmp_path/<name>, and a linked worktree of it at tmp_path/<name>-wt."""
    main = tmp_path / name
    main.mkdir()
    _git_unconfigured(main, "init", "-q", "-b", "main")
    (main / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git_unconfigured(main, "add", ".")
    _git_unconfigured(main, "commit", "-q", "-m", "base")
    _git_unconfigured(main, "worktree", "add", "-q", "--detach", str(tmp_path / f"{name}-wt"))
    return main, tmp_path / f"{name}-wt"


@pytest.mark.skipif(sys.platform == "win32", reason="a symlink needs a privilege on Windows; CI runs no Windows job")
def test_a_linked_worktree_without_tools_is_given_the_main_checkouts(tmp_path, monkeypatch):
    """The main checkout's .mara-tools is linked into a linked worktree that has none, once; a worktree with its own, the
    main checkout itself, a worktree of a checkout with no .mara-tools, and a directory git knows of no repository in are
    left as they are."""
    main, worktree = _checkout_and_worktree(tmp_path, "repo")
    (main / ".mara-tools" / "bin").mkdir(parents=True)
    assert SHARE_TOOLS(main) == "" and not (main / ".mara-tools").is_symlink()
    assert SHARE_TOOLS(worktree) == f"linked {worktree / '.mara-tools'} to the main checkout's {main / '.mara-tools'}"
    assert (worktree / ".mara-tools").is_symlink() and (worktree / ".mara-tools" / "bin").is_dir()
    assert (worktree / ".mara-tools").resolve() == (main / ".mara-tools").resolve()
    assert SHARE_TOOLS(worktree) == "", "a worktree linked already is left as it is"
    (worktree / ".mara-tools").unlink()
    (worktree / ".mara-tools").mkdir()
    assert SHARE_TOOLS(worktree) == "" and not (worktree / ".mara-tools").is_symlink(), "its own is kept"
    no_tools, no_tools_worktree = _checkout_and_worktree(tmp_path, "no-tools")
    assert SHARE_TOOLS(no_tools_worktree) == "" and not os.path.lexists(no_tools_worktree / ".mara-tools")
    (tmp_path / "plain").mkdir()
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))  # git looks for no repository above it
    assert SHARE_TOOLS(tmp_path / "plain") == "", "no repository: nothing to link"


def test_main_gives_a_worktree_its_tools_before_any_check_runs_and_says_so(tmp_path, monkeypatch, capsys):
    ran = _recording(monkeypatch, ["a"])
    monkeypatch.setattr(check_local, "share_tools", lambda root: ran.append(root) or "linked x to y")
    assert check_local.main(["--only", "a", "--logs", str(tmp_path / "logs")]) == 0
    assert ran == [check_local.ROOT, "a"]
    assert capsys.readouterr().out.splitlines()[0] == "linked x to y"


def test_the_uncommitted_changes_are_what_git_status_lists(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    assert check_local.uncommitted(repo) == []
    (repo / "a.py").write_text("a = 2\n", encoding="utf-8")
    (repo / "b.py").write_text("b = 1\n", encoding="utf-8")
    assert check_local.uncommitted(repo) == [" M a.py", "?? b.py"]


def test_uncommitted_changes_are_warned_of_when_a_check_that_reads_commits_ran(tmp_path, monkeypatch, capsys):
    """gitleaks scans the branch's commits: a run before the commit passes it without having seen the change."""
    monkeypatch.setattr(check_local, "CHECKS", {name: (lambda a: ([sys.executable, "-c", "print('ok')"], {}, None))
                                                for name in ("ruff", "gitleaks")})
    monkeypatch.setattr(check_local, "uncommitted", lambda root: [" M a.py", "?? b.py"])
    assert check_local.main(["--only", "ruff", "gitleaks", "--logs", str(tmp_path / "1")]) == 0, "a warning, not a failure"
    out = capsys.readouterr().out
    assert "WARNING: 2 uncommitted change(s), which gitleaks did not see: it reads the branch's commits" in out
    assert "--only gitleaks" in out
    assert check_local.main(["--only", "ruff", "--logs", str(tmp_path / "2")]) == 0
    assert "WARNING" not in capsys.readouterr().out, "ruff read the working tree"
    monkeypatch.setattr(check_local, "uncommitted", lambda root: [])
    assert check_local.main(["--only", "gitleaks", "--logs", str(tmp_path / "3")]) == 0
    assert "WARNING" not in capsys.readouterr().out


def test_the_line_width_check_reads_commits_too_and_is_warned_of_with_gitleaks(tmp_path, monkeypatch, capsys):
    """scripts/line_width.py reads the lines the branch's commits add, so an uncommitted line is not measured either."""
    monkeypatch.setattr(check_local, "CHECKS", {name: (lambda a: ([sys.executable, "-c", "print('ok')"], {}, None))
                                                for name in ("ruff", "lines", "gitleaks")})
    monkeypatch.setattr(check_local, "uncommitted", lambda root: [" M a.py"])
    assert check_local.main(["--only", "ruff", "lines", "gitleaks", "--logs", str(tmp_path / "1")]) == 0
    out = capsys.readouterr().out
    assert "1 uncommitted change(s), which lines, gitleaks did not see: they read the branch's commits" in out
    assert "--only lines gitleaks" in out
    assert check_local.main(["--only", "lines", "--logs", str(tmp_path / "2")]) == 0
    assert "which lines did not see: it reads" in capsys.readouterr().out


def test_a_failed_suite_names_its_failed_tests_in_the_summary(tmp_path, monkeypatch, capsys):
    """With -rs pytest's short summary lists skips only, so the summary reads the names off the log's FAILURES and ERRORS
    sections: a failed run is named without opening its log."""
    suite = tmp_path / "suite" / "test_some.py"
    suite.parent.mkdir()
    suite.write_text("import pytest\n\n\n@pytest.fixture\ndef broken():\n    raise RuntimeError('no')\n\n\n"
                     "def test_passes():\n    assert True\n\n\ndef test_fails():\n    assert 1 == 2\n\n\n"
                     "def test_errors(broken):\n    pass\n\n\nclass TestGroup:\n    def test_fails_too(self):\n        assert False\n",
                     encoding="utf-8")
    # its rootdir the suite's own directory: run from the repository, pytest takes the repository's for rootdir, and a file
    # outside it on another drive has every directory above it listed, %TEMP% among them, where a tmp* directory that
    # another process removes meanwhile stops the collection (FileNotFoundError)
    monkeypatch.setattr(check_local, "CHECKS", {"pytest": lambda a: ([sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider",
                                                                     "--rootdir", str(suite.parent), str(suite)], {}, None)})
    monkeypatch.setattr(check_local, "uncommitted", lambda root: [])
    assert check_local.main(["--only", "pytest", "--logs", str(tmp_path / "logs")]) == 1
    out = capsys.readouterr().out
    assert "FAIL pytest   2 failed, 1 passed, 1 error" in out
    assert "  failed tests: test_fails, TestGroup.test_fails_too; errors: ERROR at setup of test_errors" in out


def test_only_the_headers_of_the_failures_and_errors_sections_name_tests():
    """A traceback through several frames separates them with `_ _ _` lines, and -rP adds a PASSES section with headers of
    its own: neither names a failed test."""
    log = ("=== PASSES ===\n____ test_passes ____\n=== FAILURES ===\n____ test_deep ____\n    def test_deep():\n"
           "_ _ _ _ _ _ _ _\n    def helper():\n=== ERRORS ===\n____ ERROR collecting tests/test_x.py ____\n"
           "=== short test summary info ===\n")
    assert check_local.failed_tests(log) == (["test_deep"], ["ERROR collecting tests/test_x.py"])
    assert check_local.failed_tests("....\n4 passed in 0.1s\n") == ([], [])


@pytest.mark.parametrize("inherited", [None, "/elsewhere/src"])
def test_a_check_imports_the_mara_of_the_checkout_it_runs_in(tmp_path, monkeypatch, inherited):
    """The dev environment's `mara` is an editable install of one checkout. From a git worktree the child of a check would read
    that checkout's code, so the worktree's own src/ comes first on its PYTHONPATH, what was there after it."""
    if inherited is None:
        monkeypatch.delenv("PYTHONPATH", raising=False)
    else:
        monkeypatch.setenv("PYTHONPATH", inherited)
    monkeypatch.setattr(check_local, "CHECKS", {
        "path": lambda a: ([sys.executable, "-c", "import os; print(os.environ['PYTHONPATH'])"], {}, None),
    })
    assert check_local.main(["--only", "path", "--logs", str(tmp_path)]) == 0
    seen = (tmp_path / "path.log").read_text(encoding="utf-8").splitlines()[-1]
    src = str(check_local.ROOT / "src")
    assert seen == (src if inherited is None else src + os.pathsep + inherited)


def test_help_states_the_worktree_check_count_accurately(capsys):
    with pytest.raises(SystemExit) as exc:
        check_local.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert len(check_local.WORKTREE_CHECKS) == 7
    assert "worktree: the seven of the working tree" in out and "worktree: the six" not in out


def test_the_working_tree_gitleaks_scans_what_it_adds_over_the_merge_base_with_base():
    argv, env, first = check_local.CHECKS["gitleaks-worktree"](SimpleNamespace(base="origin/main", logs=Path("logs")))
    assert argv[1:] == [str(check_local.ROOT / "scripts" / "gitleaks_ci.py"), "--worktree", "--base", "origin/main",
                        "--source", str(check_local.ROOT)]
    assert env == {} and first is None
    assert "gitleaks" in check_local.COMMIT_CHECKS and "gitleaks" in check_local.DEFAULT_CHECKS, "the commit scan stays"


def test_a_pin_the_environment_holds_at_another_version_or_not_at_all_is_drift(tmp_path):
    """What the environment holds beyond the lock (the editable mara, the build tools) is not drift."""
    lock = tmp_path / "dev.txt"
    lock.write_text("# a hash-locked closure\n"
                    f"anthropic==1.11.0 \\\n    --hash=sha256:{'a' * 64}\n"
                    f"Boto3==1.43.108 \\\n    --hash=sha256:{'b' * 64}\n"
                    f"pyyaml==6.0.3 \\\n    --hash=sha256:{'c' * 64}\n", encoding="utf-8")
    held = {"anthropic": "1.10.0", "pyyaml": "6.0.3", "mara": "0.21.14", "setuptools": "80.0.0"}
    assert check_local.lock_drift(lock, held) == ["anthropic 1.10.0 (lock 1.11.0)", "boto3 not installed (lock 1.43.108)"]
    assert check_local.lock_drift(lock, {**held, "anthropic": "1.11.0", "boto3": "1.43.108"}) == []


def test_the_lock_an_environment_is_held_to_is_the_dev_requirements_of_its_python():
    """CPython 3.11, 3.12 and 3.13 each have their dev requirements, the file resolved on it (its header says on which);
    a Python with none is held to nothing."""
    from packaging.utils import canonicalize_name

    assert sorted(check_local.DEV_REQUIREMENTS.values()) == sorted(p.relative_to(ROOT).as_posix()
                                                            for p in (ROOT / "tools").glob("dev-requirements*.txt"))
    for version, lock in check_local.DEV_REQUIREMENTS.items():
        resolved_on = re.search(r"on CPython (\d+)\.(\d+)\.", (ROOT / lock).read_text(encoding="utf-8"))
        assert resolved_on and tuple(map(int, resolved_on.groups())) == version, lock
        pins = {}
        for line in (ROOT / lock).read_text(encoding="utf-8").splitlines():
            if "==" in line and not line.startswith("#"):
                name, _, rest = line.partition("==")
                pins[canonicalize_name(name)] = rest.split()[0]
        assert VENV_DRIFT(version, pins) == (lock, []), version
        older = {**pins, "anthropic": "0.1.0"}
        assert VENV_DRIFT(version, older) == (lock, [f"anthropic 0.1.0 (lock {pins['anthropic']})"]), version
    assert VENV_DRIFT((3, 14), {}) == (None, [])


def test_an_environment_that_drifted_from_its_lock_is_warned_of_with_how_to_reinstall_it(tmp_path, monkeypatch, capsys):
    """The suite and the lint run with the environment's packages: one at another version than CI's lock can pass here and
    fail there. A warning, not a failure."""
    monkeypatch.setattr(check_local, "CHECKS", {"ruff": lambda a: ([sys.executable, "-c", "print('ok')"], {}, None)})
    monkeypatch.setattr(check_local, "venv_drift", lambda: ("tools/dev-requirements-py312.txt",
                                                            ["anthropic 1.10.0 (lock 1.11.0)", "boto3 not installed (lock 1.43.108)"]))
    assert check_local.main(["--only", "ruff", "--logs", str(tmp_path / "1")]) == 0, "a warning, not a failure"
    out = capsys.readouterr().out
    assert (f"WARNING: {sys.prefix} differs from tools/dev-requirements-py312.txt in 2 package(s): anthropic 1.10.0 "
            "(lock 1.11.0), boto3 not installed (lock 1.43.108). Reinstall them: "
            f"{check_local.reinstall('tools/dev-requirements-py312.txt')}\n") in out
    monkeypatch.setattr(check_local, "venv_drift", lambda: ("tools/dev-requirements-py312.txt", []))
    assert check_local.main(["--only", "ruff", "--logs", str(tmp_path / "2")]) == 0
    assert "WARNING" not in capsys.readouterr().out


def test_the_reinstall_is_pips_where_the_environment_holds_pip_and_uvs_where_it_does_not():
    """README.md installs the dev requirements with pip; an environment uv built holds no pip, and uv installs into it.
    The file is named by its absolute path, so the command runs from any directory."""
    lock = ROOT / "tools/dev-requirements-py312.txt"
    assert check_local.reinstall("tools/dev-requirements-py312.txt", pip=True) == \
        f"{sys.executable} -m pip install --require-hashes --only-binary=:all: -r {lock}"
    assert check_local.reinstall("tools/dev-requirements-py312.txt", pip=False) == \
        f"uv pip install --python {sys.executable} --require-hashes --only-binary=:all: -r {lock}"


def _bootstrap_modules() -> set[str]:
    """The top-level modules the distributions tools/bootstrap-requirements.txt pins (read_lock) install, as this
    environment's metadata maps them (PyYAML installs yaml): the dev requirements hold each of them."""
    pinned = read_lock(ROOT / "tools" / "bootstrap-requirements.txt")
    return {module for module, dists in importlib.metadata.packages_distributions().items()
            if any(canonicalize_name(d) in pinned for d in dists)}


def _top_level_imports(tree: ast.Module) -> list[str]:
    """The first part of each module a module's top level imports: its statements, and those under a module-level
    `if`, `try` (`except*` too) or `with`, not those in a function or a class. A relative import (`from . import x`) is
    left out: a script of scripts/ is no package."""
    found, todo = [], list(tree.body)
    while todo:
        node = todo.pop(0)
        if isinstance(node, ast.Import):
            found += [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.append(node.module.split(".")[0])
        elif isinstance(node, (ast.If, ast.Try, ast.TryStar, ast.With)):
            todo += [*node.body, *getattr(node, "orelse", []), *getattr(node, "finalbody", []),
                     *(n for handler in getattr(node, "handlers", []) for n in handler.body)]
    return found


def _imports_beyond(path: Path, allowed: set[str], local: Path) -> list[str]:
    """Each module the module at `path` imports at its top level that is neither in the standard library nor in
    `allowed`, sorted, and, for one that is a module of the directory `local` (`<local>/<name>.py`), those it and the
    modules of `local` it imports import at their top level in turn, as `<module> (through <name>)`, `<name>` the first
    module of `local` on the way."""
    beyond, seen, todo = set(), {path.stem}, [(path, None)]
    while todo:
        module, through = todo.pop(0)
        for name in _top_level_imports(ast.parse(module.read_text(encoding="utf-8"))):
            if (local / f"{name}.py").is_file():
                if name not in seen:
                    seen.add(name)
                    todo.append((local / f"{name}.py", through or name))
            elif name not in sys.stdlib_module_names and name not in allowed:
                beyond.add(name if through is None else f"{name} (through {through})")
    return sorted(beyond)


def test_check_local_imports_at_its_top_only_what_the_osv_watch_job_installs():
    """scripts/osv_watch.py imports check_local in .github/workflows/osv-watch.yml's job, which installs
    tools/bootstrap-requirements.txt alone and runs on a schedule, not on a pull request: a top-level import of
    anything else (packaging, or a module of scripts/ that imports it) would pass a pull request's CI and fail that job.
    A function imports it where it is used instead, as venv_drift imports packaging."""
    assert _imports_beyond(ROOT / "scripts" / "check_local.py", _bootstrap_modules(), ROOT / "scripts") == []


def test_an_import_beyond_the_standard_library_and_the_allowed_is_named_through_local_modules_and_one_in_a_function_is_not(
        tmp_path):
    """A module of the local directory imported at the top is read in turn; an import inside a function or a class is
    not at the top, and one under a module-level `if`, `try` (`except*` too) or `with` is."""
    (tmp_path / "a.py").write_text("from __future__ import annotations\nimport os\nimport yaml\nfrom packaging.utils import x\n"
                                   "import b\nif os.name:\n    import tomlkit\ntry:\n    import regex\nexcept ImportError:\n"
                                   "    pass\nwith open(os.devnull):\n    import ujson\ntry:\n    import cbor2\nexcept* ImportError:\n"
                                   "    pass\n\n\ndef f():\n    import requests\n\n\nclass C:\n"
                                   "    import httpx\n",
                                   encoding="utf-8")
    (tmp_path / "b.py").write_text("import json\nimport attrs\nimport a\n", encoding="utf-8")
    assert _imports_beyond(tmp_path / "a.py", {"yaml"}, tmp_path) == [
        "attrs (through b)", "cbor2", "packaging", "regex", "tomlkit", "ujson"]


def test_the_bootstrap_closure_s_pyyaml_is_read_as_the_module_it_installs():
    """tools/bootstrap-requirements.txt pins the distribution PyYAML, which installs the module yaml."""
    assert "yaml" in _bootstrap_modules()


def test_a_change_of_a_script_product_code_or_a_workflow_with_no_changelog_row_is_unversioned(tmp_path):
    """A script is a .py file directly under scripts/, product code anything under src/, a workflow anything under
    .github/workflows/ (the rest of .github/ is not); the change is what mutate.changed_paths reads (commits since the
    merge base, the working tree and untracked files). A row of docs/CHANGELOG.md (`| <date> | <version> | ...`) of a
    version the merge base's has not versions it; a row whose text the change rewrites, its version left as it was, does
    not."""
    repo = tmp_path / "repo"
    for d in ("scripts/sub", "src/m", "tests", "docs", ".github/workflows"):
        (repo / d).mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    changelog = "| 日期 | 版本 |\n|---|---|\n| 2026-12-05 | v0.1.0 |\n"
    (repo / "docs" / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    for f in ("scripts/a.py", "scripts/sub/z.py", "src/m/x.py", "tests/test_t.py", "README.md", ".github/workflows/w.yml",
              ".github/CODEOWNERS"):
        (repo / f).write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "switch", "-q", "-c", "work")
    for f in ("tests/test_t.py", "README.md", "scripts/sub/z.py", ".github/CODEOWNERS"):
        (repo / f).write_text("x = 2\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "tests and docs")
    assert UNVERSIONED("main", repo) == [], "a test, a document, a file below scripts/ deeper than one level, .github/"
    (repo / ".github" / "workflows" / "w.yml").write_text("x: 2\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "a workflow alone")
    assert UNVERSIONED("main", repo) == [".github/workflows/w.yml"], "a workflow, committed"
    (repo / "scripts" / "a.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "src" / "m" / "y.py").write_text("y = 1\n", encoding="utf-8")
    listed = [".github/workflows/w.yml", "scripts/a.py", "src/m/y.py"]
    assert UNVERSIONED("main", repo) == listed, "uncommitted, and untracked"
    (repo / "docs" / "CHANGELOG.md").write_text(changelog.replace("版本", "版號"), encoding="utf-8")
    assert UNVERSIONED("main", repo) == listed, "a line of the CHANGELOG that is no row"
    (repo / "docs" / "CHANGELOG.md").write_text(changelog.replace("2026-12-05 | v0.1.0 |", "2026-12-04 | v0.1.0 |"),
                                               encoding="utf-8")
    assert UNVERSIONED("main", repo) == listed, "an old row rewritten keeps its version"
    (repo / "docs" / "CHANGELOG.md").write_text(changelog.replace("|---|---|\n", "|---|---|\n| 2026-12-06 | v0.1.1 |\n"),
                                               encoding="utf-8")
    assert UNVERSIONED("main", repo) == []
    with pytest.raises(ValueError, match="merge-base"):
        UNVERSIONED("no-such-branch", repo)


def test_a_change_of_a_closure_s_lock_file_or_a_dated_exception_file_with_no_changelog_row_is_unversioned(tmp_path):
    """A locked tool closure's lock file is a *requirements*.txt directly under tools/, a dated exception file a
    tools/osv-*.toml or tools/trivyignore.yaml directly under it; which of their changes take a version is
    docs/CHANGELOG.md's 版本規則. A closure's .in is neither, nor are tools/versions.lock and tools/osv-db.yaml."""
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "tools" / "sub").mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    changelog = "| 日期 | 版本 |\n|---|---|\n| 2026-12-05 | v0.1.0 |\n"
    (repo / "docs" / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    matched = ["tools/dev-requirements.txt", "tools/dev-requirements-py313.txt", "tools/build-requirements.txt",
               "tools/osv-model-eval.toml", "tools/osv-scanner.toml", "tools/trivyignore.yaml"]
    unmatched = ["tools/model-eval-requirements.in", "tools/versions.lock", "tools/osv-db.yaml",
                 "tools/sub/dev-requirements.txt", "tools/sub/osv-x.toml"]
    for f in matched + unmatched:
        (repo / f).write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "switch", "-q", "-c", "work")
    for f in matched + unmatched:
        (repo / f).write_text("x = 2\n", encoding="utf-8")
        assert UNVERSIONED("main", repo) == ([f] if f in matched else []), f
        _git(repo, "checkout", "-q", "--", f)
    (repo / "tools" / "osv-model-eval.toml").write_text("x = 2\n", encoding="utf-8")
    (repo / "docs" / "CHANGELOG.md").write_text(changelog.replace("|---|---|\n", "|---|---|\n| 2026-12-06 | v0.1.1 |\n"),
                                               encoding="utf-8")
    assert UNVERSIONED("main", repo) == [], "a new row versions it"


def test_a_change_with_no_changelog_row_is_warned_of_and_one_git_cannot_read_too(tmp_path, monkeypatch, capsys):
    """Whether such a change takes a version is docs/CHANGELOG.md's 版本規則 (a pure refactor takes none), which check_local
    does not apply: it warns, and the exit code does not change."""
    monkeypatch.setattr(check_local, "CHECKS", {"ruff": lambda a: ([sys.executable, "-c", "print('ok')"], {}, None)})
    monkeypatch.setattr(check_local, "unversioned", lambda base, root: ["scripts/a.py", "src/m/y.py"])
    assert check_local.main(["--only", "ruff", "--base", "main", "--logs", str(tmp_path / "1")]) == 0, "a warning, not a failure"
    out = capsys.readouterr().out
    assert ("WARNING: the change since main changes scripts/a.py, src/m/y.py and adds no row to docs/CHANGELOG.md: it "
            "may take a version (docs/CHANGELOG.md, 版本規則)") in out

    def fails(base, root):
        raise ValueError("git merge-base main HEAD: fatal: Not a valid object name main")

    monkeypatch.setattr(check_local, "unversioned", fails)
    assert check_local.main(["--only", "ruff", "--base", "main", "--logs", str(tmp_path / "2")]) == 0
    assert ("WARNING: whether the change since main takes a version is not known: git merge-base main HEAD: fatal: Not a "
            "valid object name main") in capsys.readouterr().out
    monkeypatch.setattr(check_local, "unversioned", lambda base, root: [])
    assert check_local.main(["--only", "ruff", "--logs", str(tmp_path / "3")]) == 0
    assert "WARNING" not in capsys.readouterr().out


WORKTREE_TEST_FILES = ["tests/test_mutation_lists.py", "tests/test_seams.py", "tests/test_subprocess_encoding.py",
                       "tests/test_report_scripts.py"]


def test_the_worktree_tests_run_again_under_cpython_3_11_in_its_own_environment(tmp_path, monkeypatch):
    """CI's 3.11 job parses as 3.11 does (an f-string reusing its quotes, which 3.12 takes): pytest-worktree-311 runs
    the test files of pytest-worktree with the interpreter of .venv-py311, built from the 3.11 interpreter found."""
    monkeypatch.setattr(check_local, "py311_python", lambda python311: Path("/v/bin/python") if python311 == "/py311" else None)
    a = argparse.Namespace(python311="/py311", logs=tmp_path)
    argv, env, first = check_local.CHECKS["pytest-worktree-311"](a)
    assert argv == ["/v/bin/python", "-m", "pytest", "-q", *WORKTREE_TEST_FILES]
    assert (env, first) == ({}, check_local._clear_bytecode)


def test_the_worktree_tests_include_the_rule_that_a_child_process_is_read_as_utf8(tmp_path):
    """tests/test_subprocess_encoding.py reads the source files, and runs one child process per case, in under a second:
    pytest-worktree runs it beside the mutation lists and the SEAMS pointers, so a call that reads a child process as
    text without UTF-8 shows before the first commit, not at the whole suite after it."""
    argv, env, first = check_local.CHECKS["pytest-worktree"](argparse.Namespace(logs=tmp_path))
    assert argv == [sys.executable, "-m", "pytest", "-q", *WORKTREE_TEST_FILES]
    assert (env, first) == ({}, check_local._clear_bytecode)


def test_the_worktree_tests_include_the_report_built_from_its_parts_and_its_citations(tmp_path):
    """tests/test_report_scripts.py holds the single-file report and its HTML edition to what the parts build, and runs
    scripts/check_citations.py, in under a second (#748): pytest-worktree runs it, so a part changed without a rebuild,
    or a citation it refuses, shows before the review, not at the whole suite or the version commit."""
    argv, _, _ = check_local.CHECKS["pytest-worktree"](argparse.Namespace(logs=tmp_path))
    assert "tests/test_report_scripts.py" in argv


def test_a_check_whose_interpreter_is_not_here_is_skipped_with_why_and_fails_nothing(tmp_path, monkeypatch, capsys):
    """No CPython 3.11 found: pytest-worktree-311 is a `skip` line naming how to give one, and the run exits 0."""
    monkeypatch.setattr(check_local, "find_python311", lambda: None)
    monkeypatch.setattr(check_local, "CHECKS", {"pytest-worktree-311": check_local.CHECKS["pytest-worktree-311"]})
    assert check_local.main(["--only", "pytest-worktree-311", "--logs", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert ("skip pytest-worktree-311 no CPython 3.11: give --python311, or put python3.11 on PATH (`uv python find 3.11` "
            "prints one uv manages)") in out
    assert "failed:" not in out


@POSIX_ONLY
def test_cpython_3_11_is_the_one_on_path_or_else_the_one_uv_finds(monkeypatch):
    """uv is asked with HOME the account's home directory, as check_local runs with HOME empty and uv keeps the Pythons it
    manages under the real one."""
    import pwd

    calls, homes = [], []
    monkeypatch.setenv("HOME", "/empty-home")

    def run(argv, **kw):
        calls.append(argv)
        homes.append(kw["env"]["HOME"])
        return subprocess.CompletedProcess(argv, 0, stdout="/uv/python3.11\n", stderr="")

    monkeypatch.setattr(check_local.subprocess, "run", run)
    monkeypatch.setattr(check_local.shutil, "which", lambda name: {"python3.11": "/usr/bin/python3.11", "uv": "/bin/uv"}.get(name))
    assert check_local.find_python311() == "/usr/bin/python3.11" and calls == []
    monkeypatch.setattr(check_local.shutil, "which", lambda name: {"uv": "/bin/uv"}.get(name))
    assert check_local.find_python311() == "/uv/python3.11" and calls == [["/bin/uv", "python", "find", "3.11"]]
    assert homes == [pwd.getpwuid(os.getuid()).pw_dir]
    monkeypatch.setattr(check_local.shutil, "which", lambda name: None)
    assert check_local.find_python311() is None, "neither on PATH nor uv"


def test_the_3_11_environment_is_built_from_the_dev_closure_and_again_only_when_it_changes(tmp_path, monkeypatch):
    """Like .venv-typecheck: a venv of the interpreter given, the hash-pinned dev closure installed, a stamp of its
    hash; the stamp matching, the interpreter is reused."""
    reqs = tmp_path / "dev.txt"
    reqs.write_text("pyyaml==6.0.3\n", encoding="utf-8")
    venv = tmp_path / "v"
    made, installed = [], []

    def run(argv, **kw):
        made.append(argv)
        (venv / "bin").mkdir(parents=True)
        (venv / "bin" / "python").write_text("", encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(check_local, "PY311_VENV", venv)
    monkeypatch.setattr(check_local, "PY311_REQUIREMENTS", str(reqs))
    monkeypatch.setattr(check_local.subprocess, "run", run)
    monkeypatch.setattr(check_local, "_pip", lambda python, *args: installed.append(args))
    assert check_local.py311_python("/py311") == venv / "bin" / "python"
    assert made == [["/py311", "-m", "venv", str(venv)]]
    assert installed == [("--require-hashes", "--only-binary=:all:", "-r", str(reqs))]
    assert check_local.py311_python("/py311") == venv / "bin" / "python" and len(made) == 1, "the stamp matches: reused"
    reqs.write_text("pyyaml==6.0.4\n", encoding="utf-8")
    assert check_local.py311_python("/py311") == venv / "bin" / "python" and len(made) == 2, "the closure changed: rebuilt"


def test_checkout_excludes_another_run_with_unrelated_log_paths(tmp_path, monkeypatch):
    first, second = tmp_path / "one" / "run", tmp_path / "two" / "run"
    monkeypatch.setattr(check_local, "ROOT", tmp_path)
    results = []

    def run(args):
        if args.logs == first:
            results.append(check_local.main(["--logs", str(second)]))
        return 0

    monkeypatch.setattr(check_local, "_run", run)
    assert check_local.main(["--logs", str(first)]) == 0
    assert results == [2] and not second.exists()
    assert check_local.main(["--logs", str(second)]) == 0
