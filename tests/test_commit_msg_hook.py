"""scripts/hooks/commit-msg: a commit whose message does not give the Tests: / Mutations: lines scripts/commit_counts.py
asks of it, counted on what the commit stages over the parent it will have, is refused (#816). Each test commits in a
throwaway repository under an empty git config, whose core.hooksPath holds this checkout's commit-msg alone (its
pre-commit runs checks the repository does not have), with copies of the scripts the hook runs and a .venv/bin/python
that is this interpreter. Not pure: it writes the repository under tmp_path and runs git, and the hook, in it."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / "scripts" / "hooks"
SCRIPTS = ("commit_counts.py", "change_counts.py", "change_lines.py")

pytestmark = pytest.mark.skipif(os.name != "posix" or shutil.which("sh") is None, reason="the hook is a POSIX shell script")

ENV = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_GLOBAL": os.devnull,
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@example.invalid"}
TEST_X = "def test_kept():\n    pass\n"
TEST_ADDED = TEST_X + "\n\ndef test_added():\n    pass\n"
ONE_ADDED = "Tests: 1 added, 0 changed, 0 removed\nMutations: 0 added, 0 changed, 0 removed\n"


def _git(cwd: Path, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *argv], cwd=cwd, env=ENV, capture_output=True, text=True)


def _repo(tmp_path: Path) -> Path:
    """A repository holding the hook's scripts, a test file and a mutation list, with the hooks installed after its
    first commit."""
    root = tmp_path / "repo"
    (root / ".venv" / "bin").mkdir(parents=True)
    python = root / ".venv" / "bin" / "python"  # a link would leave the venv, whose pyvenv.cfg sits beside the real one
    python.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n", encoding="utf-8")
    python.chmod(0o755)
    (root / "scripts").mkdir()
    for name in SCRIPTS:
        shutil.copy(ROOT / "scripts" / name, root / "scripts" / name)
    (root / "tests" / "mutations").mkdir(parents=True)
    (root / "tests" / "test_x.py").write_text(TEST_X, encoding="utf-8")
    (root / "tests" / "mutations" / "a.yaml").write_text("mutations:\n  - {name: one, old: a, new: b}\n", encoding="utf-8")
    (root / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    if (HOOKS / "commit-msg").is_file():
        shutil.copy(HOOKS / "commit-msg", hooks / "commit-msg")
    for argv in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "first"],
                 ["config", "core.hooksPath", str(hooks)]):
        assert _git(root, *argv).returncode == 0, argv
    return root


def _commits(root: Path) -> int:
    return int(_git(root, "rev-list", "--count", "HEAD").stdout.strip())


def _commit(root: Path, message: str, *argv: str) -> subprocess.CompletedProcess:
    return _git(root, "commit", "-q", *argv, "-m", message)


def test_a_commit_that_adds_a_test_and_gives_no_tests_line_is_refused_naming_it(tmp_path):
    root = _repo(tmp_path)
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    _git(root, "add", "-A")
    refused = _commit(root, "add a test")
    assert refused.returncode != 0 and _commits(root) == 1, "the commit was made"
    assert 'the message has no "Tests: 1 added, 0 changed, 0 removed" line' in refused.stderr + refused.stdout


def test_a_commit_that_gives_the_right_lines_is_made(tmp_path):
    root = _repo(tmp_path)
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    _git(root, "add", "-A")
    made = _commit(root, "add a test\n\n" + ONE_ADDED)
    assert made.returncode == 0, made.stderr
    assert _commits(root) == 2


def test_a_commit_that_touches_neither_is_made_without_lines_and_refused_with_one(tmp_path):
    root = _repo(tmp_path)
    (root / "README.md").write_text("x\n", encoding="utf-8")
    _git(root, "add", "-A")
    refused = _commit(root, "a readme\n\nTests: 0 added, 0 changed, 0 removed\n")
    assert refused.returncode != 0 and _commits(root) == 1, "a commit touching neither was made with a Tests: line"
    assert "the commit touches no test file or mutation list" in refused.stderr + refused.stdout
    assert _commit(root, "a readme").returncode == 0 and _commits(root) == 2


def test_only_what_the_commit_stages_is_counted(tmp_path):
    """A test added in the working tree but not staged is not the commit's: its message gives no line for it."""
    root = _repo(tmp_path)
    (root / "README.md").write_text("x\n", encoding="utf-8")
    _git(root, "add", "README.md")
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    made = _commit(root, "a readme")
    assert made.returncode == 0, made.stderr
    assert _commits(root) == 2


def test_a_commit_of_all_its_changes_counts_what_it_takes_from_the_working_tree(tmp_path):
    """`git commit -a` stages into an index of its own (GIT_INDEX_FILE), which the hook counts."""
    root = _repo(tmp_path)
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    refused = _commit(root, "add a test", "-a")
    assert refused.returncode != 0 and _commits(root) == 1, "the commit was made"
    assert _commit(root, "add a test\n\n" + ONE_ADDED, "-a").returncode == 0


def test_an_amend_is_counted_against_the_parent_the_amended_commit_will_have(tmp_path):
    """The first commit adds a test with its lines; amended with a readme alone, the commit still adds that test over its
    parent, so its lines stand, and the message without them is refused."""
    root = _repo(tmp_path)
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    _git(root, "add", "-A")
    assert _commit(root, "add a test\n\n" + ONE_ADDED).returncode == 0
    (root / "README.md").write_text("x\n", encoding="utf-8")
    _git(root, "add", "-A")
    assert _commit(root, "add a test and a readme\n\n" + ONE_ADDED, "--amend").returncode == 0, "the amend was refused"
    refused = _commit(root, "add a test and a readme", "--amend")
    assert refused.returncode != 0, "an amend without the lines its commit takes was made"
    assert _commits(root) == 2


def test_a_commit_whose_message_names_the_amend_option_is_not_an_amend(tmp_path):
    """A -m message is one argument of git's: a message holding `--amend` makes the commit no amend, so it is counted
    over HEAD, where it touches neither."""
    root = _repo(tmp_path)
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    _git(root, "add", "-A")
    assert _commit(root, "add a test\n\n" + ONE_ADDED).returncode == 0
    (root / "README.md").write_text("x\n", encoding="utf-8")
    _git(root, "add", "-A")
    made = _commit(root, "say when git commit --amend runs the hook")
    assert made.returncode == 0, made.stderr
    assert _commits(root) == 3


def test_an_amend_given_by_a_prefix_git_takes_is_one(tmp_path):
    root = _repo(tmp_path)
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    _git(root, "add", "-A")
    assert _commit(root, "add a test\n\n" + ONE_ADDED).returncode == 0
    refused = _commit(root, "add a test", "--amen")
    assert refused.returncode != 0, "an amend by --amen was counted over HEAD"


def test_an_amend_of_a_merge_commit_is_not_checked(tmp_path):
    root = _repo(tmp_path)
    _git(root, "switch", "-qc", "side")
    (root / "tests" / "test_x.py").write_text(TEST_ADDED, encoding="utf-8")
    _git(root, "add", "-A")
    assert _commit(root, "add a test\n\n" + ONE_ADDED).returncode == 0
    _git(root, "switch", "-q", "main")
    assert _git(root, "merge", "-q", "--no-ff", "-m", "merge side", "side").returncode == 0
    made = _commit(root, "merge side, amended", "--amend")
    assert made.returncode == 0, made.stderr
