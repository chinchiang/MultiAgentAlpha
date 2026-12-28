"""scripts/hooks/pre-commit: a commit runs scripts/check_local.py --only worktree, with the HOME AGENTS.md gives the
checks, and is refused when it fails (#765). Each test commits in a throwaway repository under an empty git config,
whose hooks are this checkout's (core.hooksPath), and whose .venv/bin/python stands in for the checks: it records the
HOME, the working directory, MARA_TOOLS_DIR, GIT_DIR and the arguments it is given, and exits as the test says. Not pure: it writes the
repository under tmp_path and runs git, and the hook, in it."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / "scripts" / "hooks"

pytestmark = pytest.mark.skipif(os.name != "posix" or shutil.which("sh") is None, reason="the hook is a POSIX shell script")

STAND_IN = """#!/bin/sh
printf '%s\\n' "$HOME" "$(pwd -P)" "${MARA_TOOLS_DIR-}" "${GIT_DIR-}" "$*" > "$(dirname "$0")/../../said.txt"
exit "$(cat "$(dirname "$0")/../../exit.txt")"
"""
# no MARA_TOOLS_DIR, which the tests inherit when a linked worktree's commit runs them under the hook, so that the one
# the hook hands a linked worktree's checks is read alone
ENV = {**{k: v for k, v in os.environ.items() if k != "MARA_TOOLS_DIR"}, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def _git(cwd: Path, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *argv], cwd=cwd, env=ENV, capture_output=True, text=True)


def _repo(tmp_path: Path, checks_exit: int) -> Path:
    """A repository whose .venv/bin/python is the stand-in, exiting `checks_exit`, with one commit and a change staged."""
    root = tmp_path / "repo"
    (root / ".venv" / "bin").mkdir(parents=True)
    python = root / ".venv" / "bin" / "python"
    python.write_text(STAND_IN, encoding="utf-8")
    python.chmod(0o755)
    (root / "exit.txt").write_text("0\n", encoding="utf-8")
    (root / ".gitignore").write_text(".venv/\nexit.txt\nsaid.txt\n", encoding="utf-8")
    for argv in (["init", "-q"], ["add", ".gitignore"], ["commit", "-q", "-m", "first"], ["config", "core.hooksPath", str(HOOKS)]):
        assert _git(root, *argv).returncode == 0
    (root / "exit.txt").write_text(f"{checks_exit}\n", encoding="utf-8")
    (root / "file.txt").write_text("a change\n", encoding="utf-8")
    assert _git(root, "add", "file.txt").returncode == 0
    return root


def _said(root: Path) -> list[str]:
    return (root / "said.txt").read_text(encoding="utf-8").splitlines()


def _commits(cwd: Path) -> int:
    return int(_git(cwd, "rev-list", "--count", "HEAD").stdout.strip() or 0)


def test_a_commit_runs_the_worktree_checks_with_the_checks_home(tmp_path):
    """The hook runs the repository's own interpreter on scripts/check_local.py --only worktree, with HOME at the root's
    scratch/empty-home (AGENTS.md: CI has no ~/.mara)."""
    root = _repo(tmp_path, 0)
    assert _git(root, "commit", "-q", "-m", "a commit").returncode == 0
    home, _, tools, _, said = _said(root)
    assert home == str(root / "scratch" / "empty-home")
    assert tools == "", "the main checkout's commit sets no tool directory"
    assert said == "scripts/check_local.py --only worktree"


def test_a_commit_whose_checks_fail_is_refused_and_one_whose_checks_pass_is_made(tmp_path):
    root = _repo(tmp_path, 1)
    refused = _git(root, "commit", "-q", "-m", "a commit")
    assert refused.returncode != 0
    assert _commits(root) == 1, "the refused commit was made"
    (root / "exit.txt").write_text("0\n", encoding="utf-8")
    assert _git(root, "commit", "-q", "-m", "a commit").returncode == 0 and _commits(root) == 2


def test_a_commit_in_a_linked_worktree_runs_the_main_checkouts_interpreter_on_the_worktree(tmp_path):
    """A linked worktree has no .venv, scratch/ or .mara-tools: the hook takes the interpreter, scratch/empty-home and
    the tool directory from the main checkout, and runs the checks in the worktree, on its own working tree."""
    root = _repo(tmp_path, 0)
    tree = tmp_path / "tree"
    assert _git(root, "worktree", "add", "-q", "--detach", str(tree)).returncode == 0
    (tree / "other.txt").write_text("a change in the worktree\n", encoding="utf-8")
    assert _git(tree, "add", "other.txt").returncode == 0
    assert _git(tree, "commit", "-q", "-m", "in the worktree").returncode == 0
    home, cwd, tools, git_dir, said = _said(root)
    assert home == str(root / "scratch" / "empty-home")
    assert cwd == str(tree.resolve())
    assert tools == str(root / ".mara-tools")
    assert git_dir == "", "the checks' git commands would read the worktree's repository through git's GIT_DIR"
    assert said == "scripts/check_local.py --only worktree"


def test_the_hook_is_executable():
    hook = HOOKS / "pre-commit"
    assert hook.is_file() and os.access(hook, os.X_OK)
