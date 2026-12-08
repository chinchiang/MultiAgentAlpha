"""The working tree of a git repository as a test session found it, and the paths of it the session's tests changed.

A snapshot is each path git status lists in the repository, with the options scripts/mutate.py's git_status gives it
(ignored paths left out), relative to the repository's top level, with the SHA-256 of the file there, or ABSENT where
there is none. A path git status does not list is as committed, so a session that changed nothing of the tree takes the
same snapshot at its end as at its start, whatever was uncommitted when it began. Unlike a **Left path** (`GLOSSARY.md`),
which is a path listed after a run and not before, a path whose file changed while it stayed listed differs too.

It is a pytest plugin too (tests/conftest.py loads it): at the start of a session it takes the snapshot of the
repository holding the session's root directory, and at its end it fails the session, naming each path, when the
snapshot it takes then differs. Outside a git repository, or when git fails at the start or at the end, it says once
that the tree is not checked and fails nothing.

Not pure: it runs git in the repository it is given, reads the files git status lists, and, as a plugin, sets the
session's exit status and writes to the terminal.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

ABSENT = "absent"  # a path git status lists where no file is (one deleted)


def snapshot(root: Path) -> dict[str, str] | None:
    """Each path git status lists in the repository holding `root`, relative to the repository's top level, with the
    SHA-256 of its file or ABSENT; None when `root` is in no git repository or git fails."""
    cp = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True)
    if cp.returncode != 0:
        return None
    top = Path(cp.stdout.decode("utf-8", "replace").strip())
    cp = subprocess.run(["git", "-C", str(top), "status", "--porcelain", "--untracked-files=all", "--no-renames", "-z"],
                        capture_output=True)
    if cp.returncode != 0:
        return None
    found = {}
    for entry in cp.stdout.decode("utf-8", "replace").split("\0"):
        if entry:
            path = entry[3:]
            file = top / path
            found[path] = hashlib.sha256(file.read_bytes()).hexdigest() if file.is_file() else ABSENT
    return found


def differing_paths(before: dict[str, str], after: dict[str, str]) -> list[str]:
    """The paths whose state differs between two snapshots, sorted: listed in one and not the other, or listed in both
    with another hash (a file changed, deleted, or put back)."""
    return sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))


_AT_START = pytest.StashKey[dict[str, str] | None]()


def pytest_sessionstart(session: pytest.Session) -> None:
    session.config.stash[_AT_START] = snapshot(session.config.rootpath)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    before = session.config.stash.get(_AT_START, None)
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if before is None:
        if reporter:
            reporter.write_line("repo_state: not a git repository, or git failed: the working tree is not checked")
        return
    after = snapshot(session.config.rootpath)
    if after is None:
        if reporter:
            reporter.write_line("repo_state: git failed at the end of the session: the working tree is not checked")
        return
    paths = differing_paths(before, after)
    if paths:
        if reporter:
            reporter.write_line("repo_state: the tests changed the repository's working tree; write under tmp_path instead:",
                                red=True)
            for path in paths:
                reporter.write_line(f"  {path}", red=True)
        if session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
