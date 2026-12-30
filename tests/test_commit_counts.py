"""scripts/commit_counts.py: each commit of a branch that touches a test file or a mutation list gives, in its message,
the counts scripts/change_counts.py gives for it, as two lines of their own; a commit that touches neither gives none."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import commit_counts  # noqa: E402

TEST_X = "def test_kept():\n    pass\n"
NONE_TOUCHED = "the commit touches no test file or mutation list"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True,
                          capture_output=True, encoding="utf-8").stdout


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", message)
    return _git(repo, "rev-parse", "--short=7", "HEAD").strip()


def _repo(tmp_path: Path) -> Path:
    """A repository whose main holds a test file and a mutation list, and a branch `change` checked out on it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"tests/test_x.py": TEST_X, "tests/mutations/a.yaml": "mutations:\n  - {name: one, old: a, new: b}\n",
                   "README.md": "x\n"}, "base")
    _git(repo, "switch", "-qc", "change")
    return repo


def _run(repo: Path, capsys) -> tuple[int, list[str]]:
    code = commit_counts.main(["--base", "main", "--repo", str(repo)])
    return code, capsys.readouterr().out.splitlines()


ADDED_ONE = TEST_X + "\n\ndef test_new():\n    pass\n"


def test_a_commit_that_gives_its_counts_and_one_that_touches_neither_pass(tmp_path, capsys):
    repo = _repo(tmp_path)
    _commit(repo, {"tests/test_x.py": ADDED_ONE},
            "Add a test\n\nTests: 1 added, 0 changed, 0 removed\nMutations: 0 added, 0 changed, 0 removed\n"
            "The test is new.\n")
    _commit(repo, {"README.md": "y\n"}, "A document only\n\nNo count: it touches no test.\n")
    code, out = _run(repo, capsys)
    assert code == 0, out
    assert out == ["2 commits: each gives the counts scripts/change_counts.py gives, or none where it touches no test "
                   "file or mutation list"]


def test_a_count_the_message_gives_wrong_fails_naming_the_commit_its_line_and_the_line_to_write(tmp_path, capsys):
    repo = _repo(tmp_path)
    sha = _commit(repo, {"tests/test_x.py": ADDED_ONE},
                  "Add a test\n\nTests: 0 added, 1 changed, 0 removed\nMutations: 0 added, 0 changed, 0 removed\n")
    code, out = _run(repo, capsys)
    assert code == 1
    assert out == [f'{sha}: the message says "Tests: 0 added, 1 changed, 0 removed", not "Tests: 1 added, 0 changed, 0 '
                   f'removed"',
                   "1 of 1 commits: the counts its message gives are not those scripts/change_counts.py gives"]


def test_a_rename_is_an_added_and_a_removed_test_and_a_mutation_list_is_counted_too(tmp_path, capsys):
    repo = _repo(tmp_path)
    _commit(repo, {"tests/test_x.py": "def test_renamed():\n    pass\n",
                   "tests/mutations/a.yaml": "mutations:\n  - {name: one, old: a, new: c}\n  - {name: two, old: d, new: e}\n"},
            "Rename a test\n\nTests: 1 added, 0 changed, 1 removed\nMutations: 1 added, 1 changed, 0 removed\n")
    code, out = _run(repo, capsys)
    assert code == 0, out


def test_a_commit_that_touches_a_test_file_and_gives_no_count_fails_for_each_line_it_lacks(tmp_path, capsys):
    repo = _repo(tmp_path)
    sha = _commit(repo, {"tests/test_x.py": ADDED_ONE}, "Add a test\n\nTests: one added (prose, not the line)\n")
    code, out = _run(repo, capsys)
    assert code == 1
    assert out[0] == (f'{sha}: the message says "Tests: one added (prose, not the line)", not "Tests: 1 added, 0 changed, '
                      f'0 removed"; the message has no "Mutations: 0 added, 0 changed, 0 removed" line')


def test_a_helper_edit_counts_nothing_yet_touches_the_test_file_so_its_zero_lines_are_given(tmp_path, capsys):
    repo = _repo(tmp_path)
    sha = _commit(repo, {"tests/test_x.py": "X = 1\n\n\n" + TEST_X}, "A helper\n")
    code, out = _run(repo, capsys)
    assert code == 1
    assert out[0] == (f'{sha}: the message has no "Tests: 0 added, 0 changed, 0 removed" line; the message has no '
                      f'"Mutations: 0 added, 0 changed, 0 removed" line')


def test_a_commit_that_touches_neither_and_gives_a_count_fails(tmp_path, capsys):
    repo = _repo(tmp_path)
    sha = _commit(repo, {"README.md": "y\n"}, "A document\n\nTests: 0 added, 0 changed, 0 removed\n")
    code, out = _run(repo, capsys)
    assert code == 1
    assert out[0] == f'{sha}: the message says "Tests: 0 added, 0 changed, 0 removed", but {NONE_TOUCHED}'


def test_a_commit_with_a_file_change_counts_cannot_read_is_one_line_and_the_other_commits_are_still_read(tmp_path, capsys):
    repo = _repo(tmp_path)
    first = _commit(repo, {"tests/test_x.py": ADDED_ONE}, "Add a test, no count\n")
    broken = _commit(repo, {"tests/mutations/a.yaml": "mutations: [unclosed\n"}, "A list that is not YAML\n")
    code, out = _run(repo, capsys)
    assert code == 1
    assert out[0].startswith(f'{first}: the message has no "Tests: 1 added, 0 changed, 0 removed" line')
    assert out[1].startswith(f"{broken}: scripts/change_counts.py cannot count it: tests/mutations/a.yaml: not YAML: ")
    assert out[2] == "2 of 2 commits: the counts its message gives are not those scripts/change_counts.py gives"


def test_a_merge_commit_on_the_branch_is_not_read(tmp_path, capsys):
    repo = _repo(tmp_path)
    _git(repo, "switch", "-qc", "side", "main")
    _commit(repo, {"tests/test_x.py": ADDED_ONE},
            "Side\n\nTests: 1 added, 0 changed, 0 removed\nMutations: 0 added, 0 changed, 0 removed\n")
    _git(repo, "switch", "-q", "change")
    _commit(repo, {"README.md": "y\n"}, "A document\n")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "merge", "-q", "--no-ff", "-m", "Merge side", "side")
    code, out = _run(repo, capsys)
    assert code == 0, out
    assert out[-1].startswith("2 commits: ")


def test_a_base_git_does_not_know_is_an_error(tmp_path, capsys):
    repo = _repo(tmp_path)
    assert commit_counts.main(["--base", "nowhere", "--repo", str(repo)]) == 2
    assert "ERROR: git " in capsys.readouterr().err


def test_worktree_is_refused_as_a_working_tree_has_no_message(tmp_path, capsys):
    repo = _repo(tmp_path)
    assert commit_counts.main(["--base", "main", "--worktree", "--repo", str(repo)]) == 2
    assert capsys.readouterr().err == "ERROR: --worktree: a working tree has no message to read\n"


def _process(*argv: str) -> subprocess.Popen:
    """A child whose arguments are `sh -c <script> <argv>`, waited for until its exec shows them; `; :` keeps sh from
    exec'ing sleep in its place, which would leave only sleep's."""
    child = subprocess.Popen(["sh", "-c", "sleep 30; :", *argv])
    cmdline = Path(f"/proc/{child.pid}/cmdline")
    for _ in range(200):
        if not cmdline.exists() or cmdline.read_bytes().split(b"\0")[0].endswith(b"sh"):
            break
        time.sleep(0.01)
    return child


def test_amending_reads_an_argument_of_the_process_that_is_the_amend_option_or_a_prefix_of_it():
    for argv, amend in ((("commit", "--amend", "-m", "x"), True), (("commit", "--amen"), True),
                        (("commit", "-m", "say when --amend runs"), False), (("commit", "--all"), False)):
        child = _process(*argv)
        try:
            assert commit_counts.amending(child.pid) is amend, argv
        finally:
            child.kill()
            child.wait()


def test_amending_a_process_whose_arguments_cannot_be_read_is_an_error():
    child = _process()
    child.kill()
    child.wait()
    with pytest.raises(OSError, match=str(child.pid)):
        commit_counts.amending(child.pid)
