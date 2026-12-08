"""tests/repo_state.py: the working tree a test session found, and what of it the session's tests changed, on a
throwaway git repository under tmp_path."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from tests.repo_state import differing_paths, snapshot

ROOT = Path(__file__).resolve().parents[1]

# The plugin alone, in a throwaway repository: its conftest loads tests.repo_state from this checkout.
PLUGIN_CONFTEST = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
pytest_plugins = ["tests.repo_state"]
"""


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _repository(root: Path) -> Path:
    """A repository with two committed files, `ignored/` in .gitignore, then a.txt changed and c.txt untracked."""
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "t")
    (root / "a.txt").write_text("a\n")
    (root / "b.txt").write_text("b\n")
    (root / ".gitignore").write_text("ignored/\n__pycache__/\n")  # as the repository ignores bytecode
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "start")
    (root / "a.txt").write_text("a, changed before the session\n")
    (root / "c.txt").write_text("c\n")
    return root


def test_a_new_path_a_changed_content_and_a_deleted_file_are_what_changed(tmp_path):
    root = _repository(tmp_path / "repo")
    before = snapshot(root)
    (root / "d.txt").write_text("d\n")  # a new path
    (root / "a.txt").write_text("a, changed again by a test\n")  # one already changed before the session
    (root / "c.txt").unlink()  # an untracked file deleted
    (root / "ignored").mkdir()
    (root / "ignored" / "x.txt").write_text("x\n")  # ignored: not the repository's
    assert differing_paths(before, snapshot(root)) == ["a.txt", "c.txt", "d.txt"]


def test_a_file_changed_before_the_session_and_deleted_by_a_test_is_what_changed(tmp_path):
    root = _repository(tmp_path / "repo")
    before = snapshot(root)
    (root / "a.txt").unlink()  # tracked, and changed before the session
    assert differing_paths(before, snapshot(root)) == ["a.txt"]


def test_a_snapshot_taken_from_a_directory_below_the_top_level_reads_the_files_there(tmp_path):
    root = _repository(tmp_path / "repo")
    (root / "sub").mkdir()
    before = snapshot(root / "sub")
    (root / "a.txt").write_text("a, changed again by a test\n")
    assert differing_paths(before, snapshot(root / "sub")) == ["a.txt"]


def test_uncommitted_work_no_test_touches_is_no_change(tmp_path):
    root = _repository(tmp_path / "repo")
    assert differing_paths(snapshot(root), snapshot(root)) == []


def test_a_directory_that_is_no_git_repository_gives_no_snapshot(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert snapshot(plain) is None


def _pytest(root: Path, test: str) -> subprocess.CompletedProcess[str]:
    (root / "conftest.py").write_text(PLUGIN_CONFTEST)
    (root / "test_it.py").write_text(test)
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_it.py"], cwd=root,
                          capture_output=True, text=True)


def test_a_session_whose_test_writes_into_the_repository_fails_naming_the_path(tmp_path):
    root = _repository(tmp_path / "repo")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "the plugin and a test")
    r = _pytest(root, "from pathlib import Path\n\ndef test_writes():\n    Path(__file__).with_name('written.md').write_text('x')\n")
    assert r.returncode != 0, r.stdout + r.stderr
    assert "written.md" in r.stdout + r.stderr, r.stdout + r.stderr


def test_a_session_ended_with_another_exit_status_keeps_it(tmp_path):
    root = _repository(tmp_path / "repo")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "the plugin and a test")
    r = _pytest(root, "from pathlib import Path\nimport pytest\n\ndef test_writes():\n"
                      "    Path(__file__).with_name('written.md').write_text('x')\n    pytest.exit('stopped', returncode=3)\n")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "written.md" in r.stdout + r.stderr, r.stdout + r.stderr


def test_a_session_whose_tests_write_under_tmp_path_only_passes(tmp_path):
    root = _repository(tmp_path / "repo")
    r = _pytest(root, "def test_writes(tmp_path):\n    (tmp_path / 'written.md').write_text('x')\n")
    assert r.returncode == 0, r.stdout + r.stderr


def test_outside_a_git_repository_the_session_says_so_and_passes(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    r = _pytest(plain, "def test_nothing():\n    pass\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "not checked" in r.stdout + r.stderr, r.stdout + r.stderr
