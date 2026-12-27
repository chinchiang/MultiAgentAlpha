"""scripts/renumber.py, run where a rebase stopped on a version collision ("## 版本規則" in docs/CHANGELOG.md): it takes
the next version, keeps both CHANGELOG rows with the branch's on top, re-assembles the demo, checks that every other
file changes as the branch's commit did, and finishes the rebase. Each test builds a repository of its own, but the one
of _subject, which calls it with a message alone."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from tests.locale_env import not_utf8_env

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "renumber.py"
sys.path.insert(0, str(ROOT / "scripts"))
from renumber import _subject  # noqa: E402


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=repo, capture_output=True, encoding="utf-8", check=check)


def _renumber(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=repo, capture_output=True, text=True)


def _rebasing(repo: Path) -> bool:
    """git leaves REBASE_HEAD behind when a rebase ends; its state directory is what says one is in progress."""
    return any((repo / ".git" / d).is_dir() for d in ("rebase-merge", "rebase-apply"))


def test_outside_a_rebase_it_refuses(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    res = _renumber(repo)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "no rebase in progress" in res.stderr


HEADER = "# 變更紀錄\n\n| 日期 | 版本 | 變更摘要 | 變更者 | 查證狀態 |\n|---|---|---|---|---|\n"
BASE_ROW = "| 2026-10-24 | v0.13.25 | 基準。報告正文未變 | t | 0 |\n"
# The stand-in for scripts/build_workbench_demo.py, which re-assembles the page it reads: the version chips in the
# current page follow mara.__version__, and anything else (conflict markers included) stays.
DEMO_BUILDER = '''import re, pathlib
root = pathlib.Path(__file__).resolve().parents[1]
v = re.search(r'__version__ = "(.+)"', (root / "src/mara/__init__.py").read_text()).group(1)
page = root / "docs/workbench/index.html"
page.write_text(re.sub(r'(<span class="version-chip">)[^<]*(</span>)', rf"\\g<1>{v}\\g<2>", page.read_text()))
'''


def _write(repo: Path, rel: str, text: str) -> None:
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_text(text, encoding="utf-8")


def _release(repo: Path, version: str, row: str, message: str, files: dict[str, str] | None = None) -> None:
    """One commit as this repository makes them: a CHANGELOG row on top, the version, the demo, and its own files."""
    changelog = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8")
    _write(repo, "docs/CHANGELOG.md", changelog.replace(HEADER, HEADER + row, 1))
    _write(repo, "src/mara/__init__.py", f'"""mara."""\n\n__version__ = "{version}"\n')
    _write(repo, "docs/workbench/index.html", f'<span class="version-chip">{version}</span>\n')
    for rel, text in (files or {}).items():
        _write(repo, rel, text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _repo(tmp_path: Path) -> Path:
    """A repository at v0.13.25 with the files renumber.py touches, a demo builder and one module."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _write(repo, "docs/CHANGELOG.md", HEADER + BASE_ROW)
    _write(repo, "src/mara/__init__.py", '"""mara."""\n\n__version__ = "0.13.25"\n')
    _write(repo, "docs/workbench/index.html", '<span class="version-chip">0.13.25</span>\n')
    _write(repo, "scripts/build_workbench_demo.py", DEMO_BUILDER)
    _write(repo, "src/mara/feature.py", "LIMIT = 3\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base, v0.13.25")
    return repo


def _rows(repo: Path) -> list[str]:
    lines = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    return [line.split(" | ")[1] + " " + line.split(" | ")[2] for line in lines if line.startswith("| 2026-")]


def test_a_collision_on_the_changelog_alone_takes_the_next_version_and_finishes_the_rebase(tmp_path):
    """Both sides moved v0.13.25 to v0.13.26, so the version and the demo merge cleanly and only the CHANGELOG conflicts."""
    repo = _repo(tmp_path)
    _git(repo, "switch", "-q", "-c", "branch")
    _release(repo, "0.13.26", "| 2026-10-28 | v0.13.26 | 分支的修正。報告正文未變 | t | 0 |\n",
             "The feature waits for four, v0.13.26. Its first sentence names the version", {"src/mara/feature.py": "LIMIT = 4\n"})
    _git(repo, "switch", "-q", "main")
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | main 的修正。報告正文未變 | t | 0 |\n", "main's fix, v0.13.26")
    main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0
    assert _git(repo, "diff", "--name-only", "--diff-filter=U").stdout.split() == ["docs/CHANGELOG.md"]

    res = _renumber(repo)
    assert res.returncode == 0, res.stdout + res.stderr
    assert not _rebasing(repo)
    assert _git(repo, "rev-parse", "HEAD~1").stdout.strip() == main_tip
    assert _rows(repo) == ["v0.13.27 分支的修正。報告正文未變", "v0.13.26 main 的修正。報告正文未變", "v0.13.25 基準。報告正文未變"]
    assert '__version__ = "0.13.27"' in (repo / "src/mara/__init__.py").read_text(encoding="utf-8")
    assert (repo / "docs/workbench/index.html").read_text(encoding="utf-8") == '<span class="version-chip">0.13.27</span>\n'
    assert (repo / "src/mara/feature.py").read_text(encoding="utf-8") == "LIMIT = 4\n"
    assert _git(repo, "log", "-1", "--format=%s").stdout.strip() == ("The feature waits for four, v0.13.27. "
                                                                      "Its first sentence names the version")
    assert _git(repo, "status", "--porcelain").stdout == ""
    again = _renumber(repo)  # REBASE_HEAD is still there, the rebase is not
    assert again.returncode == 2 and "no rebase in progress" in again.stderr, again.stdout + again.stderr


def _collide_on_the_changelog(repo: Path, branch_files: dict[str, str], message: str) -> None:
    """The branch and main both take v0.13.26; the rebase stops on the CHANGELOG alone."""
    _git(repo, "switch", "-q", "-c", "branch")
    _release(repo, "0.13.26", "| 2026-10-28 | v0.13.26 | 分支的修正。報告正文未變 | t | 0 |\n", message, branch_files)
    _git(repo, "switch", "-q", "main")
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | main 的修正。報告正文未變 | t | 0 |\n", "main's fix, v0.13.26")
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0


def _renumber_in_a_locale_that_is_not_utf8(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT)], cwd=repo, env=not_utf8_env(), capture_output=True, encoding="utf-8")


def test_a_branch_whose_files_hold_text_beyond_ascii_is_renumbered_whatever_the_locale(tmp_path):
    """The drift check reads `git diff` of the branch's files; read in the locale's encoding (cp950 on a Windows host),
    a line beyond ASCII raised UnicodeDecodeError in subprocess's reader thread and renumber died on a None diff."""
    repo = _repo(tmp_path)
    _collide_on_the_changelog(repo, {"src/mara/feature.py": "LIMIT = 4  # 四個\n"}, "The feature waits for four, v0.13.26")

    res = _renumber_in_a_locale_that_is_not_utf8(repo)
    assert res.returncode == 0, res.stdout + res.stderr
    assert not _rebasing(repo)
    assert (repo / "src/mara/feature.py").read_text(encoding="utf-8") == "LIMIT = 4  # 四個\n"
    assert _rows(repo)[0] == "v0.13.27 分支的修正。報告正文未變"


def test_a_commit_message_beyond_ascii_is_written_back_as_utf8_whatever_the_locale(tmp_path):
    """The renamed message went to `git commit --amend -F -` encoded in the locale's encoding: on ASCII it raised
    UnicodeEncodeError, on cp950 git stored cp950 bytes as the UTF-8 message. Read back as bytes, not through a locale."""
    repo = _repo(tmp_path)
    _collide_on_the_changelog(repo, {"src/mara/feature.py": "LIMIT = 4\n"}, "功能等四個, v0.13.26. 第一句寫版本\n\n內文。")

    res = _renumber_in_a_locale_that_is_not_utf8(repo)
    assert res.returncode == 0, res.stdout + res.stderr
    raw = subprocess.run(["git", "log", "-1", "--format=%B"], cwd=repo, capture_output=True, check=True).stdout
    assert raw.decode("utf-8").rstrip("\n") == "功能等四個, v0.13.27. 第一句寫版本\n\n內文。"


def test_a_collision_on_the_version_and_the_demo_too_takes_the_version_asked_for(tmp_path):
    """main has moved past the branch's version, so the version and the demo conflict as well; --to picks the number."""
    repo = _repo(tmp_path)
    _git(repo, "switch", "-q", "-c", "branch")
    _release(repo, "0.13.26", "| 2026-10-28 | v0.13.26 | 分支的修正。報告正文未變 | t | 0 |\n", "The feature, v0.13.26",
             {"src/mara/feature.py": "LIMIT = 4\n"})
    _git(repo, "switch", "-q", "main")
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | 第一個。報告正文未變 | t | 0 |\n", "first, v0.13.26")
    _release(repo, "0.13.27", "| 2026-10-27 | v0.13.27 | 第二個。報告正文未變 | t | 0 |\n", "second, v0.13.27")
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0
    assert sorted(_git(repo, "diff", "--name-only", "--diff-filter=U").stdout.split()) == [
        "docs/CHANGELOG.md", "docs/workbench/index.html", "src/mara/__init__.py"]

    res = _renumber(repo, "--to", "0.13.30")
    assert res.returncode == 0, res.stdout + res.stderr
    assert not _rebasing(repo)
    assert _rows(repo) == ["v0.13.30 分支的修正。報告正文未變", "v0.13.27 第二個。報告正文未變", "v0.13.26 第一個。報告正文未變",
                           "v0.13.25 基準。報告正文未變"]
    assert (repo / "src/mara/__init__.py").read_text(encoding="utf-8") == '"""mara."""\n\n__version__ = "0.13.30"\n'
    assert (repo / "docs/workbench/index.html").read_text(encoding="utf-8") == '<span class="version-chip">0.13.30</span>\n'
    assert (repo / "src/mara/feature.py").read_text(encoding="utf-8") == "LIMIT = 4\n"
    assert _git(repo, "log", "-1", "--format=%s").stdout.strip() == "The feature, v0.13.30"


def test_a_conflict_in_any_other_file_is_left_to_a_human(tmp_path):
    """Only the version's three files are renumber.py's to resolve; with another conflict it changes nothing."""
    repo = _repo(tmp_path)
    _git(repo, "switch", "-q", "-c", "branch")
    _release(repo, "0.13.26", "| 2026-10-28 | v0.13.26 | 分支。報告正文未變 | t | 0 |\n", "branch, v0.13.26",
             {"src/mara/feature.py": "LIMIT = 4\n"})
    _git(repo, "switch", "-q", "main")
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | main。報告正文未變 | t | 0 |\n", "main, v0.13.26",
             {"src/mara/feature.py": "LIMIT = 5\n"})
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0
    before = {rel: (repo / rel).read_text(encoding="utf-8") for rel in ("docs/CHANGELOG.md", "src/mara/feature.py")}

    res = _renumber(repo)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "conflicts outside the version's files" in res.stderr and "src/mara/feature.py" in res.stderr
    assert _rebasing(repo)
    assert {rel: (repo / rel).read_text(encoding="utf-8") for rel in before} == before


def test_a_file_whose_changes_differ_after_the_rebase_is_reported_before_anything_changes(tmp_path):
    """main already holds part of the branch's change (the same new file), so git merges it silently and the rebased
    commit would no longer add it; renumber.py names the file and leaves the rebase as it stopped."""
    repo = _repo(tmp_path)
    _git(repo, "switch", "-q", "-c", "branch")
    _release(repo, "0.13.26", "| 2026-10-28 | v0.13.26 | 分支。報告正文未變 | t | 0 |\n", "branch, v0.13.26",
             {"src/mara/feature.py": "LIMIT = 4\n", "src/mara/extra.py": "X = 1\n"})
    _git(repo, "switch", "-q", "main")
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | main。報告正文未變 | t | 0 |\n", "main, v0.13.26",
             {"src/mara/extra.py": "X = 1\n"})
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0
    assert _git(repo, "diff", "--name-only", "--diff-filter=U").stdout.split() == ["docs/CHANGELOG.md"]
    changelog = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8")

    res = _renumber(repo)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "src/mara/extra.py" in res.stderr and "src/mara/feature.py" not in res.stderr
    assert _rebasing(repo)
    assert (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8") == changelog


def test_a_rebase_with_more_commits_to_apply_is_refused(tmp_path):
    """The version commit is the branch's last; with more to apply, --continue could stop again and the amend would
    reword the wrong one. The message says what to do: abort, move that commit to the end, rebase again."""
    repo = _repo(tmp_path)
    _git(repo, "switch", "-q", "-c", "branch")
    _release(repo, "0.13.26", "| 2026-10-28 | v0.13.26 | 分支。報告正文未變 | t | 0 |\n", "branch, v0.13.26")
    _write(repo, "src/mara/feature.py", "LIMIT = 4\n")
    _git(repo, "commit", "-q", "-am", "a second commit")
    _git(repo, "switch", "-q", "main")
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | main。報告正文未變 | t | 0 |\n", "main, v0.13.26")
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0
    changelog = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8")

    res = _renumber(repo)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "last" in res.stderr and "abort" in res.stderr
    assert _rebasing(repo) and (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8") == changelog


def test_a_version_commit_whose_subject_begins_with_its_version_is_renamed_there(tmp_path):
    """scripts/version_commit.py writes `v<version>: CHANGELOG row and demo page for <what>`: the subject names the new
    version after the renumber, and the rest of the message stays as it was."""
    repo = _repo(tmp_path)
    _collide_on_the_changelog(repo, {"src/mara/feature.py": "LIMIT = 4\n"},
                              "v0.13.26: CHANGELOG row and demo page for a wider limit\n\nCo-Authored-By: A <a@example.invalid>")

    res = _renumber(repo)
    assert res.returncode == 0, res.stdout + res.stderr
    assert _git(repo, "log", "-1", "--format=%B").stdout.rstrip("\n") == (
        "v0.13.27: CHANGELOG row and demo page for a wider limit\n\nCo-Authored-By: A <a@example.invalid>")


def test_the_subject_takes_the_new_version_where_it_opens_or_closes_it_and_nowhere_else():
    """`_subject` (scripts/renumber.py) renames an opening `v<old>:` and a first sentence's closing `, v<old>`; a version
    elsewhere, another version, and the body stay as they were."""
    for message, renamed in (
            ("v0.13.26: CHANGELOG row and demo page for x\n\nbody, v0.13.26", "v0.13.27: CHANGELOG row and demo page for x\n\nbody, v0.13.26"),
            ("a fix, v0.13.26. more", "a fix, v0.13.27. more"),
            ("v0.13.26: a fix, v0.13.26", "v0.13.27: a fix, v0.13.27"),
            ("v0.13.26 : spaced", "v0.13.26 : spaced"),
            ("v0.13.260: another version", "v0.13.260: another version"),
            ("see v0.13.26: in the middle", "see v0.13.26: in the middle")):
        assert _subject(message, "0.13.26", "0.13.27") == renamed, message


def test_renumber_finishes_rebase_even_when_git_editor_is_set(tmp_path):
    """GIT_EDITOR in the environment overrides git's -c core.editor=true; renumber clears it for rebase --continue."""
    repo = _repo(tmp_path)
    _collide_on_the_changelog(repo, {"src/mara/feature.py": "LIMIT = 4\n"}, "v0.13.26: CHANGELOG row and demo page")
    env = {**os.environ, "GIT_EDITOR": "false"}
    res = subprocess.run([sys.executable, str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert not _rebasing(repo) and _rows(repo)[0] == "v0.13.27 分支的修正。報告正文未變"


REPORT = "docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.md"
REPORT_HTML = "docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.html"
COVER = "docs/parts/00_cover.md"
# stand-ins for scripts/build_report.py (the parts, in name order) and scripts/build_html.py (the report, wrapped)
REPORT_BUILDER = f'''import pathlib
root = pathlib.Path(__file__).resolve().parents[1]
parts = sorted((root / "docs/parts").glob("*.md"))
(root / {REPORT!r}).write_text("\\n".join(p.read_text(encoding="utf-8") for p in parts), encoding="utf-8")
'''
HTML_BUILDER = f'''import pathlib
root = pathlib.Path(__file__).resolve().parents[1]
(root / {REPORT_HTML!r}).write_text("<p>" + (root / {REPORT!r}).read_text(encoding="utf-8") + "</p>", encoding="utf-8")
'''


def _cover(version: str, date: str) -> str:
    return f"# 報告\n\n**版本：v{version}**　**日期：{date}**（報告修訂）\n"


def _build(repo: Path) -> None:
    for builder in ("scripts/build_report.py", "scripts/build_html.py"):
        subprocess.run([sys.executable, builder], cwd=repo, check=True)


def _repo_with_a_report(tmp_path: Path) -> Path:
    """_repo with the report's parts at v0.13.0's cover, the stand-in builders and the report built from the parts."""
    repo = _repo(tmp_path)
    for rel, text in {COVER: _cover("0.13.0", "2026-10-01"), "docs/parts/01_a.md": "甲。\n", "docs/parts/02_b.md": "乙。\n",
                      "scripts/build_report.py": REPORT_BUILDER, "scripts/build_html.py": HTML_BUILDER}.items():
        _write(repo, rel, text)
    _build(repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "the report")
    return repo


def _minor(repo: Path, part: str, sentence: str, version: str, date: str, row: str, message: str) -> None:
    """A change of one part, committed, then a minor's version commit as scripts/version_commit.py makes it: the row,
    the version, the demo, the cover at the version and the row's date, and the report rebuilt."""
    _write(repo, part, sentence)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", f"change {part}")
    _write(repo, COVER, _cover(version, date))
    _build(repo)
    _release(repo, version, row, message)


def _collide_on_a_minor(repo: Path) -> None:
    """The branch and main each take v0.14.0, a minor, on a change of a part of their own; the rebase stops on the
    branch's version commit."""
    _git(repo, "switch", "-q", "-c", "branch")
    _minor(repo, "docs/parts/01_a.md", "甲，分支改的。\n", "0.14.0", "2026-10-28",
           "| 2026-10-28 | v0.14.0 | 分支的正文。報告正文變更：甲 | t | 0 |\n", "v0.14.0: the branch's body")
    _git(repo, "switch", "-q", "main")
    _minor(repo, "docs/parts/02_b.md", "乙，main 改的。\n", "0.14.0", "2026-10-27",
           "| 2026-10-27 | v0.14.0 | main 的正文。報告正文變更：乙 | t | 0 |\n", "v0.14.0: main's body")
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0


def test_a_minor_renumbered_takes_the_cover_its_new_version_and_the_report_rebuilt_from_both_sides_parts(tmp_path):
    repo = _repo_with_a_report(tmp_path)
    _collide_on_a_minor(repo)

    res = _renumber(repo, "--to", "0.15.0")
    assert res.returncode == 0, res.stdout + res.stderr
    assert not _rebasing(repo)
    assert (repo / COVER).read_text(encoding="utf-8") == _cover("0.15.0", "2026-10-28"), "the new version, the branch's date"
    report = (repo / REPORT).read_text(encoding="utf-8")
    assert "**版本：v0.15.0**" in report and "甲，分支改的。" in report and "乙，main 改的。" in report, report
    assert (repo / REPORT_HTML).read_text(encoding="utf-8") == "<p>" + report + "</p>"
    assert _rows(repo)[:2] == ["v0.15.0 分支的正文。報告正文變更：甲", "v0.14.0 main 的正文。報告正文變更：乙"]
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_a_minor_renumbered_to_a_patch_is_refused_with_nothing_changed(tmp_path):
    """The default is the next patch after main's version; a minor's version commit sets the cover, so it is refused."""
    repo = _repo_with_a_report(tmp_path)
    _collide_on_a_minor(repo)
    before = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8")

    res = _renumber(repo)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "v0.14.0 is a minor" in res.stderr and "--to" in res.stderr, res.stderr
    assert _rebasing(repo) and (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8") == before


def test_a_patch_renumbered_to_a_minor_is_refused_with_nothing_changed(tmp_path):
    """A patch's version commit holds no cover; renumbered to a minor it would be a minor's without one."""
    repo = _repo(tmp_path)
    _collide_on_the_changelog(repo, {"src/mara/feature.py": "LIMIT = 4\n"}, "branch, v0.13.26")
    before = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8")

    res = _renumber(repo, "--to", "0.14.0")
    assert res.returncode == 2, res.stdout + res.stderr
    assert "v0.13.26 is a patch and v0.14.0 is not" in res.stderr, res.stderr
    assert _rebasing(repo) and (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8") == before


def test_a_minor_whose_cover_on_main_has_no_revision_line_is_refused_with_nothing_changed(tmp_path):
    repo = _repo_with_a_report(tmp_path)
    _git(repo, "switch", "-q", "-c", "branch")
    _minor(repo, "docs/parts/01_a.md", "甲，分支改的。\n", "0.14.0", "2026-10-28",
           "| 2026-10-28 | v0.14.0 | 分支的正文。報告正文變更：甲 | t | 0 |\n", "v0.14.0: the branch's body")
    _git(repo, "switch", "-q", "main")
    _write(repo, COVER, "# 報告\n")
    _build(repo)
    _release(repo, "0.13.26", "| 2026-10-27 | v0.13.26 | main 的封面。報告正文未變 | t | 0 |\n", "main's cover, v0.13.26")
    _git(repo, "switch", "-q", "branch")
    assert _git(repo, "rebase", "main", check=False).returncode != 0
    before = (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8")

    res = _renumber(repo, "--to", "0.14.0")
    assert res.returncode == 2, res.stdout + res.stderr
    assert f"{COVER}: no revision line" in res.stderr, res.stderr
    assert _rebasing(repo) and (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8") == before
