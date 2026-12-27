"""scripts/version_commit.py makes a branch's version commit (GLOSSARY.md): the next version, its CHANGELOG row with the
查證狀態 counted now, and the demo page, tested and committed as one command. Each test builds a repository of its own,
with stand-ins for the demo builder, the two counting scripts and the version and demo tests."""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "version_commit.py"
HEADER = "# 變更紀錄\n\n| 日期 | 版本 | 變更摘要 | 變更者 | 查證狀態 |\n|---|---|---|---|---|\n"
BASE_ROW = "| 2026-11-18 | v0.13.111 | 基準。展示頁未重新擷取。報告正文未變 | t | 舊的 |\n"
DEMO_BUILDER = '''import re, pathlib
root = pathlib.Path(__file__).resolve().parents[1]
v = re.search(r'__version__ = "(.+)"', (root / "src/mara/__init__.py").read_text()).group(1)
page = root / "docs/workbench/index.html"
page.write_text(re.sub(r'(<span class="version-chip">)[^<]*(</span>)', rf"\\g<1>{v}\\g<2>", page.read_text()))
'''
CITATIONS = 'print("附錄A 條目: 247；正文引用的不同編號: 235；未被引用的條目: 12")\nprint("citations PASS")\n'
WORDS = ('print("正文（第一到十部）                     37,265")\nprint("合計（不含附錄A）                     43,807")\n'
         'print("證據標記:", {"已證實": 178, "廠商主張": 38, "第三方評論": 32, "尚未證實": 22}, "合計", 270)\n')
# the rule of tests/test_version.py: the newest row says whether the demo was recaptured, and ends on the report body
VERSION_TEST = '''from pathlib import Path


def test_the_newest_row_says_the_demo_and_the_report_body():
    row = next(l for l in Path("docs/CHANGELOG.md").read_text(encoding="utf-8").splitlines() if l.startswith("| 20"))
    summary = row.split(" | ")[2]
    assert "展示頁" in summary and "擷取" in summary and summary.endswith("報告正文未變")
'''
DEMO_TEST = '''from pathlib import Path


def test_the_demo_shows_the_version():
    version = Path("src/mara/__init__.py").read_text(encoding="utf-8").split('"')[-2]
    assert f">{version}<" in Path("docs/workbench/index.html").read_text(encoding="utf-8")
'''
SUMMARY = "腳本變更（新增，`scripts/x.py`）：(1) 一件事。展示頁只依新版本重新組合，未重新擷取。報告正文未變"
STATUS = "附錄A 247 條，引用 235 個編號；證據標記 已證實 178／廠商主張 38／第三方評論 32／尚未證實 22；43,807 字"


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=repo, capture_output=True, encoding="utf-8", check=check)


def _write(repo: Path, rel: str, text: str) -> None:
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_text(text, encoding="utf-8")


def _repo(tmp_path: Path) -> Path:
    """A repository at v0.13.111, its main as origin/main, and a branch of one commit after it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    for rel, text in {"docs/CHANGELOG.md": HEADER + BASE_ROW, "src/mara/__init__.py": '"""mara."""\n\n__version__ = "0.13.111"\n',
                      "docs/workbench/index.html": '<span class="version-chip">0.13.111</span>\n',
                      "scripts/build_workbench_demo.py": DEMO_BUILDER, "scripts/check_citations.py": CITATIONS,
                      "scripts/count_words.py": WORDS, "tests/test_version.py": VERSION_TEST,
                      "tests/test_workbench_demo.py": DEMO_TEST, ".gitignore": "__pycache__/\n"}.items():
        _write(repo, rel, text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    _write(repo, "src/mara/feature.py", "LIMIT = 3\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "a feature")
    return repo


def _version_commit(repo: Path, summary: str = SUMMARY, *args: str, row: str | None = None,
                    env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run it with a row file of `summary` and a 變更者, or of `row` as given, in `env` (this process's by default)."""
    (repo.parent / "row.txt").write_text(row if row is not None else f"{summary} | chinchiang（Claude Code 協作）\n",
                                         encoding="utf-8")
    return subprocess.run([sys.executable, str(SCRIPT), "--row", str(repo.parent / "row.txt"), "--for", "a feature", *args],
                          cwd=repo, capture_output=True, text=True, encoding="utf-8", env=env)


def test_it_commits_the_next_version_its_row_counted_now_and_the_demo_with_the_message_and_trailers_given(tmp_path):
    repo = _repo(tmp_path)
    before = dt.date.today()
    done = _version_commit(repo, SUMMARY, "--trailer", "Reviewed-by: B <b@example.invalid>", "--trailer", "Co-Authored-By: A <a@example.invalid>")
    after = dt.date.today()
    assert done.returncode == 0, done.stdout + done.stderr
    assert _git(repo, "log", "-1", "--format=%B").stdout.rstrip("\n") == (
        "v0.13.112: CHANGELOG row and demo page for a feature\n\nReviewed-by: B <b@example.invalid>\nCo-Authored-By: A <a@example.invalid>")
    assert _git(repo, "log", "-1", "--format=%(trailers:only)").stdout.strip().splitlines() == [
        "Reviewed-by: B <b@example.invalid>", "Co-Authored-By: A <a@example.invalid>"], "git reads them as trailers"
    assert _git(repo, "show", "--name-only", "--format=", "HEAD").stdout.split() == [
        "docs/CHANGELOG.md", "docs/workbench/index.html", "src/mara/__init__.py"]
    rows = [line for line in (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8").splitlines() if line.startswith("| 20")]
    # the script dates its row by its own clock: the day taken before its run or, when it ran across a midnight, the one taken after
    assert rows in ([f"| {day.isoformat()} | v0.13.112 | {SUMMARY} | chinchiang（Claude Code 協作） | {STATUS} |", BASE_ROW.rstrip("\n")]
                    for day in (before, after))
    assert '__version__ = "0.13.112"' in (repo / "src/mara/__init__.py").read_text(encoding="utf-8")
    assert (repo / "docs/workbench/index.html").read_text(encoding="utf-8") == '<span class="version-chip">0.13.112</span>\n'
    assert _git(repo, "status", "--porcelain").stdout == ""


def _unchanged_head(repo: Path) -> str:
    return _git(repo, "log", "-1", "--format=%s").stdout.strip()


def test_a_row_that_does_not_say_whether_the_demo_was_recaptured_fails_at_the_tests_and_is_not_committed(tmp_path):
    """tests/test_version.py states the rule; the files changed before the tests are left as they are."""
    repo = _repo(tmp_path)
    done = _version_commit(repo, "腳本變更：(1) 一件事。報告正文未變")
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stderr.startswith(
        "version_commit: the version and demo tests failed, and the files changed so far are left as they are: "), done.stderr
    assert "test_the_newest_row_says_the_demo_and_the_report_body" in done.stderr
    assert _unchanged_head(repo) == "a feature"
    assert sorted(_git(repo, "status", "--porcelain").stdout.split()[1::2]) == [
        "docs/CHANGELOG.md", "docs/workbench/index.html", "src/mara/__init__.py"]


def test_a_demo_builder_that_fails_stops_it_at_the_demo_page_before_the_tests(tmp_path):
    repo = _repo(tmp_path)
    _write(repo, "scripts/build_workbench_demo.py", "raise SystemExit(3)\n")
    _git(repo, "commit", "-qam", "a builder that fails")
    done = _version_commit(repo)
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stderr == ("version_commit: the demo page failed, and the files changed so far are left as they are: "
                           "scripts/build_workbench_demo.py exit 3\n")
    assert _unchanged_head(repo) == "a builder that fails"
    assert '<span class="version-chip">0.13.111</span>' in (repo / "docs/workbench/index.html").read_text(encoding="utf-8")
    assert '__version__ = "0.13.112"' in (repo / "src/mara/__init__.py").read_text(encoding="utf-8"), "left as it is"
    assert "| v0.13.112 | " in (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8"), "left as it is"


def _files(repo: Path) -> dict[str, str]:
    return {rel: (repo / rel).read_text(encoding="utf-8") for rel in ("docs/CHANGELOG.md", "docs/workbench/index.html",
                                                                      "src/mara/__init__.py")}


def test_a_working_tree_that_changes_another_file_or_holds_an_untracked_one_is_refused_with_nothing_changed(tmp_path):
    repo = _repo(tmp_path)
    before = _files(repo)
    for dirty, said in (("src/mara/feature.py", "src/mara/feature.py"), ("notes.txt", "notes.txt")):
        _write(repo, dirty, "LIMIT = 4\n")
        done = _version_commit(repo)
        assert done.returncode == 2, done.stdout + done.stderr
        assert done.stderr == f"version_commit: the working tree changes more than the version commit's files: {said}\n"
        assert _files(repo) == before and _unchanged_head(repo) == "a feature"
        _git(repo, "checkout", "--", "src/mara/feature.py")
        (repo / "notes.txt").unlink(missing_ok=True)


def test_a_version_the_newest_row_already_holds_is_refused_with_nothing_changed(tmp_path):
    repo = _repo(tmp_path)
    before = _files(repo)
    done = _version_commit(repo, SUMMARY, "--to", "0.13.111")
    assert done.returncode == 2, done.stdout + done.stderr
    assert done.stderr == "version_commit: docs/CHANGELOG.md's newest row already holds v0.13.111\n"
    assert _files(repo) == before and _unchanged_head(repo) == "a feature"


def test_a_row_file_that_is_not_one_line_of_two_cells_is_refused_with_nothing_changed(tmp_path):
    repo = _repo(tmp_path)
    before = _files(repo)
    for row in ("一件事，沒有變更者\n", "第一行 | t\n第二行 | t\n", ""):
        done = _version_commit(repo, row=row)
        assert done.returncode == 2, done.stdout + done.stderr
        assert done.stderr == f"version_commit: {repo.parent / 'row.txt'}: not one line of `<變更摘要> | <變更者>`\n"
        assert _files(repo) == before and _unchanged_head(repo) == "a feature"


def test_to_takes_the_version_given(tmp_path):
    """A patch, so that the repository needs no cover (a minor's is tested below)."""
    repo = _repo(tmp_path)
    done = _version_commit(repo, SUMMARY, "--to", "0.13.200")
    assert done.returncode == 0, done.stdout + done.stderr
    assert _git(repo, "log", "-1", "--format=%s").stdout.strip() == "v0.13.200: CHANGELOG row and demo page for a feature"
    assert '__version__ = "0.13.200"' in (repo / "src/mara/__init__.py").read_text(encoding="utf-8")


def test_a_counting_script_that_fails_or_prints_no_count_to_read_stops_it_at_the_row(tmp_path):
    """__version__, set before the row, is left as it is; the CHANGELOG and the demo are not reached."""
    for script, text, said in (
            ("scripts/check_citations.py", "print('citations FAIL')\nraise SystemExit(1)\n",
             "scripts/check_citations.py exit 1: citations FAIL"),
            ("scripts/count_words.py", "print('證據標記: {已證實: 1} 合計 1')\nprint('合計（不含附錄A）  9')\n",
             "check_citations.py or count_words.py printed no count to read")):
        (tmp_path / script.split("/")[1]).mkdir()
        repo = _repo(tmp_path / script.split("/")[1])
        _write(repo, script, text)
        _git(repo, "commit", "-qam", "a counting script that fails")
        before = _files(repo)
        done = _version_commit(repo)
        assert done.returncode == 1, done.stdout + done.stderr
        assert done.stderr == ("version_commit: the CHANGELOG row failed, and the files changed so far are left as they are: "
                               f"{said}\n"), done.stderr
        assert _unchanged_head(repo) == "a counting script that fails"
        after = _files(repo)
        assert after["src/mara/__init__.py"] == before["src/mara/__init__.py"].replace("0.13.111", "0.13.112")
        assert after["docs/CHANGELOG.md"] == before["docs/CHANGELOG.md"]
        assert after["docs/workbench/index.html"] == before["docs/workbench/index.html"]


def test_a_row_file_that_cannot_be_read_is_refused_with_nothing_changed(tmp_path):
    repo = _repo(tmp_path)
    before = _files(repo)
    missing = tmp_path / "no-row.txt"
    done = subprocess.run([sys.executable, str(SCRIPT), "--row", str(missing), "--for", "a feature"], cwd=repo,
                          capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 2, done.stdout + done.stderr
    assert done.stderr == f"version_commit: {missing}: cannot be read: No such file or directory\n"
    assert _files(repo) == before and _unchanged_head(repo) == "a feature"


def _no_identity(tmp_path: Path, repo: Path) -> dict[str, str]:
    """An environment where git has no committer identity in `repo`, whatever the machine: no `GIT_*`, `EMAIL*` or
    `XDG_CONFIG_HOME` of this process's, a HOME with no git config, no system config, `user.useConfigOnly` (no address
    made up from the host's name), none set in the repository, and `LC_ALL=C`, so git says it in English."""
    (tmp_path / "home").mkdir()
    _git(repo, "config", "--unset", "user.email")
    _git(repo, "config", "--unset", "user.name")
    keep = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "EMAIL")) and k != "XDG_CONFIG_HOME"}
    return {**keep, "HOME": str(tmp_path / "home"), "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "user.useConfigOnly", "GIT_CONFIG_VALUE_0": "true"}


def test_git_with_no_committer_identity_is_refused_before_anything_changes(tmp_path):
    """With no identity, git commit is the step that would fail, after the three files are changed and staged."""
    repo = _repo(tmp_path)
    before = _files(repo)
    done = _version_commit(repo, env=_no_identity(tmp_path, repo))
    assert done.returncode == 2, done.stdout + done.stderr
    assert done.stderr == (f"version_commit: git has no committer identity in {repo} (is HOME the real one?): "
                           "fatal: no email was given and auto-detection is disabled\n"), done.stderr
    assert _files(repo) == before and _unchanged_head(repo) == "a feature"
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_a_commit_step_that_fails_gives_the_command_that_brings_the_three_files_back(tmp_path):
    """The files are left changed and staged: `git checkout --` would restore them from the index, the new row with them."""
    files = ("docs/CHANGELOG.md", "docs/workbench/index.html", "src/mara/__init__.py")
    repo = _repo(tmp_path)
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho refused by a hook >&2\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    done = _version_commit(repo)
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stderr.startswith("version_commit: the commit failed, and the files changed so far are left as they are: "
                                  "git commit: refused by a hook"), done.stderr
    assert done.stderr.endswith(f"; to bring them back to HEAD: git restore --staged --worktree --source=HEAD -- {' '.join(files)}\n"), \
        done.stderr
    assert _unchanged_head(repo) == "a feature"
    _git(repo, "restore", "--staged", "--worktree", "--source=HEAD", "--", *files)
    assert _git(repo, "status", "--porcelain").stdout == "", "the command it gives brings them back"


REPORT = "docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.md"
REPORT_HTML = "docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.html"
COVER = "docs/parts/00_cover.md"
COVER_TEXT = "# 報告\n\n**版本：v0.13.0**　**日期：2026-11-01**（報告修訂；初版 v0.1.0）　**類型：RPT**\n"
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
MINOR_SUMMARY = "報告正文（第 1 節）：(1) 一句話。展示頁只依新版本重新組合，未重新擷取。報告正文未變"


def _repo_with_a_report(tmp_path: Path, cover: str = COVER_TEXT) -> Path:
    """_repo with the report's parts, a cover, the single-file report and its HTML edition built from them, and the
    stand-in builders, committed on the branch."""
    repo = _repo(tmp_path)
    for rel, text in {COVER: cover, "docs/parts/01_body.md": "第 1 節。\n", "scripts/build_report.py": REPORT_BUILDER,
                      "scripts/build_html.py": HTML_BUILDER}.items():
        _write(repo, rel, text)
    for builder in ("scripts/build_report.py", "scripts/build_html.py"):
        subprocess.run([sys.executable, builder], cwd=repo, check=True)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "the report")
    return repo


def test_a_minor_takes_the_cover_its_version_and_the_row_s_date_and_commits_the_rebuilt_report(tmp_path):
    repo = _repo_with_a_report(tmp_path)
    done = _version_commit(repo, MINOR_SUMMARY, "--to", "0.14.0")
    assert done.returncode == 0, done.stdout + done.stderr
    day = next(line for line in (repo / "docs/CHANGELOG.md").read_text(encoding="utf-8").splitlines() if line.startswith("| 20"))[2:12]
    assert _git(repo, "-c", "core.quotepath=false", "show", "--name-only", "--format=", "HEAD").stdout.split() == sorted(
        ["docs/CHANGELOG.md", "docs/workbench/index.html", "src/mara/__init__.py", COVER, REPORT, REPORT_HTML])
    line = f"**版本：v0.14.0**　**日期：{day}**（報告修訂；初版 v0.1.0）　**類型：RPT**"
    assert (repo / COVER).read_text(encoding="utf-8") == f"# 報告\n\n{line}\n", "the version and the date, the rest as it was"
    assert line in (repo / REPORT).read_text(encoding="utf-8") and line in (repo / REPORT_HTML).read_text(encoding="utf-8")
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_a_patch_leaves_the_cover_and_the_report_as_they_are(tmp_path):
    repo = _repo_with_a_report(tmp_path)
    done = _version_commit(repo, SUMMARY)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _git(repo, "show", "--name-only", "--format=", "HEAD").stdout.split() == [
        "docs/CHANGELOG.md", "docs/workbench/index.html", "src/mara/__init__.py"]
    assert (repo / COVER).read_text(encoding="utf-8") == COVER_TEXT


def test_a_minor_whose_cover_has_no_revision_line_stops_at_the_cover_with_nothing_committed(tmp_path):
    repo = _repo_with_a_report(tmp_path, cover="# 報告\n\n**類型：RPT**\n")
    head = _git(repo, "rev-parse", "HEAD").stdout
    done = _version_commit(repo, MINOR_SUMMARY, "--to", "0.14.0")
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stderr.startswith("version_commit: the cover failed") and COVER in done.stderr, done.stderr
    assert _git(repo, "rev-parse", "HEAD").stdout == head


def test_a_report_builder_that_fails_stops_it_at_the_report_naming_the_builder_with_nothing_committed(tmp_path):
    repo = _repo_with_a_report(tmp_path)
    _write(repo, "scripts/build_report.py", "import sys\nprint('報告壞了', file=sys.stderr)\nsys.exit(3)\n")
    _git(repo, "commit", "-q", "-am", "a builder that fails")
    head = _git(repo, "rev-parse", "HEAD").stdout
    done = _version_commit(repo, MINOR_SUMMARY, "--to", "0.14.0")
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stderr.startswith("version_commit: the report failed") and "scripts/build_report.py exit 3: 報告壞了" in done.stderr, done.stderr
    assert _git(repo, "rev-parse", "HEAD").stdout == head
