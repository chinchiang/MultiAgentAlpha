"""Context fixes from the 2026-10-12 deep review: line numbers count the newlines the tools count,
an incremental review is judged on its increment, and the CLI's evidence inputs stay outside the
review target."""
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

import mara.context.repo_map as mod
from mara.agents.base import verify_quote
from mara.cli import app
from mara.context.repo_map import build_context, restrict_to_increment, source_lines
from mara.workspace import Workspace  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def commit(root, msg):
    git(root, "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", msg)


# ---------------------------------------------------------------- line numbers


@pytest.mark.parametrize("sep", ["\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029", "\x0b"])
def test_only_newlines_end_a_line(sep):
    """str.splitlines() also breaks on form feeds, separators and NEL, which semgrep, git and every SARIF
    producer count as ordinary characters: the bundle and the quote check numbered lines differently
    from the tools, and tier A corroboration and quotes at a tool's line missed."""
    text = f"x = 1{sep}\nflask\r\nlast"
    assert source_lines(text) == [f"x = 1{sep}", "flask", "last"]
    assert source_lines("a\n") == ["a"] and source_lines("") == []


def test_the_bundle_and_the_quote_check_use_the_tools_line_numbers(tmp_path):
    (tmp_path / "requirements.txt").write_text("x\x0c\nflask\n", encoding="utf-8", newline="")
    ctx = build_context(tmp_path)
    assert "    2| flask" in ctx.bundle()
    assert verify_quote(ctx, "requirements.txt", 2, "flask")


# ---------------------------------------------------------------- increment


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.py").write_text("print('a')\n", encoding="utf-8")
    (root / "b.py").write_text("print('b')\n", encoding="utf-8")
    (root / "big.txt").write_text("x" * (mod.MAX_FILE_BYTES + 10), encoding="utf-8")
    (root / "z.py").write_text("print('z')\n", encoding="utf-8")
    git(root, "init", "-q", "-b", "main")
    commit(root, "one")
    (root / "z.py").write_text("print('z2')\n", encoding="utf-8")
    commit(root, "two")
    return root


def test_a_file_outside_the_increment_does_not_make_it_incomplete(repo):
    ctx = build_context(repo)
    assert "big.txt" in ctx.omitted
    restrict_to_increment(ctx, "HEAD~1")
    assert ctx.complete and ctx.omitted == {} and ctx.excluded["big.txt"] == "out_of_increment"
    assert list(ctx.content) == ["z.py"]


def test_deleted_modules_keep_their_unchanged_importers(tmp_path):
    (tmp_path / "app.py").write_text("from settings import TITLE\n", encoding="utf-8")
    (tmp_path / "settings.py").write_text("TITLE = 'sample'\n", encoding="utf-8")
    (tmp_path / "view.js").write_text("import {title} from './labels.js';\n", encoding="utf-8")
    (tmp_path / "labels.js").write_text("export const title = 'sample';\n", encoding="utf-8")
    git(tmp_path, "init", "-q")
    commit(tmp_path, "base")
    git(tmp_path, "rm", "settings.py", "labels.js")
    commit(tmp_path, "remove modules")

    ctx = build_context(tmp_path)
    changed, related = restrict_to_increment(ctx, "HEAD~1")
    assert (changed, related, ctx.deleted, list(ctx.content)) == (
        [], ["app.py", "view.js"], ["labels.js", "settings.py"], ["app.py", "view.js"]
    )


@pytest.mark.parametrize("edit", ["unstaged", "staged", "untracked", "assume-unchanged", "skip-worktree"])
def test_incremental_review_refuses_changes_outside_the_committed_increment(repo, tmp_path, edit):
    path = repo / ("new.py" if edit == "untracked" else "a.py")
    if edit in {"assume-unchanged", "skip-worktree"}:
        git(repo, "update-index", "--" + edit, "a.py")
    path.write_text("value = 'local edit'\n", encoding="utf-8")
    if edit == "staged":
        git(repo, "add", "a.py")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["review", str(repo), "--provider", "mock", "--base", "HEAD~1",
                                     "--config", str(ROOT / "config" / "mara.mock.yaml"), "--out", str(out)])
    assert result.exit_code == 2
    assert "clean working tree" in result.output
    assert not out.exists()


def test_a_changed_file_past_the_repository_budget_is_read_for_the_increment(repo, monkeypatch):
    monkeypatch.setattr(mod, "MAX_REPOSITORY_CHARS", 30)  # a.py and b.py fill it; z.py is omitted from the full bundle
    ctx = build_context(repo)
    assert ctx.omitted["z.py"] == "repository_size_limit"
    changed, _ = restrict_to_increment(ctx, "HEAD~1")
    assert changed == ["z.py"] and ctx.content["z.py"].rstrip() == "print('z2')" and ctx.complete


def test_a_changed_file_that_does_not_fit_the_increment_stays_omitted(repo, monkeypatch):
    monkeypatch.setattr(mod, "MAX_REPOSITORY_CHARS", 5)
    ctx = build_context(repo)
    restrict_to_increment(ctx, "HEAD~1")
    assert ctx.omitted.get("z.py") == "repository_size_limit" and not ctx.complete


def test_an_unchanged_lockfile_stays_in_the_increment(tmp_path):
    """An incremental review of a change to app.py keeps the unchanged yarn.lock in the bundle beside
    package-lock.json, as it keeps every manifest."""
    (tmp_path / "package.json").write_text('{"name": "sample"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (tmp_path / "yarn.lock").write_text("# yarn lockfile v1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("print('a')\n", encoding="utf-8")
    git(tmp_path, "init", "-q")
    commit(tmp_path, "base")
    (tmp_path / "app.py").write_text("print('b')\n", encoding="utf-8")
    commit(tmp_path, "change app.py")

    ctx = build_context(tmp_path)
    restrict_to_increment(ctx, "HEAD~1")
    assert "yarn.lock" in ctx.content and "yarn.lock" not in ctx.excluded
    assert sorted(ctx.content) == ["app.py", "package-lock.json", "package.json", "yarn.lock"]


BUILD_AND_DEPENDENCY_FILES = {
    "requirements.txt": "flask\n",
    "requirements-dev.txt": "pytest\n",
    "Pipfile": "[packages]\nflask = \"*\"\n",
    "Pipfile.lock": '{"_meta": {}}\n',
    "setup.py": "from setuptools import setup\nsetup()\n",
    "setup.cfg": "[metadata]\nname = sample\n",
    "package.json": '{"name": "sample"}\n',
    "npm-shrinkwrap.json": '{"lockfileVersion": 3}\n',
    "bun.lock": '{"lockfileVersion": 1}\n',
    "gradle.lockfile": "empty=\n",
    "app.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\" />\n",
    "packages.lock.json": '{"version": 1}\n',
    "action.yml": "name: sample\nruns:\n  using: composite\n  steps: []\n",
    ".github/actions/x/action.yml": "name: x\nruns:\n  using: composite\n  steps: []\n",
    ".github/actions/y/action.yaml": "name: y\nruns:\n  using: composite\n  steps: []\n",
    ".github/workflows/ci.yml": "on: push\njobs: {}\n",
    "Dockerfile": "FROM scratch\n",
    "Containerfile": "FROM scratch\n",
}
UNRELATED_FILES = {"other.py": "print('other')\n", "README.md": "# sample\n", "notes.txt": "a note\n",
                   "docs/requirements.md": "# what it needs\n", "legacy-requirements.txt": "flask==0.1\n",
                   "docker/Dockerfile.dev": "FROM scratch\n"}


def _increment_of_a_change_to_app_py(tmp_path):
    for rel, text in {**BUILD_AND_DEPENDENCY_FILES, **UNRELATED_FILES, "app.py": "print('a')\n"}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    git(tmp_path, "init", "-q")
    commit(tmp_path, "base")
    (tmp_path / "app.py").write_text("print('b')\n", encoding="utf-8")
    commit(tmp_path, "change app.py")
    ctx = build_context(tmp_path)
    assert set(ctx.content) == {*BUILD_AND_DEPENDENCY_FILES, *UNRELATED_FILES, "app.py"}
    restrict_to_increment(ctx, "HEAD~1")
    return ctx


def test_every_unchanged_build_and_dependency_file_stays_in_the_increment(tmp_path):
    ctx = _increment_of_a_change_to_app_py(tmp_path)
    assert sorted(set(BUILD_AND_DEPENDENCY_FILES) - set(ctx.content)) == []
    assert sorted(set(BUILD_AND_DEPENDENCY_FILES) & set(ctx.excluded)) == []


def test_an_unchanged_file_of_no_build_or_dependency_kind_is_still_out_of_the_increment(tmp_path):
    ctx = _increment_of_a_change_to_app_py(tmp_path)
    assert {rel: ctx.excluded.get(rel) for rel in UNRELATED_FILES} == dict.fromkeys(UNRELATED_FILES, "out_of_increment")
    assert sorted(ctx.content) == sorted({*BUILD_AND_DEPENDENCY_FILES, "app.py"})


def test_the_summary_lists_the_build_files(tmp_path):
    ctx = _increment_of_a_change_to_app_py(tmp_path)
    assert ("build_files=['.github/actions/x/action.yml', '.github/actions/y/action.yaml', 'Containerfile', 'Dockerfile', "
            "'action.yml']") in ctx.summary()


def test_every_lockfile_is_a_manifest():
    """A lockfile added to mara.context.lockfiles.CHECKS is kept by an incremental review as the manifests are."""
    assert sorted(mod.LOCKFILES - mod.MANIFESTS) == []


def test_a_git_failure_survives_the_narrowing(repo, monkeypatch):
    ctx = build_context(repo)
    ctx.omitted["."] = "git_ls_files_failed"
    restrict_to_increment(ctx, "HEAD~1")
    assert ctx.omitted.get(".") == "git_ls_files_failed" and not ctx.complete


# ---------------------------------------------------------------- CLI inputs


@pytest.mark.parametrize("flag", ["--sarif-dir", "--mock-fixtures", "--psirt-event"])
def test_evidence_inputs_inside_the_target_are_refused(tmp_path, flag):
    """Pre-recorded SARIF is tool evidence (tier A) and mock fixtures are the models' answers: from
    inside the reviewed repository, the repository would supply its own verdict."""
    target = tmp_path / "target"
    (target / "evidence").mkdir(parents=True)
    (target / "app.py").write_text("print(1)\n", encoding="utf-8")
    r = CliRunner().invoke(app, ["review", str(target), "--provider", "mock", "--config", str(ROOT / "config" / "mara.mock.yaml"),
                                 flag, str(target / "evidence"), "--out", str(tmp_path / "out")])
    assert r.exit_code != 0 and "inside the review target" in r.output


# ---------------------------------------------------------------- the bias audit's count of an increment


def _import_repo(tmp_path):
    """A repository whose second commit changes app.py and tools.py: app.py imports lib and helpers, user imports
    tools, and other.py has nothing to do with either. The increment is 2 changed files and 3 related ones (lib,
    helpers, user), out of 6."""
    root = tmp_path / "imports"
    root.mkdir()
    files = {"app.py": "import lib\nimport helpers\n", "lib.py": "X = 1\n", "helpers.py": "Y = 2\n", "user.py": "import tools\n",
             "tools.py": "Z = 3\n", "other.py": "W = 4\n"}
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    git(root, "init", "-q", "-b", "main")
    commit(root, "one")
    (root / "app.py").write_text("import lib\nimport helpers\nprint('changed')\n", encoding="utf-8")
    (root / "tools.py").write_text("Z = 30\n", encoding="utf-8")
    commit(root, "two")
    return root


def _mock_review(root, out, **kwargs):
    from mara.config import load_config
    from mara.pipeline import Pipeline

    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    pipe = Pipeline(cfg, mock_fixtures=str(ROOT / "fixtures" / "mock-responses"), out_dir=out)
    return pipe.run(root, sarif_dir=ROOT / "fixtures" / "vuln-sample-sarif", provider_mode="mock", **kwargs)


def test_an_incremental_review_counts_its_changed_and_its_related_files_in_the_bias_audit(tmp_path):
    report = _mock_review(_import_repo(tmp_path), tmp_path / "out", base_ref="HEAD~1")
    assert (report.bias_audit["bundle_files_changed"], report.bias_audit["bundle_files_related"]) == (2, 3)


def test_a_review_of_the_whole_target_counts_no_increment(tmp_path):
    report = _mock_review(_import_repo(tmp_path), tmp_path / "out")
    assert "bundle_files_changed" not in report.bias_audit and "bundle_files_related" not in report.bias_audit


@pytest.mark.parametrize("budget", [40, 20])
def test_budget_omissions_on_both_sides_of_a_changed_import(tmp_path, monkeypatch, budget):
    for name, text in {"a.py": "x=1\n", "b.py": "#" * (budget - 9), "y.py": "import a\n", "z.py": "x=2\n"}.items():
        (tmp_path / name).write_text(text)
    git(tmp_path, "init", "-q")
    commit(tmp_path, "base")
    (tmp_path / "a.py").write_text("import z\n")
    commit(tmp_path, "change")
    monkeypatch.setattr(mod, "MAX_REPOSITORY_CHARS", budget)
    ctx = build_context(tmp_path)
    assert set(ctx.omitted) == {"y.py", "z.py"}
    restrict_to_increment(ctx, "HEAD~1")
    if budget == 40:
        assert ctx.complete and ctx.related == ["y.py", "z.py"]
    else:
        assert not ctx.complete and ctx.omitted == {"z.py": "repository_size_limit"}
    assert not {"y.py", "z.py"} & ctx.excluded.keys()
