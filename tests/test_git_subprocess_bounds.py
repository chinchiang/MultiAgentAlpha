"""git calls in repo_map: bounded by a timeout (a hung git - a held index lock, a stale
fsmonitor - used to hang the review and the test suite forever) and decoded as UTF-8 (with
text=True the output was decoded in the locale code page: on a cp950 Windows host a
non-ASCII directory name came back garbled, and an incremental review of it saw no changes)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import mara.context.repo_map as mod
from mara.context.repo_map import build_context, git_changed_files, target_identity

ROOT = Path(__file__).resolve().parents[1]


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    sub = root / "服務" / "app"
    sub.mkdir(parents=True)
    (sub / "a.py").write_text("print(1)\n", encoding="utf-8")
    git(root, "init", "-q", "-b", "main")
    git(root, "remote", "add", "origin", "https://github.com/example-org/product.git")
    git(root, "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one")
    (sub / "b.py").write_text("print(2)\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "two")
    return sub


def test_a_non_ascii_target_directory_keeps_its_changes_and_identity(repo):
    assert git_changed_files(repo, "HEAD~1") == ["b.py"]
    assert json.loads(target_identity(repo))[2] == "服務/app"


def test_every_git_call_is_bounded_and_a_timeout_fails_closed(repo, monkeypatch):
    calls = []

    def hung(cmd, *a, **kw):
        assert kw.get("timeout"), f"git called without a timeout: {cmd}"
        calls.append(cmd)
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(mod.subprocess, "run", hung)
    ctx = build_context(repo)
    assert calls and not ctx.complete and not ctx.content
    with pytest.raises(ValueError, match="cannot resolve base ref"):
        git_changed_files(repo, "HEAD~1")


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in fsmonitor program is a shell script")
def test_a_program_the_targets_git_config_names_is_not_run(repo, tmp_path):
    """core.fsmonitor in the target's .git/config named a program, and the first git call of a review ran it with the
    review's environment. Every git here runs under GIT_SAFE_CONFIG, which outranks the target's config."""
    marker = tmp_path / "ran"
    program = tmp_path / "fsmonitor.sh"
    program.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    program.chmod(0o755)
    git(repo, "config", "core.fsmonitor", str(program))
    ctx = build_context(repo)
    assert sorted(ctx.content) == ["a.py", "b.py"]
    assert git_changed_files(repo, "HEAD~1") == ["b.py"] and target_identity(repo)
    assert not marker.exists(), "the target's fsmonitor program ran"
    # the program does run for a git that is not given the settings: the test would notice
    subprocess.run(["git", "-C", str(repo), "status"], check=True, capture_output=True)
    assert marker.exists()


def _program(tmp_path, name):
    """A stand-in program at tmp_path/name that touches tmp_path/ran, and the marker it touches."""
    marker = tmp_path / "ran"
    program = tmp_path / name
    program.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    program.chmod(0o755)
    return program, marker


def _promisor(repo, program, *, file_allow=None):
    """Make the repository of `repo` a partial-clone (promisor) target whose HEAD tree is missing, so an ordinary read
    lazily fetches it through the upload-pack `program`; `file_allow` sets the target's own protocol.file.allow."""
    root = repo.parents[1]
    tree = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD^{tree}"],
                          capture_output=True, text=True, check=True).stdout.strip()
    (root / ".git" / "objects" / tree[:2] / tree[2:]).unlink()  # a read must now lazily fetch the tree
    with (root / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(f'[remote "pr"]\n\turl = {root}\n\tpromisor = true\n\tpartialclonefilter = blob:none\n'
                 f'\tuploadpack = "{program}"\n[extensions]\n\tpartialClone = pr\n')
        if file_allow is not None:
            fh.write(f'[protocol "file"]\n\tallow = {file_allow}\n')
    cfg = (root / ".git" / "config").read_text(encoding="utf-8").replace("repositoryformatversion = 0",
                                                                         "repositoryformatversion = 1")
    (root / ".git" / "config").write_text(cfg, encoding="utf-8")


def _git_version():
    out = subprocess.run(["git", "--version"], capture_output=True, text=True, check=True).stdout
    return tuple(int(n) for n in out.split()[2].split(".")[:2])


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in upload-pack program is a shell script")
@pytest.mark.parametrize("file_allow", [None, "always"], ids=["no-protocol-setting", "target-allows-file"])
def test_a_transport_program_the_targets_git_config_names_is_not_run(repo, tmp_path, file_allow):
    """A partial-clone (promisor) target names an upload-pack program in remote.<name>.uploadpack, which git runs when
    an ordinary read faults in a missing object. The review's environment denies every transport and every lazy fetch
    whatever the target's config says, its own protocol.file.allow=always included, so the program does not run; the
    review's metadata-only git calls are unaffected and still see the files."""
    program, marker = _program(tmp_path, "uploadpack.sh")
    _promisor(repo, program, file_allow=file_allow)

    ctx = build_context(repo)
    assert not marker.exists(), "the target's upload-pack program ran"
    assert sorted(ctx.content) == ["a.py", "b.py"]
    # the program does run for a git that is not given the settings: the test would notice
    subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", "HEAD:./"], capture_output=True)
    assert marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in transport program is a shell script")
def test_a_transport_the_targets_git_config_allows_by_name_is_not_opened(repo, tmp_path):
    """protocol.ext.allow=always in the target's config allows the ext:: transport, which runs the command its URL
    names. GIT_ALLOW_PROTOCOL=none, which outranks every protocol.* setting, denies it: a git given the review's
    environment opens no transport the target allows."""
    from mara.context.repo_map import git_safe_env

    program, marker = _program(tmp_path, "ext.sh")
    git(repo, "config", "protocol.ext.allow", "always")
    url = f"ext::{program}"
    subprocess.run(["git", "-C", str(repo), "ls-remote", url], capture_output=True, timeout=60,
                   env={**os.environ, **git_safe_env(os.environ)})
    assert not marker.exists(), "the target's ext:: command ran"
    # the command does run for a git that is not given the settings: the test would notice
    subprocess.run(["git", "-C", str(repo), "ls-remote", url], capture_output=True, timeout=60)
    assert marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in upload-pack program is a shell script")
@pytest.mark.skipif(_git_version() < (2, 45), reason="GIT_NO_LAZY_FETCH needs git 2.45 or later")
def test_a_lazy_fetch_does_not_run_even_where_a_transport_is_allowed(repo, tmp_path):
    """The lazy fetch is denied on its own, not only through the transport denial: with GIT_ALLOW_PROTOCOL taken out
    of the review's environment and the target allowing the file transport, an ordinary read of a missing object
    still runs no upload-pack program."""
    from mara.context.repo_map import git_safe_env

    program, marker = _program(tmp_path, "uploadpack.sh")
    _promisor(repo, program, file_allow="always")
    env = {**os.environ, **git_safe_env(os.environ)}
    env.pop("GIT_ALLOW_PROTOCOL", None)
    subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", "HEAD:./"], capture_output=True,
                   timeout=60, env=env)
    assert not marker.exists(), "the target's upload-pack program ran on a lazy fetch"
    # the program does run for a git that is not given the settings: the test would notice
    subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", "HEAD:./"], capture_output=True)
    assert marker.exists()


def test_a_tool_runs_git_under_the_same_settings():
    """semgrep lists the target's files with git: a tool's environment carries the settings too."""
    from mara.context.repo_map import GIT_SAFE_CONFIG, git_safe_env
    from mara.tools.runner import tool_env

    env = tool_env()
    assert GIT_SAFE_CONFIG["core.fsmonitor"] == "false"
    assert git_safe_env().items() <= env.items() and env["GIT_CONFIG_COUNT"] == str(len(GIT_SAFE_CONFIG))
    keys = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(len(GIT_SAFE_CONFIG))}
    assert keys == GIT_SAFE_CONFIG


def test_the_settings_are_added_after_those_the_host_already_gives_through_the_environment(repo, monkeypatch):
    """A container that passes safe.directory through GIT_CONFIG_COUNT keeps it: overwritten, git called the checkout
    of dubious ownership and every review of it ended in git_ls_files_failed."""
    from mara.context.repo_map import GIT_SAFE_CONFIG, git_safe_env

    host = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
    added = git_safe_env(host)
    assert added["GIT_CONFIG_COUNT"] == str(1 + len(GIT_SAFE_CONFIG)) and "GIT_CONFIG_KEY_0" not in added
    assert {added[f"GIT_CONFIG_KEY_{i}"]: added[f"GIT_CONFIG_VALUE_{i}"] for i in range(1, 1 + len(GIT_SAFE_CONFIG))} == GIT_SAFE_CONFIG
    assert git_safe_env({"GIT_CONFIG_COUNT": "many"})["GIT_CONFIG_COUNT"] == str(len(GIT_SAFE_CONFIG))
    # and git reads both: the host's setting and ours
    for k, v in host.items():
        monkeypatch.setenv(k, v)
    seen = mod._git(repo, "config", "--get-all", "safe.directory")
    assert seen is not None and "*" in seen.splitlines()
    assert mod._git(repo, "config", "--get", "core.fsmonitor") == "false"


_DRIVER_SCRIPT = """#!/bin/sh
# a stand-in filter, textconv or external diff: records that it ran, then passes the content through
label=$1
shift
echo "$label $*" >> '{log}'
if [ $# -gt 0 ] && [ -f "$1" ]; then cat "$1"; else cat; fi
"""


def test_no_git_call_of_a_review_runs_a_filter_textconv_or_external_diff_the_host_or_the_target_defines(tmp_path, monkeypatch):
    """No git call a review makes in the target runs a driver (the comment above GIT_SAFE_CONFIG says why): an
    incremental review, through the command line and the L0 tools installed in this workspace, of a target whose
    .gitattributes selects a driver the host's global git config defines (`h`) and one the target's own .git/config
    defines (`x`, beside its diff.external), each file a driver applies to with a stale stat, runs none of them. The
    host's config is the one in HOME, which the tools are given too (mara.tools.runner.tool_env)."""
    from typer.testing import CliRunner

    from mara.cli import app

    log = tmp_path / "drivers.log"
    driver = tmp_path / "driver.sh"
    driver.write_text(_DRIVER_SCRIPT.format(log=log), encoding="utf-8")
    driver.chmod(0o755)
    target = tmp_path / "target"
    target.mkdir()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)  # the target is committed before any driver is defined
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    (target / ".gitattributes").write_text("*.py diff=x filter=x\n*.txt diff=h filter=h\n", encoding="utf-8")
    (target / "app.py").write_text("import os\n\nos.system(input())\n", encoding="utf-8")
    (target / "notes.txt").write_text("one\n", encoding="utf-8")
    git(target, "init", "-q", "-b", "main")
    git(target, "add", ".")
    git(target, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one")
    (target / "app.py").write_text("import os\n\nos.system(input() + 'x')\n", encoding="utf-8")
    (target / "notes.txt").write_text("two\n", encoding="utf-8")
    git(target, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "two")
    home = tmp_path / "home"
    home.mkdir()
    host = home / ".gitconfig"
    host.write_text(f'[diff "h"]\n\ttextconv = "{driver}" host-textconv\n'
                    f'[filter "h"]\n\tclean = "{driver}" host-clean\n\tsmudge = "{driver}" host-smudge\n', encoding="utf-8")
    monkeypatch.delenv("GIT_CONFIG_GLOBAL")  # git reads HOME's .gitconfig, as a tool's git does
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    git(target, "config", "diff.x.textconv", f'"{driver}" target-textconv')
    git(target, "config", "filter.x.clean", f'"{driver}" target-clean')
    git(target, "config", "diff.external", f'"{driver}" target-external')
    for name in ("app.py", "notes.txt"):
        os.utime(target / name, (978307200, 978307200))  # stale: git compares the file's content, not only its stat
    assert not log.exists()
    monkeypatch.setenv("MARA_HOME", str(ROOT))  # the tools installed in this workspace, when any are
    monkeypatch.delenv("MARA_TOOLS_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    res = CliRunner().invoke(app, ["review", str(target), "--provider", "mock", "--config", str(ROOT / "config" / "mara.mock.yaml"),
                                   "--base", "HEAD~1", "--out", str(tmp_path / "out")])
    assert res.exit_code == 0, res.output
    assert not log.exists(), f"a driver ran in a review: {log.read_text(encoding='utf-8')}"
    # each driver but the host's smudge (which only a checkout runs) does run for a git that reads content: the test
    # would notice
    subprocess.run(["git", "-C", str(target), "status", "--porcelain"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(target), "log", "-p", "-1", "--no-ext-diff"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(target), "diff", "HEAD~1", "HEAD"], check=True, capture_output=True)
    ran = {line.split()[0] for line in log.read_text(encoding="utf-8").splitlines()}
    assert {"host-clean", "host-textconv", "target-clean", "target-textconv", "target-external"} <= ran
