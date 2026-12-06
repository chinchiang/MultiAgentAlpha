"""The credential guard (GLOSSARY.md, tests/conftest.py): whoever starts pytest, a test sees no GitHub token or gh
login, no key variable and no credential of the AWS chain, and a gh it reaches is the guard's, which refuses every
call. The outer test runs pytest as a child, with the suite's conftest loaded as a plugin, over a test of its own, in
an environment it builds as a caller holding every credential would (tests/SEAMS.md, "The credential guard")."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="the guard's gh is a shell script; CI runs no Windows job")

# The variables of the credential sources, written from the sources and not from the guard, so that a name the guard
# drops fails here: gh's tokens (gh help environment), the AWS chain's (the providers of botocore.credentials and the
# profile variables of botocore's session), and the Anthropic SDK's credential chain's (anthropic 1.11.0, as
# tools/dev-requirements.txt locks it, lib/credentials: the key, the token, the profile, workload identity federation;
# and lib/bedrock's bearer token, which botocore reads too). The SDK's config directory, ANTHROPIC_CONFIG_DIR, is not
# removed but pointed elsewhere, as GH_CONFIG_DIR is.
GITHUB_VARIABLES = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
AWS_VARIABLES = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                 "AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_FILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE",
                 "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                 "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
ANTHROPIC_SDK_VARIABLES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID",
                           "ANTHROPIC_ORGANIZATION_ID", "ANTHROPIC_IDENTITY_TOKEN", "ANTHROPIC_IDENTITY_TOKEN_FILE",
                           "ANTHROPIC_SERVICE_ACCOUNT_ID", "AWS_BEARER_TOKEN_BEDROCK")

INNER = '''
import json, os, subprocess
from pathlib import Path

NAMES = json.loads(os.environ["GUARD_TEST_NAMES"])


def test_what_a_test_sees(monkeypatch):
    seen = {}
    seen["variables"] = sorted(n for n in NAMES if n in os.environ)
    gh_config = Path(os.environ.get("GH_CONFIG_DIR", Path.home() / ".config" / "gh"))
    seen["gh_login"] = sorted(p.name for p in gh_config.iterdir()) if gh_config.is_dir() else []
    gh = subprocess.run(["gh", "--version"], capture_output=True, text=True)
    seen["gh"] = [gh.returncode, (gh.stdout + gh.stderr).strip()]
    import boto3
    try:
        seen["aws"] = repr(boto3.Session().get_credentials())
    except Exception as e:
        seen["aws"] = f"{type(e).__name__}: {e}"
    seen["metadata_disabled"] = os.environ.get("AWS_EC2_METADATA_DISABLED")
    import anthropic
    try:
        client = anthropic.Anthropic()
        found = client.api_key or client.auth_token or client.credentials
        seen["anthropic"] = repr(found) if found else "None"
    except anthropic.CredentialsError as e:
        seen["anthropic"] = f"CredentialsError: {e}"
    monkeypatch.setenv("GEMINI_API_KEY", "set-in-the-test")
    seen["monkeypatched"] = os.environ.get("GEMINI_API_KEY")
    seen["guard_dir"] = str(gh_config.parent)
    Path(os.environ["GUARD_TEST_OUT"]).write_text(json.dumps(seen))
'''


def _what_a_test_sees(tmp_path: Path, names: set[str], cwd: Path | None = None) -> dict:
    """Run INNER as a test of its own, under the suite's conftest, as a caller holding every credential would: each of
    `names` set, gh's config directory, the AWS chain's files, the boto config and the Anthropic SDK's config directory
    all pointing at files of a home that hold a login, keys or a profile, the instance metadata lookup on, and a gh of
    the caller's own first on PATH, one that succeeds and says whose it is (so no real gh runs, guard or no guard); what
    the test saw. The Anthropic profile is checked to be one the SDK takes, so the test's CredentialsError means the
    guard. The child starts in `cwd`, `tmp_path` when not given."""
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    keys = "aws_access_key_id = AKIAEXAMPLEEXAMPLE\naws_secret_access_key = example-secret\n"
    (home / ".aws" / "credentials").write_text("[default]\n" + keys, encoding="utf-8")
    (home / ".aws" / "config").write_text("[default]\n" + keys, encoding="utf-8")
    (home / ".aws" / "ec2-credentials").write_text("AWSAccessKeyId=AKIAEXAMPLEEXAMPLE\nAWSSecretKey=example-secret\n",
                                                   encoding="utf-8")
    (home / ".boto").write_text("[Credentials]\n" + keys, encoding="utf-8")
    (home / ".config" / "gh").mkdir(parents=True)
    (home / ".config" / "gh" / "hosts.yml").write_text("github.com:\n    oauth_token: gho_example\n    user: someone\n",
                                                       encoding="utf-8")
    anthropic_dir = home / ".config" / "anthropic"
    for part, body in (("configs", {"authentication": {"type": "user_oauth"}}),
                       ("credentials", {"type": "oauth_token", "access_token": "sk-ant-oat-example"})):
        (anthropic_dir / part).mkdir(parents=True)
        (anthropic_dir / part / "default.json").write_text(json.dumps(body), encoding="utf-8")
        (anthropic_dir / part / "default.json").chmod(0o644 if part == "configs" else 0o600)  # the SDK refuses wider
    takes = subprocess.run([sys.executable, "-c", "import anthropic; print(type(anthropic.Anthropic().credentials).__name__)"],
                           env={k: v for k, v in os.environ.items() if not k.startswith("ANTHROPIC_")}
                           | {"HOME": str(home), "ANTHROPIC_CONFIG_DIR": str(anthropic_dir)},
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert takes.stdout.strip() == "CredentialsFile", "the SDK does not take the caller's profile: " + takes.stdout + takes.stderr
    (tmp_path / "caller-bin").mkdir()
    (tmp_path / "caller-bin" / "gh").write_text("#!/bin/sh\necho the caller's gh\n", encoding="utf-8")
    (tmp_path / "caller-bin" / "gh").chmod(0o755)
    (tmp_path / "test_inner.py").write_text(INNER, encoding="utf-8")
    out = tmp_path / "seen.json"
    env = {**os.environ, **dict.fromkeys(names, "set-by-the-caller"), "HOME": str(home),
           "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT)]),
           "AWS_CREDENTIAL_FILE": str(home / ".aws" / "ec2-credentials"),
           "GH_CONFIG_DIR": str(home / ".config" / "gh"), "AWS_CONFIG_FILE": str(home / ".aws" / "config"),
           "AWS_SHARED_CREDENTIALS_FILE": str(home / ".aws" / "credentials"), "BOTO_CONFIG": str(home / ".boto"),
           "ANTHROPIC_CONFIG_DIR": str(anthropic_dir),
           "AWS_EC2_METADATA_DISABLED": "false",
           "PATH": str(tmp_path / "caller-bin") + os.pathsep + os.environ.get("PATH", ""),
           "GUARD_TEST_NAMES": json.dumps(sorted(names)), "GUARD_TEST_OUT": str(out)}
    cp = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.conftest",
                         "--rootdir", str(tmp_path), str(tmp_path / "test_inner.py")],
                        cwd=cwd or tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert cp.returncode == 0, cp.stdout[-2000:] + cp.stderr[-2000:]
    return json.loads(out.read_text(encoding="utf-8"))


@POSIX_ONLY
def test_a_test_sees_no_credential_the_caller_holds(tmp_path):
    from tests import conftest

    seen = _what_a_test_sees(tmp_path, {*GITHUB_VARIABLES, *AWS_VARIABLES, *ANTHROPIC_SDK_VARIABLES, *conftest.CREDENTIAL_VARIABLES})
    assert seen["variables"] == [], "a credential variable of the caller reached the test"
    assert seen["gh_login"] == [], "gh's login of the caller's home reached the test"
    assert seen["gh"][0] != 0 and "a test reached the real gh" in seen["gh"][1], f"the gh a test reached: {seen['gh']}"
    assert seen["aws"] == "None", "the AWS chain found a credential: " + seen["aws"]
    assert seen["metadata_disabled"] == "true", "the AWS instance metadata lookup is not turned off"
    assert seen["anthropic"].startswith("CredentialsError: "), "the Anthropic SDK found a credential: " + seen["anthropic"]
    assert seen["monkeypatched"] == "set-in-the-test", "a variable a test sets is not seen"
    assert not Path(seen["guard_dir"]).exists(), "the guard's directory outlives the run"


@POSIX_ONLY
def test_a_script_run_with_no_gh_of_its_own_meets_the_guards_gh(tmp_path, monkeypatch, capsys):
    """Never run where tests/conftest.py has no guard: there the real gh posts, as the developer (tests/SEAMS.md)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import governance_weekly

    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    assert governance_weekly.main(["--repo", "org/private", "--config", str(ROOT / "config" / "mara.mock.yaml"),
                                   "--date", "2026-11-26"]) == 1
    assert "a test reached the real gh: gh label create governance-check" in capsys.readouterr().err


def _named_key_variables(config_dir: Path) -> set[str]:
    """Each api_key_env the configs below `config_dir` name, its local/ left out (ignored by git, the guard reads it)."""
    import yaml

    return {m["api_key_env"] for p in sorted((*config_dir.rglob("*.yaml"), *config_dir.rglob("*.yml")))
            if (config_dir / "local") not in p.parents
            for m in (yaml.safe_load(p.read_text(encoding="utf-8")) or {}).get("models") or []
            if isinstance(m, dict) and m.get("api_key_env")}


def test_the_guard_removes_every_variable_of_the_credential_sources():
    from mara import model_eval
    from mara.credentials import VENDOR_KEY_ENV
    from tests import conftest

    named = _named_key_variables(ROOT / "config")
    key_variables = {*named, *VENDOR_KEY_ENV.values(), model_eval.GARAK_KEY_ENV, model_eval.ANTHROPIC_KEY_ENV}
    assert named, "no config below config/ names an api_key_env: the scan reads nothing"
    assert key_variables - set(conftest.CREDENTIAL_VARIABLES) == set(), "a key variable MARA reads is left to the tests"
    assert {*GITHUB_VARIABLES, *AWS_VARIABLES} - set(conftest.CREDENTIAL_VARIABLES) == set(), \
        "a variable of gh or of the AWS chain is left to the tests"
    assert set(ANTHROPIC_SDK_VARIABLES) - set(conftest.CREDENTIAL_VARIABLES) == set(), \
        "a variable of the Anthropic SDK's credential chain is left to the tests"


@POSIX_ONLY
def test_a_key_variable_only_a_local_config_names_is_removed_too(tmp_path):
    """A config of the pytest root's config/local/ (ignored by git, the owner's own) names a key variable no config
    outside config/local/ names: the guard reads it there and removes that variable as well, with no list to extend."""
    local = tmp_path / "config" / "local"
    local.mkdir(parents=True)
    (local / "mara.owner.yaml").write_text("models:\n  - name: owner-reviewer\n    api_key_env: OWNER_ONLY_GATEWAY_KEY\n",
                                           encoding="utf-8")
    seen = _what_a_test_sees(tmp_path, {"OWNER_ONLY_GATEWAY_KEY"})
    assert seen["variables"] == [], "a key variable a local config names reached the test"


@POSIX_ONLY
@pytest.mark.parametrize("relative", [False, True], ids=["absolute gitdir", "relative gitdir"])
def test_in_a_worktree_the_main_checkouts_local_configs_are_read(tmp_path, relative):
    """The pytest root is a git worktree (scripts/mutate.py and scripts/red_on_base.py run there), which has no
    config/local/ of its own: the guard follows its .git file to the main checkout and reads that one's."""
    main = tmp_path / "main-checkout"
    (main / "config" / "local").mkdir(parents=True)
    (main / "config" / "local" / "mara.owner.yaml").write_text(
        "models:\n  - name: owner-reviewer\n    api_key_env: OWNER_ONLY_GATEWAY_KEY\n", encoding="utf-8")
    gitdir = main / ".git" / "worktrees" / "wt"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    # tmp_path, the child's --rootdir, is the worktree; git writes the gitdir relative with worktree.useRelativePaths
    (tmp_path / ".git").write_text(f"gitdir: {gitdir.relative_to(tmp_path) if relative else gitdir}\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"  # started away from the root, a relative gitdir read from the cwd would miss
    elsewhere.mkdir()
    seen = _what_a_test_sees(tmp_path, {"OWNER_ONLY_GATEWAY_KEY"}, cwd=elsewhere)
    assert seen["variables"] == [], "a key variable the main checkout's local config names reached a test in a worktree"


@pytest.mark.parametrize("data, said", [(b"models: [unclosed\n", "cannot read"), (b"- just\n- a list\n", "is not a mapping"),
                                        (b"models: 5\n", "models is not a list"), (b"models: [\xff]\n", "cannot read")],
                         ids=["unparseable", "a list", "models not a list", "not UTF-8"])
def test_a_local_config_the_guard_cannot_read_stops_pytest_with_a_line_naming_it(tmp_path, data, said):
    """A local config the guard cannot read for its key variables is a pytest.UsageError naming the file: skipped, it
    could leave its key to the tests."""
    from tests import conftest

    (tmp_path / "config" / "local").mkdir(parents=True)
    (tmp_path / "config" / "local" / "broken.yml").write_bytes(data)
    with pytest.raises(pytest.UsageError, match=r"^credential guard: ") as raised:
        conftest.local_key_variables(tmp_path)
    assert "broken.yml" in str(raised.value) and said in str(raised.value), str(raised.value)


def test_the_list_is_held_to_the_configs_below_config_and_not_to_a_local_one(tmp_path):
    """The list is held to the key variables the configs below config/ but its local/ name; local/ (ignored by git) is
    the guard's own read at run time, so a variable only a local config names does not have to join the list."""
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "a.yaml").write_text("models:\n  - {name: a, api_key_env: TRACKED_KEY}\n", encoding="utf-8")
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "b.yaml").write_text("models:\n  - {name: b, api_key_env: OWNER_ONLY_KEY}\n", encoding="utf-8")
    assert _named_key_variables(tmp_path) == {"TRACKED_KEY"}
