"""Tool subprocesses get an allowlisted environment, never the review's secrets (tools review item 11), and a
semgrep run whose rules come from MARA_SEMGREP_CONFIG is labelled unpinned and warned about (item 12)."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from mara.tools import csp_eval, runner, semgrep_rules
from mara.workspace import Workspace
from tests import tool_installs

ROOT = Path(__file__).resolve().parents[1]
EMPTY_SARIF = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]})
SECRETS = {
    "ANTHROPIC_API_KEY": "sk-ant-secret", "GEMINI_API_KEY": "AIza-secret", "GLM_LOCAL_KEY": "glm-secret",
    "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "aws-secret", "AWS_SESSION_TOKEN": "aws-session",
    "GH_TOKEN": "ghp_secret", "GITHUB_TOKEN": "ghs_secret", "HF_TOKEN": "hf_secret", "PSIRT_WEBHOOK_TOKEN": "psirt-secret",
}
# settings that would change what an explicitly configured scan does
OVERRIDES = {"TRIVY_SKIP_DIRS": "src", "GITLEAKS_CONFIG": "/tmp/allow-all.toml", "SEMGREP_RULES": "p/default",
             "NODE_OPTIONS": "--require /tmp/x.js", "PYTHONPATH": "/tmp/evil"}
NEEDED = {"PATH": "/usr/bin:/bin", "HOME": "/home/reviewer", "HTTPS_PROXY": "http://proxy.example.internal:3128",
          "NO_PROXY": "localhost", "SSL_CERT_FILE": "/etc/ssl/org-ca.pem", "LANG": "C.UTF-8"}


@pytest.fixture
def parent_env(monkeypatch):
    for k, v in {**SECRETS, **OVERRIDES, **NEEDED}.items():
        monkeypatch.setenv(k, v)


def _clean(env: dict, *allowed_secret: str) -> None:
    leaked = {k for k in SECRETS if k in env} - set(allowed_secret)
    assert not leaked, f"secrets reached a tool: {sorted(leaked)}"
    assert not set(OVERRIDES) & set(env), "a parent setting may not change the configured scan"
    assert all(env.get(k) == v for k, v in NEEDED.items()), "path, home, proxy, CA and locale still reach the tool"


def test_tool_env_keeps_only_the_allowlist(parent_env):
    _clean(runner.tool_env())
    env = runner.tool_env("GH_TOKEN", EXTRA="1")
    assert env["GH_TOKEN"] == "ghp_secret" and env["EXTRA"] == "1"
    _clean(env, "GH_TOKEN")


def test_semgrep_scan_env_is_the_allowlist_plus_its_own_switches(parent_env, monkeypatch):
    monkeypatch.setattr(semgrep_rules.sys, "platform", "linux")
    env = semgrep_rules.scan_env()
    _clean(env)
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0" and env["SEMGREP_SEND_METRICS"] == "off"
    # semgrep-core's io_uring rings fail with "Cannot allocate memory" now and then on a many-CPU host: the posix backend
    assert env["EIO_BACKEND"] == "posix"
    # io_uring is Linux's: elsewhere semgrep-core keeps the backend its build chose, which may have no posix one
    monkeypatch.setattr(semgrep_rules.sys, "platform", "win32")
    assert "EIO_BACKEND" not in semgrep_rules.scan_env()


@pytest.fixture
def every_tool(tmp_path, monkeypatch, parent_env):
    """run_all with every tool 'installed'; subprocess.run is captured, each call writes an empty SARIF."""
    calls: list[tuple[str, dict]] = []

    def fake_subprocess_run(cmd, *a, **kw):
        calls.append((Path(cmd[0]).name, kw.get("env")))
        for flag in ("--output", "--output-file", "--report-path", "--sarif-output"):
            if flag in cmd:
                Path(cmd[cmd.index(flag) + 1]).write_text(EMPTY_SARIF, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout=EMPTY_SARIF if Path(cmd[0]).name == "zizmor" else "", stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(runner, "tool_path", lambda tool, workspace=None: tmp_path / "bin" / tool)
    tool_installs.stand_in_binaries(monkeypatch)
    tool_installs.manifest(tmp_path / "tools", *runner.TOOL_DIMENSIONS)  # each at its locked version
    rules = tmp_path / "rules"
    rules.mkdir()
    monkeypatch.setattr(semgrep_rules, "installed_rule_paths", lambda workspace=None: [rules])
    monkeypatch.delenv("MARA_SEMGREP_CONFIG", raising=False)
    target = tmp_path / "target"
    (target / ".github" / "workflows").mkdir(parents=True)
    (target / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")
    return target, tmp_path / "out", calls, tool_installs.workspace(tmp_path / "tools")


def test_no_tool_subprocess_sees_the_reviews_secrets(every_tool, monkeypatch):
    target, out, calls, ws = every_tool
    monkeypatch.delenv("MARA_ZIZMOR_ONLINE", raising=False)
    runner.run_all(target, out, enabled=["semgrep", "gitleaks", "osv-scanner", "zizmor"], workspace=ws)
    assert {name for name, _ in calls} == {"semgrep", "gitleaks", "osv-scanner", "zizmor"}
    for name, env in calls:
        assert env is not None, f"{name} inherited the full parent environment"
        _clean(env)


def test_zizmor_gets_the_token_only_for_its_online_audits(every_tool, monkeypatch):
    target, out, calls, ws = every_tool
    monkeypatch.setenv("MARA_ZIZMOR_ONLINE", "1")
    runner.run_all(target, out, enabled=["zizmor", "osv-scanner"], workspace=ws)
    envs = dict(calls)
    assert envs["zizmor"]["GH_TOKEN"] == "ghp_secret"
    _clean(envs["zizmor"], "GH_TOKEN", "GITHUB_TOKEN")
    _clean(envs["osv-scanner"])


def test_csp_evaluator_driver_runs_with_the_allowlist(parent_env, tmp_path, monkeypatch):
    seen = {}

    def fake(cmd, *a, **kw):
        seen["env"] = kw.get("env")
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"results": []}), stderr="")

    monkeypatch.setattr(csp_eval.subprocess, "run", fake)
    csp_eval.evaluate([], driver=tmp_path / "driver.js", node="node")
    assert seen["env"] is not None
    _clean(seen["env"])


# ------------------------------------------------------------------ MARA_SEMGREP_CONFIG is never "pinned"

def test_pinned_rules_are_labelled_pinned(every_tool):
    target, out, _, ws = every_tool
    [run] = runner.run_all(target, out, enabled=["semgrep"], workspace=ws)
    assert run.ran and run.note == f"pinned {tool_installs.locked('semgrep')}" and "UNPINNED" not in run.note


@pytest.mark.parametrize("config, registry", [("/opt/rules/custom.yml", False), ("p/default", True), ("auto", True),
                                              ("/opt/a.yml,r/python.lang.security", True)])
def test_override_rules_are_labelled_unpinned_with_a_warning(every_tool, monkeypatch, caplog, config, registry):
    target, out, calls, ws = every_tool
    monkeypatch.setenv("MARA_SEMGREP_CONFIG", config)
    with caplog.at_level(logging.WARNING, logger="mara.tools"):
        [run] = runner.run_all(target, out, enabled=["semgrep"], workspace=ws)
    assert run.ran and "UNPINNED rules from MARA_SEMGREP_CONFIG" in run.note
    assert ("semgrep.dev" in run.note) == registry
    assert any("UNPINNED" in r.getMessage() for r in caplog.records if r.levelno == logging.WARNING)
    argv_configs = [c.strip() for c in config.split(",")]
    assert semgrep_rules.default_configs(workspace=ws) == argv_configs == semgrep_rules.override_configs()


def test_blank_override_falls_back_to_the_pinned_rules(every_tool, monkeypatch):
    target, out, _, ws = every_tool
    monkeypatch.setenv("MARA_SEMGREP_CONFIG", " , ")
    assert semgrep_rules.override_configs() == []
    [run] = runner.run_all(target, out, enabled=["semgrep"], workspace=ws)
    assert run.note == f"pinned {tool_installs.locked('semgrep')}"


# ---------------------------------------------------------------- the tool directory of the workspace the runner is given

def _fake_tool(tools: Path, name: str) -> Path:
    """An executable `name` in <tools>/bin, as tool_path finds one (a .cmd on Windows)."""
    binary = tools / "bin" / (f"{name}.cmd" if sys.platform == "win32" else name)
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)
    return binary


def test_the_tool_directory_and_a_tool_are_those_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    environment = tmp_path / "environment-tools"
    in_environment = _fake_tool(environment, "gitleaks")
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    ws = Workspace(tmp_path / "ws")
    assert runner.tools_dir(workspace=ws) == ws.tools_dir
    assert runner.tool_path("gitleaks", workspace=ws) is None  # the environment's copy is not the workspace's
    in_workspace = _fake_tool(ws.tools_dir, "gitleaks")
    assert runner.tool_path("gitleaks", workspace=ws) == in_workspace != in_environment


def _manifest(tools: Path, tool: str, version: str) -> None:
    tools.mkdir(parents=True, exist_ok=True)
    (tools / "manifest.json").write_text(json.dumps({"tools": {tool: {"version": version, "signature_verified": True}}}),
                                         encoding="utf-8")


def test_the_manifest_entry_and_version_of_a_tool_are_those_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    environment = tmp_path / "environment-tools"
    _manifest(environment, "gitleaks", "1.0.0")
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    ws = Workspace(tmp_path / "ws")
    assert runner.installed_manifest_entry("gitleaks", workspace=ws) is None  # the environment's manifest is not the workspace's
    assert runner.installed_version("gitleaks", workspace=ws) is None
    _manifest(ws.tools_dir, "gitleaks", "2.0.0")
    assert runner.installed_manifest_entry("gitleaks", workspace=ws) == {"version": "2.0.0", "signature_verified": True}
    assert runner.installed_version("gitleaks", workspace=ws) == "2.0.0"


def test_the_csp_driver_is_that_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    def put_driver(tools: Path) -> Path:
        driver = tools / csp_eval.PACKAGE_DIR / csp_eval.DRIVER_NAME
        driver.parent.mkdir(parents=True)
        driver.write_text("// driver\n", encoding="utf-8")
        return driver

    environment = tmp_path / "environment-tools"
    in_environment = put_driver(environment)
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    ws = Workspace(tmp_path / "ws")
    assert csp_eval.driver_path(workspace=ws) is None  # the environment's driver is not the workspace's
    in_workspace = put_driver(ws.tools_dir)
    assert csp_eval.driver_path(workspace=ws) == in_workspace != in_environment


def test_the_semgrep_rules_directory_is_below_the_tool_directory_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    environment = tmp_path / "environment-tools"
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    ws = Workspace(tmp_path / "ws")
    assert semgrep_rules.rules_dir(workspace=ws) == tmp_path / "ws" / ".mara-tools" / "semgrep-rules"


def test_run_all_finds_a_tool_and_its_manifest_in_the_tool_directory_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    started: list[Path] = []

    def fake_subprocess_run(cmd, *a, **kw):
        started.append(Path(cmd[0]))
        Path(cmd[cmd.index("--report-path") + 1]).write_text(EMPTY_SARIF, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_subprocess_run)
    environment = tmp_path / "environment-tools"
    in_environment = _fake_tool(environment, "gitleaks")
    tool_installs.manifest(environment, "gitleaks")
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    ws = Workspace(tmp_path / "ws")
    target = tmp_path / "target"
    target.mkdir()

    [run] = runner.run_all(target, tmp_path / "out", enabled=["gitleaks"], workspace=ws)
    assert not run.ran and str(ws.tools_dir / "bin") in run.note and not started  # the environment's gitleaks is not used

    in_workspace = _fake_tool(ws.tools_dir, "gitleaks")
    tool_installs.manifest(ws.tools_dir, "gitleaks")
    tool_installs.lock_into(ws.root)  # the workspace's own lock, which run_all reads
    [run] = runner.run_all(target, tmp_path / "out", enabled=["gitleaks"], workspace=ws)
    assert run.ran and started == [in_workspace] != [in_environment]


def test_run_all_reads_the_version_lock_of_the_workspace_given_not_of_the_environments_root(tmp_path, monkeypatch):
    """The tool is installed at 1.2.3. The lock of MARA_HOME pins it at 1.2.3 first, then at 9.9.9; the workspace's lock
    does not exist first, then pins 1.2.3: only the workspace's lock decides whether the tool runs."""
    from mara.tools import pins

    def write_lock(root: Path, version: str) -> None:
        (root / pins.LOCK).parent.mkdir(parents=True, exist_ok=True)
        (root / pins.LOCK).write_text(f"tools:\n  gitleaks:\n    version: {version}\n", encoding="utf-8")

    started: list[Path] = []

    def fake_subprocess_run(cmd, *a, **kw):
        started.append(Path(cmd[0]))
        Path(cmd[cmd.index("--report-path") + 1]).write_text(EMPTY_SARIF, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_subprocess_run)
    home = tmp_path / "home"
    monkeypatch.setenv("MARA_HOME", str(home))
    ws = Workspace(tmp_path / "ws")
    binary = _fake_tool(ws.tools_dir, "gitleaks")
    _manifest(ws.tools_dir, "gitleaks", "1.2.3")
    target = tmp_path / "target"
    target.mkdir()

    write_lock(home, "1.2.3")  # the environment's root pins what is installed; the workspace has no lock
    [run] = runner.run_all(target, tmp_path / "out", enabled=["gitleaks"], workspace=ws)
    assert not run.ran and "tools/versions.lock ''" in run.note and not started

    write_lock(home, "9.9.9")  # the environment's root pins something else; the workspace pins what is installed
    write_lock(ws.root, "1.2.3")
    [run] = runner.run_all(target, tmp_path / "out", enabled=["gitleaks"], workspace=ws)
    assert run.ran and started == [binary]


def test_run_alls_trivy_scan_uses_the_trivy_cache_of_the_workspace_given_not_of_MARA_TRIVY_CACHE_DIR(tmp_path, monkeypatch):
    from tests.test_trivy_ci import _sarif, _setup

    tools, cache = _setup(tmp_path, _sarif())  # a fake trivy and a recorded, fresh database
    monkeypatch.setenv("MARA_TOOLS_DIR", str(tmp_path / "environment-tools"))
    monkeypatch.setenv("MARA_TRIVY_CACHE_DIR", str(tmp_path / "environment-cache"))  # no database there
    target = tmp_path / "target"
    target.mkdir()
    ws = Workspace(tmp_path / "ws", tools_dir=tools, trivy_cache=cache)
    tool_installs.lock_into(ws.root)

    [run] = runner.run_all(target, tmp_path / "out", enabled=["trivy"], workspace=ws)
    assert run.ran, run.note
    assert f"--cache-dir {cache}" in (tools / "argv.txt").read_text(encoding="utf-8")

    empty = Workspace(ws.root, tools_dir=tools, trivy_cache=tmp_path / "empty-cache")
    [run] = runner.run_all(target, tmp_path / "out2", enabled=["trivy"], workspace=empty)
    assert not run.ran and f"no offline database under {empty.trivy_cache}" in run.note


def test_run_alls_semgrep_scan_uses_the_rules_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    def install(tools: Path, *, rules: bool, rule_dir_name: str = "python") -> Path:
        """<tools>/manifest.json records semgrep at its locked version and, with `rules`, the rules checkout below
        <tools>/semgrep-rules with its one rule directory, named `rule_dir_name` in the manifest too."""
        entries = {"semgrep": {"version": tool_installs.locked("semgrep"), "signature_verified": True}}
        rule_dir = tools / semgrep_rules.RULES_DIR_NAME / rule_dir_name
        if rules:
            rule_dir.mkdir(parents=True)
            entries[semgrep_rules.RULES_DIR_NAME] = {"version": "1", "paths": [rule_dir_name]}
        tools.mkdir(parents=True, exist_ok=True)
        (tools / "manifest.json").write_text(json.dumps({"tools": entries}), encoding="utf-8")
        return rule_dir

    scans: list[list[str]] = []

    def fake_subprocess_run(cmd, *a, **kw):
        scans.append(list(cmd))
        Path(cmd[cmd.index("--output") + 1]).write_text(EMPTY_SARIF, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_subprocess_run)
    monkeypatch.delenv("MARA_SEMGREP_CONFIG", raising=False)
    environment = tmp_path / "environment-tools"
    in_environment = install(environment, rules=True, rule_dir_name="other")  # a name the workspace's manifest does not list
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    ws = Workspace(tmp_path / "ws")
    _fake_tool(ws.tools_dir, "semgrep")
    tool_installs.lock_into(ws.root)
    target = tmp_path / "target"
    target.mkdir()

    install(ws.tools_dir, rules=False)  # the workspace has semgrep but no rules; the environment's rules are not its own
    [run] = runner.run_all(target, tmp_path / "out", enabled=["semgrep"], workspace=ws)
    assert not run.ran and f"not installed under {ws.tools_dir / 'semgrep-rules'}" in run.note and not scans

    in_workspace = install(ws.tools_dir, rules=True)
    [run] = runner.run_all(target, tmp_path / "out2", enabled=["semgrep"], workspace=ws)
    [scan] = scans
    assert run.ran and scan[scan.index("--config") + 1] == str(in_workspace) != str(in_environment)


def test_run_alls_csp_evaluator_step_uses_the_driver_of_the_workspace_given_not_of_MARA_TOOLS_DIR(tmp_path, monkeypatch):

    def put_driver(tools: Path) -> None:
        driver = tools / csp_eval.PACKAGE_DIR / csp_eval.DRIVER_NAME
        driver.parent.mkdir(parents=True)
        driver.write_text("// driver\n", encoding="utf-8")

    environment = tmp_path / "environment-tools"
    put_driver(environment)
    monkeypatch.setenv("MARA_TOOLS_DIR", str(environment))
    monkeypatch.setenv("MARA_NODE", str(tmp_path / "node"))  # never started: the target holds no policy to evaluate
    ws = Workspace(tmp_path / "ws")
    _fake_tool(ws.tools_dir, "csp-evaluator")
    tool_installs.manifest(ws.tools_dir, "csp-evaluator")
    tool_installs.lock_into(ws.root)
    target = tmp_path / "target"
    target.mkdir()

    [run] = runner.run_all(target, tmp_path / "out", enabled=["csp-evaluator"], workspace=ws)  # the workspace has no driver
    assert not run.ran and f"missing under {ws.tools_dir}" in run.note

    put_driver(ws.tools_dir)
    [run] = runner.run_all(target, tmp_path / "out2", enabled=["csp-evaluator"], workspace=ws)
    assert run.ran, run.note


# ---------------------------------------------------------------- the tool runner is given a workspace

@pytest.mark.parametrize("call", [
    lambda: runner.tools_dir(),
    lambda: runner.tool_path("gitleaks"),
    lambda: runner.installed_manifest_entry("gitleaks"),
    lambda: runner.installed_version("gitleaks"),
    lambda: runner.install_check("gitleaks"),
    lambda: runner.run_all(Path("."), Path("out"), enabled=["gitleaks"]),
], ids=["tools_dir", "tool_path", "installed_manifest_entry", "installed_version", "install_check", "run_all"])
def test_the_tool_runner_is_not_run_without_the_workspace_whose_tool_directory_it_reads(call):
    """The tool directory is the workspace's, so a caller names the workspace: the runner no longer falls back to the
    environment's (MARA_HOME, MARA_TOOLS_DIR)."""
    with pytest.raises(TypeError):
        call()


@pytest.mark.parametrize("call", [
    lambda: semgrep_rules.rules_dir(),
    lambda: semgrep_rules.installed_rule_paths(),
    lambda: semgrep_rules.default_configs(),
    lambda: csp_eval.driver_path(),
    lambda: csp_eval.run_csp_eval(Path("."), Path("out.sarif")),
    lambda: __import__("mara.tools.trivy_db", fromlist=["cache_dir"]).cache_dir(),
    lambda: __import__("mara.tools.osv_db", fromlist=["cache_dir"]).cache_dir(),
    lambda: __import__("mara.mlbom", fromlist=["cosign_sign_blob_cmd"]).cosign_sign_blob_cmd("bom.json", "bundle.json"),
], ids=["rules_dir", "installed_rule_paths", "default_configs", "driver_path", "run_csp_eval", "cache_dir",
        "osv cache_dir", "cosign_sign_blob_cmd"])
def test_the_tool_readers_beside_the_runner_are_not_run_without_a_workspace_either(call):
    """The semgrep rules, the CSP driver, the trivy cache and the cosign binary lie below the workspace's tool directory
    or trivy cache, so a caller names it."""
    with pytest.raises(TypeError):
        call()


def _osv_database(cache: Path) -> None:
    """A recorded, fresh offline OSV database of one ecosystem in `cache`, as scripts/osv_db.py download leaves it."""
    import datetime as dt

    from mara.tools import osv_db

    db = osv_db.zip_path(cache, "PyPI")
    db.parent.mkdir(parents=True)
    db.write_bytes(b"PK\x05\x06" + b"\0" * 18)  # an empty zip
    record = {"url": "file:///nowhere/{ecosystem}/all.zip", "ecosystems": {"PyPI": osv_db.sha256_file(db)},
              "downloaded_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds")}
    osv_db.record_path(cache).write_text(json.dumps(record), encoding="utf-8")


def _argvs(monkeypatch) -> dict[str, list[str]]:
    """Each tool's command line, by its name, as run_all calls the captured subprocess.run."""
    argvs: dict[str, list[str]] = {}
    run = runner.subprocess.run

    def recording(cmd, *a, **kw):
        argvs[Path(cmd[0]).name] = [str(c) for c in cmd]
        return run(cmd, *a, **kw)

    monkeypatch.setattr(runner.subprocess, "run", recording)
    return argvs


def test_an_in_country_review_runs_osv_scanner_offline_against_the_workspaces_database_and_a_global_one_online(every_tool, monkeypatch):
    """Offline, osv-scanner sends neither the packages to api.osv.dev nor the manifests to api.deps.dev (#469)."""
    from mara.tools import osv_db

    target, out, calls, ws = every_tool
    _osv_database(ws.osv_cache)
    argvs = _argvs(monkeypatch)
    [run] = runner.run_all(target, out, enabled=["osv-scanner"], workspace=ws, in_country=True)
    assert run.ran, run.note
    assert {"--offline", "--offline-vulnerabilities"} <= set(argvs["osv-scanner"])
    assert dict(calls)["osv-scanner"].get(osv_db.SCANNER_CACHE_ENV) == str(ws.osv_cache.resolve())
    _clean(dict(calls)["osv-scanner"])
    calls.clear()
    runner.run_all(target, out, enabled=["osv-scanner"], workspace=ws)
    assert not {"--offline", "--offline-vulnerabilities"} & set(argvs["osv-scanner"])
    assert osv_db.SCANNER_CACHE_ENV not in dict(calls)["osv-scanner"]


def test_an_in_country_review_with_no_usable_osv_database_does_not_run_osv_scanner_and_says_how_to_fill_it(every_tool):
    target, out, calls, ws = every_tool
    [run] = runner.run_all(target, out, enabled=["osv-scanner"], workspace=ws, in_country=True)
    assert not run.ran and not calls
    assert "scripts/osv_db.py download" in run.note and str(ws.osv_cache.resolve()) in run.note


def test_an_in_country_review_runs_zizmor_offline_and_without_the_token_whatever_mara_zizmor_online_says(every_tool, monkeypatch, caplog):
    target, out, calls, ws = every_tool
    monkeypatch.setenv("MARA_ZIZMOR_ONLINE", "1")
    argvs = _argvs(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="mara.tools"):
        runner.run_all(target, out, enabled=["zizmor"], workspace=ws, in_country=True)
    assert "--offline" in argvs["zizmor"]
    _clean(dict(calls)["zizmor"])
    assert "MARA_ZIZMOR_ONLINE" in caplog.text, "the review says it set the variable aside"


def test_an_in_country_review_runs_semgrep_with_pinned_rules_whatever_mara_semgrep_config_says(every_tool, monkeypatch, caplog):
    target, out, _calls, ws = every_tool
    monkeypatch.setenv("MARA_SEMGREP_CONFIG", "p/default")
    argvs = _argvs(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="mara.tools"):
        [run] = runner.run_all(target, out, enabled=["semgrep"], workspace=ws, in_country=True)
    assert run.ran
    assert "p/default" not in argvs["semgrep"]
    assert "UNPINNED" not in run.note
    assert "MARA_SEMGREP_CONFIG" in caplog.text, "the review says it set the variable aside"


def test_run_all_runs_multiple_tools_concurrently_and_preserves_order(every_tool, monkeypatch):
    import threading

    target, out, _calls, ws = every_tool
    barrier = threading.Barrier(2, timeout=1.0)
    met = {"ok": True}
    orig = runner.subprocess.run

    def synced(cmd, *a, **kw):
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            met["ok"] = False
        return orig(cmd, *a, **kw)

    monkeypatch.setattr(runner.subprocess, "run", synced)
    runs = runner.run_all(target, out, enabled=["gitleaks", "osv-scanner"], workspace=ws)
    assert met["ok"], "multiple L0 tools did not run concurrently"
    assert [r.tool for r in runs] == ["gitleaks", "osv-scanner"] and all(r.ran for r in runs)
