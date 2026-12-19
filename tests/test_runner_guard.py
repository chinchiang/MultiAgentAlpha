"""Exercise the production hosted job with a fake GitHub API and Linux layout checks without credentials."""
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts import runner_guard as guard

FLOW = Path(__file__).resolve().parents[1] / ".github/workflows/production.yml"


@pytest.mark.parametrize("fault", ["", "app", "head", "workflow", "pending", "self", "tag", "denied"])
def test_hosted_guard(tmp_path, fault):
    job = yaml.safe_load(FLOW.read_text())["jobs"]["verify"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["permissions"] == {"contents": "read", "actions": "read", "deployments": "read"}
    assert "1360944092" in job["if"]
    sha = "b" * 40
    names = ["L0 deterministic tools", "tests + mock review"]
    checks = [{"app_id": 0 if fault == "app" else 15368, "context": name} for name in names]
    branch = {"protected": True, "commit": {"sha": "old" if fault == "head" else sha},
              "protection": {"required_status_checks": {"enforcement_level": "everyone", "checks": checks}}}
    run = {"id": 123, "head_sha": sha, "head_branch": "main", "event": "push", "status": "completed", "conclusion": "success",
           "path": "other" if fault == "workflow" else ".github/workflows/mara-review.yml"}
    jobs = [{"head_sha": sha, "name": name, "status": "completed", "conclusion": None if fault == "pending" else "success"}
            for name in names]
    rule = {"type": "required_reviewers", "prevent_self_review": fault != "self", "reviewers": [{"id": 1}]}
    env = {"name": "production", "deployment_branch_policy": {"custom_branch_policies": True}, "protection_rules": [rule]}
    policy = {"type": "tag" if fault == "tag" else "branch", "name": "main"}
    for name, response in {"main": branch, "runs": {"workflow_runs": [run]}, "jobs": {"total_count": 2, "jobs": jobs},
                           "production": env, "deployment-branch-policies": {"total_count": 1, "branch_policies": [policy]}}.items():
        (tmp_path / name).write_text(json.dumps(response))
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/bash
path=${2%%\\?*}
if [[ $FAULT == denied && $path == */production ]]; then exit 1; fi
cat "${path##*/}"
""")
    gh.chmod(0o700)
    result = subprocess.run(["bash", "-c", job["steps"][0]["run"]], cwd=tmp_path,
                            env={"GITHUB_REPOSITORY": "org/repo", "GITHUB_SHA": sha, "FAULT": fault,
                                 "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]})
    assert (result.returncode == 0) == (not fault)


def test_directory_isolation(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    guard.separate([home, other])
    with pytest.raises(ValueError, match="overlapping"):
        guard.separate([home, tmp_path])
    alias = tmp_path / "alias"
    alias.symlink_to(other)
    with pytest.raises(ValueError, match="redirected"):
        guard.separate([home, alias])


def test_runner_identity_and_mounts(tmp_path, monkeypatch):
    repo = "chinchiang/MultiAgentAlpha"
    env = {"GITHUB_REPOSITORY_ID": "1360944092", "GITHUB_REPOSITORY": repo, "GITHUB_REF": "refs/heads/main",
           "GITHUB_WORKFLOW_REF": f"{repo}/.github/workflows/production.yml@refs/heads/main",
           "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF_PROTECTED": "true", "RUNNER_OS": "Linux",
           "RUNNER_ENVIRONMENT": "self-hosted", "MARA_HOME": "/opt/mara", "MARA_APPROVAL_REGISTRY": "/etc/mara/approvals.toml",
           "GITHUB_WORKSPACE": "/work/target", "RUNNER_TEMP": str(tmp_path)}
    with monkeypatch.context() as patch:
        patch.setattr(guard, "separate", lambda paths: None)
        patch.setattr(guard, "os", SimpleNamespace(getenv=env.get, environ=env, geteuid=lambda: 1000, W_OK=2,
                                                 access=lambda p, mode: p == guard.LEDGER, ST_RDONLY=1,
                                                 path=os.path, statvfs=lambda p: SimpleNamespace(f_flag=1)))
        patch.setattr(Path, "cwd", lambda: guard.HOME)
        patch.setattr(Path, "is_symlink", lambda path: False)
        patch.setattr(Path, "stat", lambda path: SimpleNamespace(st_uid=1000 if path == guard.LEDGER else 0, st_mode=0o700))
        guard.validate()
        guard.os.statvfs = lambda p: SimpleNamespace(f_flag=int(p != guard.POLICY))
        with pytest.raises(ValueError, match="read-only"):
            guard.validate()
        env["MARA_TOOLS_DIR"] = "/work/target"
        with pytest.raises(ValueError, match="override"):
            guard.validate()
        env["GITHUB_REF"] = "refs/heads/work"
        with pytest.raises(ValueError, match="context"):
            guard.validate()
