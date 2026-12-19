"""Exercise the actual dispatch shell with stand-ins for the protected runner."""
import os
import subprocess
from pathlib import Path

import pytest
import yaml

FLOW = Path(__file__).resolve().parents[1] / ".github/workflows/production.yml"


def test_only_manual_main_can_promote():
    flow = yaml.load(FLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert list(flow["on"]) == ["workflow_dispatch"]
    assert flow["permissions"] == {"contents": "read"}
    job = flow["jobs"]["release"]
    assert job["if"] == "github.ref == 'refs/heads/main' && github.ref_protected"
    assert job["needs"] == "verify"
    assert job["environment"] == "production"
    assert job["runs-on"]["group"] == "mara-production"
    checkout, gate = job["steps"]
    assert checkout["with"] == {"persist-credentials": "false", "ref": "${{ github.sha }}"}
    assert gate["shell"] == "bash" and "continue-on-error" not in gate
    assert "review_gate.py production" in gate["run"] and "fixture" not in gate["run"]


@pytest.mark.parametrize("failure", ["runner_guard.py", "approval.py", "supply_signature.py", "supply_bom.py", "governance_check.py",
                                     "review_gate.py",
                                     "release_ledger.py", "promote", ""])
def test_release_stops_at_first_failure(tmp_path, failure):
    command = yaml.safe_load(FLOW.read_text(encoding="utf-8"))["jobs"]["release"]["steps"][1]["run"]
    for name in ("python", "promote"):
        stub = tmp_path / name
        stub.write_text('''#!/bin/bash
if [[ $1 == -I ]]; then shift; fi
step=${1##*/}
if [[ $0 == */promote ]]; then step=promote; fi
echo "$step $*" >> "$RUNNER_TEMP/log"
if [[ "$FAIL" == "$step" ]]; then exit 3; fi
''', encoding="utf-8")
        stub.chmod(0o700)
    sha = "a" * 40
    env = dict(os.environ, RUNNER_TEMP=str(tmp_path), GITHUB_SHA=sha, GITHUB_WORKSPACE=str(tmp_path / "target"), FAIL=failure)
    run = subprocess.run(["bash", "-c", command.replace("/opt/mara", str(tmp_path))], env=env)
    calls = (tmp_path / "log").read_text(encoding="utf-8").splitlines()
    steps = ["runner_guard.py", "approval.py", "supply_signature.py", "supply_bom.py", "governance_check.py", "review_gate.py",
                                     "release_ledger.py", "promote"]
    assert [c.split()[0] for c in calls] == (steps[:steps.index(failure) + 1] if failure else steps)
    assert run.returncode == (3 if failure else 0)
    if not failure:
        assert "--profile enterprise" in calls[4]
        assert f"--commit {sha}" in calls[5] and f"--target {tmp_path}/target" in calls[5]
        assert "--authorize" in calls[6]
        assert calls[7] == f"promote {sha} {tmp_path}/review"
