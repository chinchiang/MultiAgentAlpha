"""Check effective token scopes and the jobs relied on by main's required contexts."""
from pathlib import Path

import pytest
import yaml

FLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
WRITES = {("governance", "governance"): "issues", ("osv-watch", "osv-watch"): "issues",
          ("mara-review", "code-scanning"): "security-events", ("scorecard", "scorecard"): "security-events"}


def verify_permissions(name, flow):
    assert flow["permissions"] in ({}, {"contents": "read"})
    for key, job in flow["jobs"].items():
        expected = {"contents": "read"}
        scope = WRITES.get((name, key))
        if scope:
            expected[scope] = "write"
        if (name, key) == ("mara-review", "human-queue"):
            expected["issues"] = "read"
        if (name, key) == ("production", "verify"):
            expected.update(actions="read", deployments="read")
        assert job.get("permissions", flow["permissions"]) == expected
        if scope == "issues":
            assert job.get("if") == "github.ref == 'refs/heads/main' && github.ref_protected"
        for step in job["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False


def test_workflow_permissions_are_explicit_and_scoped():
    for path in sorted(FLOWS.glob("*.y*ml")):
        verify_permissions(path.stem, yaml.safe_load(path.read_bytes()))


def test_reject_writable_or_credential_persisting_checkout():
    flow = yaml.safe_load((FLOWS / "compatibility.yml").read_bytes())
    job = flow["jobs"]["compatibility"]
    job["permissions"] = {"contents": "write"}
    with pytest.raises(AssertionError):
        verify_permissions("compatibility", flow)
    del job["permissions"]
    job["steps"][0]["with"]["persist-credentials"] = True
    with pytest.raises(AssertionError):
        verify_permissions("compatibility", flow)


def test_required_checks_run_on_every_pull_request_and_propagate_failures():
    flow = yaml.safe_load((FLOWS / "mara-review.yml").read_bytes())
    assert flow[True]["pull_request"] is None
    for key, context in (("deterministic-tools", "L0 deterministic tools"), ("tests-and-mock-review", "tests + mock review")):
        job = flow["jobs"][key]
        assert job["name"] == context and "if" not in job and "needs" not in job
        assert "continue-on-error" not in job
        assert all("continue-on-error" not in step for step in job["steps"])


@pytest.mark.parametrize(("job", "scope", "access"), [
    ("verify", "actions", "write"), ("verify", "deployments", "write"),
    ("release", "actions", "read"), ("release", "deployments", "read"), ("release", "contents", "write"),
])
def test_production_token_isolation(job, scope, access):
    flow = yaml.safe_load((FLOWS / "production.yml").read_bytes())
    flow["jobs"][job].setdefault("permissions", dict(flow["permissions"]))[scope] = access
    with pytest.raises(AssertionError):
        verify_permissions("production", flow)
