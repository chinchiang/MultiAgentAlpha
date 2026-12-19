"""Verify signed approval boundaries without using a real operator identity."""
import base64
import datetime as dt
import hashlib
import json
import subprocess

import pytest

from scripts import approval


def test_signed_release_is_bound_to_one_run_and_approver(tmp_path, monkeypatch):
    root = tmp_path / "trusted"
    for path in ("config", "sbom", ".mara-tools/bin"):
        (root / path).mkdir(parents=True)
    (root / ".mara-tools/bin/cosign").touch()
    config = root / "config/mara.yaml"
    config.write_text("ml_bom: {path: sbom/models.json}")
    tools = root / "sbom/tools.cdx.json"
    models = root / "sbom/models.json"
    tools.write_bytes(b"tools")
    models.write_bytes(b"models")
    registry = tmp_path / "approvals.toml"
    policy = tmp_path / "trust.toml"
    commit = "a" * 40
    sha = approval.mlbom.sha256_file
    registry.write_text(f"""[release]
issued = 2026-12-19T10:00:00Z
expires = 2026-12-19T11:00:00Z
repository = "org/project"
commit = "{commit}"
run = "10"
attempt = "1"
approver = "reviewer"
config = "{sha(config)}"
tools = "{sha(tools)}"
models = "{sha(models)}"
""")
    policy.write_text(f"""[approver]
login = "reviewer"
identity = "reviewer@example.org"
issuer = "https://issuer.example.org"
active = true
sha256 = "{sha(registry)}"
""")
    bundle = tmp_path / "approvals.toml.sigstore.json"
    digest = base64.b64encode(hashlib.sha256(registry.read_bytes()).digest()).decode()
    bundle.write_text(json.dumps({"messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": digest}}}))
    for key, value in (("ACTOR", "owner"), ("TRIGGERING_ACTOR", "operator"), ("REPOSITORY", "org/project"),
                       ("SHA", commit), ("RUN_ID", "10"), ("RUN_ATTEMPT", "1")):
        monkeypatch.setenv("GITHUB_" + key, value)
    monkeypatch.setattr(approval.ml_bom, "check_verifier", lambda workspace: None)

    def verify(cmd, **kwargs):
        assert kwargs["check"] and cmd[-1] == str(registry)
        assert cmd[5] == "reviewer@example.org" and cmd[7] == "https://issuer.example.org"
        assert "MARA_APPROVAL_REGISTRY" not in kwargs["env"]

    monkeypatch.setattr(approval.subprocess, "run", verify)
    now = dt.datetime(2026, 12, 19, 10, tzinfo=dt.UTC)
    assert approval.verify(root, registry, policy, now) == sha(registry)
    for key, value in (("ACTOR", "Reviewer"), ("TRIGGERING_ACTOR", "reviewer"), ("REPOSITORY", "other/project"),
                       ("SHA", "b" * 40), ("RUN_ID", "11"), ("RUN_ATTEMPT", "2")):
        with monkeypatch.context() as patch, pytest.raises(ValueError):
            patch.setenv("GITHUB_" + key, value)
            approval.verify(root, registry, policy, now)
    for delta in (-1, 3600):
        with pytest.raises(ValueError, match="window"):
            approval.verify(root, registry, policy, now + dt.timedelta(seconds=delta))
    models.write_bytes(b"changed")
    with pytest.raises(ValueError, match="models"):
        approval.verify(root, registry, policy, now)
    models.write_bytes(b"models")

    def reject(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "cosign")

    monkeypatch.setattr(approval.subprocess, "run", reject)
    with pytest.raises(subprocess.CalledProcessError):
        approval.verify(root, registry, policy, now)
    policy.write_text(policy.read_text().replace("true", "false"))
    with pytest.raises(ValueError, match="revoked"):
        approval.verify(root, registry, policy, now)


def test_changed_receipt_cannot_be_promoted(monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("MARA_APPROVAL_REGISTRY", "/etc/mara/approvals.toml")
    monkeypatch.setenv("MARA_APPROVAL_SHA256", "original")
    monkeypatch.setattr(approval, "verify", lambda *args: "new")
    with pytest.raises(ValueError, match="dispatch"):
        approval.current(approval.ROOT, "a" * 40, approval.ROOT / "config/mara.yaml")
