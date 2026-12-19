"""The production SBOM requires both a digest match and successful independent signer verification."""
import base64
import hashlib
import json
import subprocess

import pytest

from scripts import supply_signature as signature


def test_signature_policy_and_exact_bytes(tmp_path, monkeypatch):
    root = tmp_path / "trusted"
    cosign = root / ".mara-tools/bin/cosign"
    cosign.parent.mkdir(parents=True)
    cosign.touch()
    bom = root / "sbom/tools.cdx.json"
    bom.parent.mkdir()
    bom.write_bytes(b"inventory")
    policy = tmp_path / "policy.toml"
    policy.write_text('[sbom]\nidentity="reviewer"\nissuer="https://issuer"')
    bundle = bom.with_suffix(".json.sigstore.json")
    digest = base64.b64encode(hashlib.sha256(bom.read_bytes()).digest()).decode()
    bundle.write_text(json.dumps({"messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": digest}}}))
    checked = []
    monkeypatch.setattr(signature.ml_bom, "check_verifier", checked.append)
    monkeypatch.setenv("MARA_APPROVAL_REGISTRY", "private")
    calls = []

    def run(cmd, *, check, env, timeout):
        assert check is True and timeout == 180 and "MARA_APPROVAL_REGISTRY" not in env
        calls.append(cmd)
        if len(calls) == 2:
            raise subprocess.CalledProcessError(1, cmd)
        if len(calls) == 3:
            bom.write_bytes(b"changed")

    monkeypatch.setattr(signature.subprocess, "run", run)
    with pytest.raises(ValueError, match="external"):
        signature.verify(root, root / "policy.toml")
    signature.verify(root, policy)
    assert checked == [signature.Workspace(root)]
    assert calls == [[str(cosign), "verify-blob", "--bundle", str(bundle), "--certificate-identity", "reviewer",
                      "--certificate-oidc-issuer", "https://issuer", str(bom)]]
    with pytest.raises(subprocess.CalledProcessError):
        signature.verify(root, policy)
    with pytest.raises(ValueError, match="changed"):
        signature.verify(root, policy)
    with pytest.raises(ValueError, match="another file"):
        signature.verify(root, policy)
    assert len(calls) == 3
