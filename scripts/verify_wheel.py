"""Verify selected PyPI publishing attestations before installing the Semgrep closure.
Reads the lock, downloads wheels into a temporary directory and runs pip and the locked cosign.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import yaml
from supply_chain import ROOT, pins

from mara.workspace import Workspace

IDENTITY = "https://github.com/semgrep/semgrep-proprietary/.github/workflows/pro-release.yml@refs/heads/develop"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://docs.pypi.org/attestations/publish/v1"


PUBLISHERS = {
    "semgrep": IDENTITY,
    "packaging": "https://github.com/pypa/packaging/.github/workflows/publish.yml@refs/heads/main",
    "idna": "https://github.com/kjd/idna/.github/workflows/deploy.yml@refs/tags/v{version}",
    "certifi": "https://github.com/certifi/python-certifi/.github/workflows/release.yml@refs/tags/{version}",
}


def bundle(document: dict) -> dict:
    """Translate a single PEP 740 attestation into the Sigstore bundle consumed by cosign."""
    publisher, = document["attestation_bundles"]
    attestation, = publisher["attestations"]
    material, envelope = attestation["verification_material"], attestation["envelope"]
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {"certificate": {"rawBytes": material["certificate"]}, "tlogEntries": material["transparency_entries"]},
            "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": envelope["statement"],
                             "signatures": [{"sig": envelope["signature"]}]}}


def require_digest(path: Path, digest: str) -> None:
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != digest:
            raise ValueError(f"SHA-256 mismatch for {path.name}")


def verify(wheel: Path, proof: Path, cosign: Path) -> None:
    name, version, *_ = wheel.name.split("-")
    identity = PUBLISHERS[name].format(version=version)
    subprocess.run([str(cosign), "verify-blob-attestation", "--bundle", str(proof), "--type", PREDICATE,
                    "--certificate-identity", identity, "--certificate-oidc-issuer", ISSUER, str(wheel)], check=True, timeout=120)


def main() -> None:
    tools = ROOT / "tools"
    lock = yaml.safe_load((tools / "versions.lock").read_text(encoding="utf-8"))["tools"]
    cosign = Workspace.from_env().tools_dir / "bin/cosign"
    require_digest(cosign, lock["cosign"]["sha256"])
    locked = pins(tools / "semgrep-requirements.txt")
    if locked["semgrep"][0] != lock["semgrep"]["version"]:
        raise ValueError("Semgrep pins differ")
    for name in PUBLISHERS:
        version, (digest,) = locked[name]
        verify_release(name, version, digest, cosign)


def verify_release(name: str, version: str, digest: str, cosign: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        req = folder / "wheel.txt"
        req.write_text(f"{name}=={version} --hash=sha256:{digest}\n", encoding="utf-8")
        subprocess.run([sys.executable, "-m", "pip", "download", "--no-deps", "--only-binary=:all:", "--require-hashes",
                        "-r", str(req), "-d", tmp], check=True, timeout=300)
        wheel, = folder.glob(f"{name}-{version}-*.whl")
        require_digest(wheel, digest)
        proof = folder / "publish.sigstore.json"
        with urllib.request.urlopen(f"https://pypi.org/integrity/{name}/{version}/{wheel.name}/provenance", timeout=30) as response:
            proof.write_text(json.dumps(bundle(json.load(response))), encoding="utf-8")
        verify(wheel, proof, cosign)
        print(f"Verified {wheel.name} sha256:{digest}")


if __name__ == "__main__":
    main()
