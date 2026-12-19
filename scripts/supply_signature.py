"""Verify the exact tools inventory with the locked cosign and an independent release identity."""
from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

import ml_bom  # noqa: E402

from mara import mlbom  # noqa: E402
from mara.tools.runner import tool_env  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def verify(root: Path, policy: Path) -> None:
    if not policy.is_absolute() or policy.resolve().is_relative_to(root.resolve()):
        raise ValueError("external signer policy required")
    signer = tomllib.loads(policy.read_text(encoding="utf-8"))["sbom"]
    identity, issuer = signer["identity"], signer["issuer"]
    if not all(isinstance(v, str) and v.strip() and v == v.strip() for v in (identity, issuer)):
        raise ValueError("invalid signer")
    workspace = Workspace(root)
    ml_bom.check_verifier(workspace)
    bom = root / "sbom/tools.cdx.json"
    bundle = bom.with_suffix(".json.sigstore.json")
    before = (bom.read_bytes(), bundle.read_bytes())
    ok, reason = mlbom.bundle_digest_matches(bom, bundle)
    if not ok:
        raise ValueError(reason)
    cmd = mlbom.cosign_verify_blob_cmd(bom, bundle, identity, issuer, workspace.tools_dir)
    subprocess.run(cmd, check=True, timeout=180, env=tool_env())
    if before != (bom.read_bytes(), bundle.read_bytes()):
        raise ValueError("inventory or signature changed during verification")


if __name__ == "__main__":
    verify(ROOT, Path("/etc/mara/approvals.toml"))
