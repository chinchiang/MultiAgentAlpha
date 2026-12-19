"""Verify one independently signed release approval against an operator-managed trust file."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]

import ml_bom  # noqa: E402
import yaml  # noqa: E402

from mara import mlbom  # noqa: E402
from mara.tools.runner import tool_env  # noqa: E402
from mara.workspace import Workspace  # noqa: E402

POLICY = Path("/etc/mara/approval-trust.toml")


def verify(root: Path, registry: Path, policy: Path, now: dt.datetime) -> str:
    bundle = registry.with_suffix(".toml.sigstore.json")
    for path in (registry, policy, bundle):
        if not path.is_absolute() or path.is_symlink() or path.resolve().is_relative_to(root.resolve()):
            raise ValueError("independent read-only approval files required")
    raw, anchor, signature = (p.read_bytes() for p in (registry, policy, bundle))
    digest = hashlib.sha256(raw).hexdigest()
    trust = tomllib.loads(anchor.decode())["approver"]
    if trust["active"] is not True or trust["sha256"] != digest:
        raise ValueError("approval revoked or superseded")
    for key in ("login", "identity", "issuer"):
        value = trust[key]
        if not isinstance(value, str) or not value.strip() or value.strip() != value:
            raise ValueError("invalid approver")
    for name in ("GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR"):
        if not os.environ[name].strip() or os.environ[name].strip().casefold() == trust["login"].casefold():
            raise ValueError("independent approval required")
    workspace = Workspace(root)
    ml_bom.check_verifier(workspace)
    ok, reason = mlbom.bundle_digest_matches(registry, bundle)
    if not ok:
        raise ValueError(reason)
    cmd = mlbom.cosign_verify_blob_cmd(registry, bundle, trust["identity"], trust["issuer"], workspace.tools_dir)
    subprocess.run(cmd, check=True, timeout=180, env=tool_env(), stdout=subprocess.DEVNULL)
    release = tomllib.loads(raw.decode())["release"]
    issued, expires = release["issued"], release["expires"]
    if not all(isinstance(t, dt.datetime) and t.utcoffset() is not None for t in (issued, expires)):
        raise ValueError("offset-aware approval timestamps required")
    if not issued <= now < expires or expires - issued > dt.timedelta(hours=24):
        raise ValueError("approval outside validity window")
    expected = {key: os.environ["GITHUB_" + var] for key, var in
                (("repository", "REPOSITORY"), ("commit", "SHA"), ("run", "RUN_ID"), ("attempt", "RUN_ATTEMPT"))}
    if (not re.fullmatch("[0-9a-f]{40}", expected["commit"]) or not all(expected.values())
            or any(release[k] != v for k, v in expected.items()) or release["approver"] != trust["login"]):
        raise ValueError("approval for different release")
    config = root / "config/mara.yaml"
    model = yaml.safe_load(config.read_bytes())["ml_bom"]
    for key, path in (("config", config), ("tools", root / "sbom/tools.cdx.json"), ("models", root / model["path"])):
        if release[key] != mlbom.sha256_file(path):
            raise ValueError(f"approval mismatch: {key}")
    if (raw, anchor, signature) != tuple(p.read_bytes() for p in (registry, policy, bundle)):
        raise ValueError("approval changed during verification")
    return digest


def current(root: Path, commit: str, config: Path) -> str:
    if root.resolve() != ROOT or config.resolve() != (ROOT / "config/mara.yaml").resolve() or commit != os.environ["GITHUB_SHA"]:
        raise ValueError("wrong production workspace or revision")
    digest = verify(root, Path(os.environ["MARA_APPROVAL_REGISTRY"]), POLICY, dt.datetime.now(dt.UTC))
    if digest != os.environ["MARA_APPROVAL_SHA256"]:
        raise ValueError("approval changed since dispatch")
    return digest


if __name__ == "__main__":
    receipt = verify(ROOT, Path(os.environ["MARA_APPROVAL_REGISTRY"]), POLICY, dt.datetime.now(dt.UTC))
    print(json.dumps({"approval_sha256": receipt, "commit": os.environ["GITHUB_SHA"]}), file=sys.stderr)
    print(receipt)
