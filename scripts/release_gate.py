"""Check an independently approved release candidate and the current operations history. Reads evidence only."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import re
import sys
from pathlib import Path

import governance_check as gov

from mara.safe_input import loads, read
from mara.workspace import Workspace

REQUIRED = {"tests", "mutations", "vulnerabilities", "sbom", "quality", "human_review", "provenance", "serving_identity"}


def digest(path: Path) -> str:
    return hashlib.sha256(read(path, 256 << 20)).hexdigest()


def document(path: Path, expected: str) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 << 20:
        raise ValueError("unsafe evidence")
    data = read(path, 8 << 20)
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("evidence digest mismatch")
    obj = loads(data)
    if not isinstance(obj, dict):
        raise ValueError("invalid evidence")
    return obj


def verify_envelope(approval: Path, anchor: str, candidate: Path, directory: Path, current: dict, today: dt.date) -> None:
    record = document(approval, anchor)
    head = record["history"]
    if not isinstance(head, str) or not re.fullmatch("[0-9a-f]{64}", head):
        raise ValueError("missing history anchor")
    previous, _, _ = gov.history(directory, head)
    statuses = current["checks"]
    if (set(statuses) != {*(f"G-{n}" for n in range(1, 15)), "budget", "deployment", "reevaluation"}
            or any(value != gov.PASS for value in statuses.values()) or not current["deployments"]):
        raise ValueError("production checks incomplete")
    if any(previous[k] != current[k] for k in ("checks", "config", "deployments")):
        raise ValueError("production state changed")
    if (not dt.date.fromisoformat(record["approved"]) <= today <= dt.date.fromisoformat(record["expires"])
            or not isinstance(record["owner"], str) or not record["owner"].strip()):
        raise ValueError("approval missing or expired")
    artifact = digest(candidate)
    evidence = record["evidence"]
    if record["candidate"] != artifact or not isinstance(evidence, dict) or set(evidence) != REQUIRED:
        raise ValueError("candidate or evidence set differs")
    for name in sorted(REQUIRED):
        result = document(approval.parent / f"{name}.json", evidence[name])
        if (result.get("check") != name or result.get("candidate") != artifact or result.get("history") != head
                or result.get("status") != "PASS" or type(result.get("checked")) is not int or result["checked"] <= 0
                or type(result.get("unresolved")) is not int or result["unresolved"] != 0):
            raise ValueError(f"{name} has no passing evidence")
        if name == "sbom":
            drift = result["drift"]
            if drift != {"missing": [], "extra": [], "changed": {}, "direct_sources": [], "record_errors": []}:
                raise ValueError("unresolved installation drift")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("candidate", "approval", "history", "config"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--trusted-sha256", required=True, help="approval digest from a protected independent source")
    parser.add_argument("--public-key", required=True, type=Path, help="trusted Ed25519 release authority key outside the evidence directory")
    parser.add_argument("--builder-key", required=True, type=Path)
    parser.add_argument("--revision", required=True, help="independent full source commit digest")
    args = parser.parse_args()
    try:
        workspace = Workspace.from_env()
        root, config = workspace.root, args.config.resolve()
        import release_evidence
        import trivy_db
        from supply_chain import exceptions

        from mara.attestation import verified
        from mara.config import load_config
        from mara.tools.trivy_db import cache_dir, max_age_hours

        now = dt.datetime.now(dt.UTC)
        signed = verified(args.approval, Path(str(args.approval) + ".sig"), args.public_key)
        if hashlib.sha256(signed).hexdigest() != args.trusted_sha256:
            raise ValueError("unexpected signed release manifest")
        manifest = loads(signed)
        if read(args.public_key, 32) == read(args.builder_key, 32):
            raise ValueError("builder and approver must be independent")
        proof = args.approval.parent / "provenance.raw.json"
        statement = verified(proof, Path(str(proof) + ".sig"), args.builder_key)
        summary = document(args.approval.parent / "provenance.json", manifest["evidence"]["provenance"])
        if hashlib.sha256(statement).hexdigest() != summary["raw_sha256"]:
            raise ValueError("unsigned build provenance")
        previous, _, _ = gov.history(args.history, manifest["history"])
        if not dt.timedelta(0) <= now - dt.datetime.fromisoformat(previous["observed"]) <= dt.timedelta(days=1):
            raise ValueError("expired governance evidence")
        cfg = load_config(config, workspace)
        if not re.fullmatch(r"[0-9a-f]{64}", manifest["history"]):
            raise ValueError("invalid governance anchor")
        if cfg.rollout.phase != "blocking":
            raise ValueError("production rollout is not blocking")
        ignored = exceptions(root / "tools", now.date())
        if not trivy_db.agreed(cache_dir(workspace=workspace), trivy_db.load_config()["repositories"], max_age_hours()):
            raise ValueError("Trivy cache unusable")
        from mara.tools.trivy_db import read_record

        if read_record(cache_dir(workspace=workspace))["trivy_db_sha256"] != manifest["trivy_db_sha256"]:
            raise ValueError("unapproved database")
        snapshot = gov.operations(root, config, workspace, gov.run_all(root, config, workspace=workspace))
        verify_envelope(args.approval, args.trusted_sha256, args.candidate, args.history, snapshot, now.date())
        release_evidence.verify_raw(args.approval.parent, manifest, cfg, snapshot, args.revision, root, now, ignored)
        if digest(args.candidate) != manifest["candidate"]:
            raise ValueError("candidate changed during verification")
    except (ValueError, OSError, KeyError, TypeError, RuntimeError, AttributeError, IndexError, OverflowError) as exc:
        print(f"BLOCKED {exc}", file=sys.stderr)
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
