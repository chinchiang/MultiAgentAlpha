"""Consume a signed approval once and retain its receipt on a shared POSIX volume.

A run attempt has a single terminal decision. Revocation and authorization compete for the same exclusive file.
The operator provisions the directory outside both workspaces. Missing or incomplete records stop promotion.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import approval  # noqa: E402

STORE = Path("/var/lib/mara/release-ledger")


def record(kind: str) -> Path:
    if STORE.resolve(strict=True) != STORE or STORE.stat().st_mode & 0o077 or STORE.stat().st_uid != os.geteuid():
        raise ValueError("private release ledger required")
    key = [os.environ["GITHUB_" + name] for name in ("REPOSITORY", "RUN_ID", "RUN_ATTEMPT")]
    if not all(key):
        raise ValueError("missing run identity")
    key[0] = key[0].casefold()
    digest = hashlib.sha256(json.dumps(key).encode()).hexdigest()
    return STORE / f"{digest}.{kind}.json"


def append(kind: str, data: dict) -> None:
    path = record(kind)
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o400)
        stream.write(json.dumps(data, sort_keys=True).encode())
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(STORE, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identity() -> dict:
    return {"commit": os.environ["GITHUB_SHA"], "approval_sha256": os.environ["MARA_APPROVAL_SHA256"],
            "repository": os.environ["GITHUB_REPOSITORY"], "run": os.environ["GITHUB_RUN_ID"],
            "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}


def active() -> None:
    if os.path.lexists(record("decision")):
        raise ValueError("run revoked or already authorized")
    approval.current(ROOT, os.environ["GITHUB_SHA"], ROOT / "config/mara.yaml")


def claim(publication: str) -> None:
    active()
    append("claim", {**identity(), "publication_id": publication, "claimed_at": dt.datetime.now(dt.UTC).isoformat()})
    active()


def receipt(out: Path, publication: str) -> dict:
    data = json.loads(record("claim").read_bytes())
    if not re.fullmatch("[0-9a-f]{32}", publication) or data != {
        **identity(), "publication_id": publication, "claimed_at": data["claimed_at"]
    }:
        raise ValueError("claim mismatch")
    report = out / "report.json"
    if report.is_symlink():
        raise ValueError("unsafe report")
    return {**data, "report_sha256": approval.mlbom.sha256_file(report)}


def seal(out: Path, publication: str, reviewed_digest: str) -> None:
    active()
    data = receipt(out, publication)
    if data["report_sha256"] != reviewed_digest:
        raise ValueError("reviewed report changed")
    append("receipt", data)
    with (out / "approval-receipt.json").open("x", encoding="utf-8") as handle:
        json.dump(data, handle, sort_keys=True)


def authorize(out: Path) -> None:
    stored = json.loads(record("receipt").read_bytes())
    local = out / "approval-receipt.json"
    if local.is_symlink() or json.loads(local.read_bytes()) != stored or receipt(out, stored["publication_id"]) != stored:
        raise ValueError("receipt or report mismatch")
    active()
    append("decision", {**stored, "decision": "authorize", "at": dt.datetime.now(dt.UTC).isoformat()})


def revoke(reason: str) -> None:
    if not reason.strip():
        raise ValueError("revocation reason required")
    append("decision", {"decision": "revoke", "reason": reason, "at": dt.datetime.now(dt.UTC).isoformat(),
                        "repository": os.environ["GITHUB_REPOSITORY"], "run": os.environ["GITHUB_RUN_ID"],
                        "attempt": os.environ["GITHUB_RUN_ATTEMPT"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--authorize", type=Path)
    action.add_argument("--revoke", metavar="REASON")
    args = parser.parse_args()
    if args.authorize:
        authorize(args.authorize)
    else:
        revoke(args.revoke)
