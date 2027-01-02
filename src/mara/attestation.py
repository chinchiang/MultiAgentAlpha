"""Verify operator-pinned Ed25519 receipts for a live panel. Reads files, never contacts the gateway."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from importlib import import_module
from pathlib import Path

from .config import MaraConfig
from .safe_input import loads, read


def verified(path: Path, signature: Path, public_key: Path) -> bytes:
    if not public_key.is_absolute() or public_key.resolve().is_relative_to(path.parent.resolve()):
        raise ValueError("a separately provisioned public key is required")
    data = read(path, 8 << 20)
    key = read(public_key, 32)
    signed = read(signature, 64)
    try:
        ed = import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
        invalid = import_module("cryptography.exceptions").InvalidSignature
    except ImportError as exc:
        raise ValueError("signature verification requires the security extra") from exc
    try:
        ed.Ed25519PublicKey.from_public_bytes(key).verify(signed, data)
    except invalid:
        raise ValueError("invalid evidence signature") from None
    return data


def config_digest(cfg: MaraConfig) -> str:
    return hashlib.sha256(json.dumps(cfg.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()


def serving(cfg: MaraConfig, deployments: dict, now: dt.datetime) -> dict:
    location = os.environ.get("MARA_SERVING_RECEIPT")
    if not location and cfg.rollout.phase != "blocking":
        return {}
    if not location or not os.environ.get("MARA_SERVING_KEY"):
        raise ValueError("missing serving identity evidence")
    raw = verified(Path(location), Path(location + ".sig"), Path(os.environ["MARA_SERVING_KEY"]))
    return validate(loads(raw), cfg, deployments, now)


def validate(record: dict, cfg: MaraConfig, deployments: dict, now: dt.datetime) -> dict:
    if not isinstance(record, dict) or record.get("config") != config_digest(cfg):
        raise ValueError("serving configuration mismatch")
    observed = dt.datetime.fromisoformat(record["observed"])
    expires = dt.datetime.fromisoformat(record["expires"])
    if not observed <= now <= expires or expires - observed > dt.timedelta(days=1):
        raise ValueError("stale serving identity")
    seats = record["seats"]
    if not isinstance(seats, dict) or set(seats) != {m.name for m in cfg.models}:
        raise ValueError("incomplete serving manifest")
    for spec in cfg.models:
        row = seats[spec.name]
        if not isinstance(row, dict) or row.get("model") != spec.model or row.get("family") != spec.family.value:
            raise ValueError("serving seat mismatch")
        if not all(isinstance(row.get(k), str) and row[k].strip() for k in ("served", "deployment", "revision")):
            raise ValueError("missing served identity")
        if not re.fullmatch("[a-f0-9]{64}", row["weights"]):
            raise ValueError("invalid served digest")
        if spec.model in deployments:
            local = deployments[spec.model]
            if row["revision"] != local["revision"] or row["weights"] != local["weights_sha256"]:
                raise ValueError("served deployment drift")
    return seats
