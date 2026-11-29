"""The offline OSV vulnerability database an in-country review's osv-scanner checks against (#469).

Online, osv-scanner sends the packages and versions of the target's manifests and lockfiles to api.osv.dev, and resolves
the dependencies of a manifest with no lockfile through api.deps.dev: nothing of an in-country review may leave the
country (policy P9; report chapter 26, CN-1). So on such a site it runs with `--offline --offline-vulnerabilities`
against this database and never touches the network; `--offline` also leaves a manifest's transitive dependencies
unresolved, so only the packages the target lists are checked. The database is one all.zip per ecosystem, in the
layout osv-scanner reads below OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY (<cache>/osv-scalibr/<ecosystem>/all.zip), kept
under MARA_OSV_CACHE_DIR (default MARA_TOOLS_DIR/osv-cache) and fetched once by scripts/osv_db.py, which also writes
mara-osv-db.json: the address each came from, the SHA-256 of each and when they were fetched. A target that uses an
ecosystem the database lacks makes osv-scanner exit 127, which the runner reads as not run. The bucket publishes no
signature for the archives, so the record is the provenance.

GLOSSARY.md terms: none. Not pure: it reads the cache and the workspace's tools/osv-db.yaml.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import yaml

from ..workspace import Workspace
from .trivy_db import MAX_CLOCK_SKEW_HOURS, parse_time, sha256_file

RECORD_NAME = "mara-osv-db.json"
CONFIG_FILE = "tools/osv-db.yaml"  # below the MARA workspace root
DEFAULT_MAX_AGE_HOURS = 168.0  # tools/osv-db.yaml max_age_hours when the workspace has none
SCANNER_CACHE_ENV = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"  # osv-scanner's own variable: where it reads the databases
OFFLINE_FLAGS = ["--offline", "--offline-vulnerabilities"]


def cache_dir(*, workspace: Workspace) -> Path:
    """The OSV database of `workspace`: MARA_OSV_CACHE_DIR, or osv-cache in the tool directory, as Workspace.from_env
    read them."""
    return workspace.osv_cache.resolve()


def zip_path(cache: Path, ecosystem: str) -> Path:
    """Where osv-scanner reads `ecosystem`'s database below `cache`."""
    return cache / "osv-scalibr" / ecosystem / "all.zip"


def record_path(cache: Path) -> Path:
    return cache / RECORD_NAME


def read_record(cache: Path) -> dict | None:
    """The record in `cache`, or None when there is none or it is not a mapping (a record it did not write)."""
    p = record_path(cache)
    if not p.is_file():
        return None
    try:
        record = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def config(*, workspace: Workspace) -> dict:
    """tools/osv-db.yaml of `workspace`: the address template (`{ecosystem}` in it), the ecosystems to fetch and the
    freshness bound; {} for a workspace without one, or with one that is not a mapping."""
    p = workspace.root / CONFIG_FILE
    try:
        loaded = yaml.safe_load(p.read_text(encoding="utf-8")) if p.is_file() else {}
    except (OSError, yaml.YAMLError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def max_age_hours(*, workspace: Workspace) -> float:
    """The freshness bound of tools/osv-db.yaml, DEFAULT_MAX_AGE_HOURS when it gives none or no number, as trivy_db's
    is read."""
    try:
        return float(config(workspace=workspace).get("max_age_hours", DEFAULT_MAX_AGE_HOURS))
    except (TypeError, ValueError):
        return DEFAULT_MAX_AGE_HOURS


def check(cache: Path, max_age: float, now: dt.datetime | None = None) -> tuple[bool, list[str]]:
    """Whether the database in `cache` can stand for the OSV data of a review: a record, each database it names
    present with the SHA-256 it names, fetched no more than `max_age` hours ago and not in the future; and the lines
    that say so, or what is wrong."""
    record = read_record(cache)
    if record is None:
        return False, [f"no record ({RECORD_NAME}) under {cache}"]
    problems, lines = [], []
    ecosystems = record.get("ecosystems")
    if not isinstance(ecosystems, dict) or not ecosystems:
        problems.append("the record names no ecosystem")
        ecosystems = {}
    for eco, digest in sorted(ecosystems.items()):
        db = zip_path(cache, eco)
        if not db.is_file():
            problems.append(f"{eco}: no database at {db}")
        elif sha256_file(db) != digest:
            problems.append(f"{eco}: sha256 of {db} does not match the record")
        else:
            lines.append(f"{eco}: {digest[:16]}…")
    try:
        fetched = parse_time(str(record.get("downloaded_at", "")))
    except ValueError:
        problems.append(f"downloaded_at {record.get('downloaded_at')!r} is not a time")
    else:
        hours = ((now or dt.datetime.now(dt.UTC)) - fetched).total_seconds() / 3600
        if hours < -MAX_CLOCK_SKEW_HOURS:
            problems.append(f"downloaded_at {record['downloaded_at']} lies in the future")
        elif hours > max_age:
            problems.append(f"fetched {hours:.0f} hours ago, older than {max_age:g}")
        else:
            lines.append(f"fetched {record['downloaded_at']} from {record.get('url')}")
    return (not problems, problems or lines)
