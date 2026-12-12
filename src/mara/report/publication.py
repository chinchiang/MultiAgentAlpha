"""Report publication (GLOSSARY.md): the CLI publishes one review's reports and the Pilot poller verifies them.

Following docs/adr/0006-local-web-workbench.md, the publication record is replaced last.
While a writer is replacing individual files or removing an optional
file from the previous review, there is no record to attest to the directory. Not pure: reads, locks and writes
the output directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..file_replace import replace

REQUIRED_REPORT_FILES = ("report.md", "report.sarif", "pipeline.log", "report.json")
OPTIONAL_REPORT_FILES = ("context.json", "human_queue.md", "human_queue.json", "psirt-notifications.json")
REPORT_FILES = REQUIRED_REPORT_FILES + OPTIONAL_REPORT_FILES
PUBLICATION_FILE = "report-publication.json"
LOCK_DIR = ".report-publication"
STAGING_PREFIX = ".reports-"


@dataclass(frozen=True)
class Publication:
    """The identity of a published report and its verified human queue bytes, when enabled."""

    id: str
    queue: bytes | None


@contextmanager
def _lock(out: Path) -> Iterator[None]:
    if sys.platform == "win32":
        import msvcrt

        directory = out / LOCK_DIR
        directory.mkdir(exist_ok=True)
        with (directory / "lock").open("a+b") as lock:
            while True:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fd = os.open(out, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def _digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def publish(staging: Path, out: Path, *, publication_id: str | None = None) -> None:
    """Publish the required reports and optional reports staged by one review, leaving other files alone."""
    names = {*REQUIRED_REPORT_FILES, *(name for name in OPTIONAL_REPORT_FILES if (staging / name).is_file())}
    files = {name: _digest(staging / name) for name in sorted(names)}
    if ("human_queue.md" in files) != ("human_queue.json" in files):
        raise ValueError("the staged human queue needs both its Markdown and JSON files")
    record = staging / PUBLICATION_FILE
    record.write_text(json.dumps({"id": publication_id or uuid.uuid4().hex, "files": files}, indent=2) + "\n", encoding="utf-8")
    with _lock(out):
        (out / PUBLICATION_FILE).unlink(missing_ok=True)
        for name in (*OPTIONAL_REPORT_FILES, *REQUIRED_REPORT_FILES):
            path = out / name
            if name in files:
                replace(staging / name, path)
            else:
                path.unlink(missing_ok=True)
        replace(record, out / PUBLICATION_FILE)


def read_publication(out: Path) -> Publication | None:
    """Read a publication only if its files still match the record and no optional report is left over."""
    record = out / PUBLICATION_FILE
    try:
        raw = record.read_bytes()
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return None
        identity, files = doc.get("id"), doc.get("files")
        if not isinstance(identity, str) or not identity or not isinstance(files, dict):
            return None
        if not set(REQUIRED_REPORT_FILES) <= files.keys() <= set(REPORT_FILES):
            return None
        if ("human_queue.md" in files) != ("human_queue.json" in files):
            return None
        queue = None
        for name in REPORT_FILES:
            path = out / name
            if name in files:
                if name == "human_queue.json":
                    queue = path.read_bytes()
                    digest = hashlib.sha256(queue).hexdigest()
                else:
                    digest = _digest(path)
                if files[name] != digest:
                    return None
            elif path.exists() or path.is_symlink():
                return None
        if raw != record.read_bytes():
            return None
    except (OSError, ValueError):
        return None
    return Publication(identity, queue)
