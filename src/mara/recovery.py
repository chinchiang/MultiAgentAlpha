"""One private directory per recoverable CLI review, held through publication."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def recovery(target: Path, out: Path) -> Iterator[Path | None]:
    location = os.environ.get("MARA_RECOVERY_DIR")
    if not location:
        yield None
        return
    directory = Path(location)
    if os.name != "posix" or not directory.is_absolute() or directory.is_symlink():
        raise ValueError("recovery needs a private absolute POSIX directory")
    import fcntl

    if directory != directory.resolve():
        raise ValueError("unsafe recovery directory")
    directory = directory.resolve()
    if directory.is_relative_to(target.resolve()) or directory.is_relative_to(out.resolve()) or out.resolve().is_relative_to(directory):
        raise ValueError("keep recovery separate from target and reports")
    directory.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ValueError("recovery needs an owner-only directory")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        from .journal import anchor

        head = anchor(directory / "review.sqlite")
        if head and head.with_suffix(".closed").exists():
            raise ValueError("publication already attempted or job retired")
        if (directory / "retired").exists():
            raise ValueError("retired recovery job")
        if (directory / "published").exists():
            raise ValueError("review already published")
        yield directory
    finally:
        os.close(fd)


def close_job(directory: Path) -> None:
    """Make a crash during publication require reconciliation before retry."""
    from .journal import anchor, checkpoint

    head = anchor(directory / "review.sqlite")
    if head:
        checkpoint(head.with_suffix(".closed"), "closed")


def purge(directory: Path, *, age_days: int = 7) -> bool:
    """Remove expired reply data under the same lock. Leave a tombstone so the job cannot be reused."""
    import fcntl
    import time

    from .journal import DAY, private_file

    if age_days < 1 or directory.is_symlink():
        raise ValueError("unsafe recovery purge")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ValueError("unsafe recovery directory")
        files = [directory / ("review.sqlite" + suffix) for suffix in ("", "-wal", "-shm", "-journal")]
        files.append(directory / "review.key")
        existing = [p for p in files if p.exists() or p.is_symlink()]
        for p in existing:
            private_file(p)
        if not existing or time.time() - max(p.stat().st_mtime for p in existing) < age_days * DAY:
            return False
        from .journal import create

        close_job(directory)
        if not (directory / "retired").exists():
            create(directory / "retired", b"")
        for p in existing:
            p.unlink()
        return True
    finally:
        os.close(fd)


def publication(directory: Path, out: Path, requested: str | None) -> str:
    """Persist publication identity before dispatch. Reject a crash after publishing the manifest."""
    import json
    import uuid

    from .journal import create, private_file
    from .report.publication import read_publication

    intent = directory / "publication"
    if not intent.exists():
        if (directory / "started").exists():
            raise ValueError("recovery publication intent missing")
        create(intent, json.dumps([str(out.resolve()), requested or uuid.uuid4().hex]).encode())
    private_file(intent)
    dest, identity = json.loads(intent.read_text(encoding="utf-8"))
    if dest != str(out.resolve()) or (requested and requested != identity) or uuid.UUID(identity).hex != identity:
        raise ValueError("recovery publication mismatch")
    previous = read_publication(out)
    if previous and previous.id == identity:
        raise ValueError("review already published")
    return identity


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Remove an expired recovery journal")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--age-days", type=int, default=7)
    args = parser.parse_args()
    print("removed" if purge(args.directory, age_days=args.age_days) else "retained")
