"""Ordered, file-backed storage for redacted review content. Reads verify the exact bytes indexed on write."""
from __future__ import annotations

import hashlib
import tempfile
import threading
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO


class Snapshot(MutableMapping[str, str]):
    """Append each file once, keeping offsets and digests in memory. Reviewers share the same temporary stream."""

    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.index: dict[str, tuple[int, int, bytes]] = {}
        self.lock = threading.Lock()

    def __len__(self) -> int:
        return len(self.index)

    def __iter__(self) -> Iterator[str]:
        return iter(self.index)

    def __contains__(self, key: object) -> bool:
        return key in self.index

    def __getitem__(self, key: str) -> str:
        with self.lock:
            position, size, digest = self.index[key]
            self.stream.seek(position)
            raw = self.stream.read(size)
        if hashlib.sha256(raw).digest() != digest:
            raise OSError("review snapshot changed or truncated")
        return raw.decode()

    def __setitem__(self, key: str, value: str) -> None:
        raw = value.encode()
        with self.lock:
            position = self.stream.seek(0, 2)
            if self.stream.write(raw) != len(raw):
                raise OSError("short write to review snapshot")
            self.index[key] = position, len(raw), hashlib.sha256(raw).digest()

    def __delitem__(self, key: str) -> None:
        del self.index[key]


@contextmanager
def content_store(spool: bool, target: Path, directory: Path | None = None) -> Iterator[MutableMapping[str, str]]:
    """Keep the snapshot outside the target and close it on normal return, cancellation or failure."""
    if not spool:
        yield {}
        return
    base = (directory or Path(tempfile.gettempdir())).resolve()
    if base.is_relative_to(target.resolve()):
        raise ValueError("review snapshot must be outside the target")
    with tempfile.TemporaryFile(dir=base) as stream:
        yield Snapshot(stream)
