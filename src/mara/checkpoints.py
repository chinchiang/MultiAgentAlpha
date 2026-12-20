"""Authenticated, single-review checkpoints for completed context and reviewer batches.

A private POSIX directory belongs to one review. Its lock is released by the OS even after process death.
Only typed findings, verified context items, reply accounting and served model names are persisted.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

from pydantic import TypeAdapter

from . import __version__
from .providers.budget import ExchangeBudget, Limited

if TYPE_CHECKING:
    from .config import MaraConfig
    from .context.repo_map import RepoContext
    from .providers.base import Provider

T = TypeVar("T")
MAX_BYTES = 64 * 1024 * 1024


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _private(path: Path, target: Path, output: Path, *, directory: bool) -> None:
    meta = path.stat()
    expected = stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode)
    if (not expected or path.resolve() != path or meta.st_uid != os.geteuid() or meta.st_mode & 0o077
            or path.is_relative_to(target.resolve()) or path.is_relative_to(output.resolve())):
        raise ValueError("private checkpoint storage outside target and output required")


class ProviderOutage(RuntimeError):
    """A provider failed during an opted-in review. Keep the session open for another attempt."""


class Checkpoints:
    def __init__(self, folder: Path, key: bytes, fd: int, budget: ExchangeBudget):
        self.folder = folder
        self._key = key
        self.fd = fd
        self.budget = budget
        self.reused = 0
        self.binding = ""

    def _write(self, name: str, payload: bytes) -> None:
        if len(payload) > MAX_BYTES:
            raise ValueError("checkpoint too large")
        tag = hmac.digest(self._key, name.encode() + b"\0" + payload, "sha256")
        # The exclusive session lock lets a retry reclaim only this key and destination's staging file.
        token = hmac.digest(self._key, b"staging\0" + name.encode(), "sha256").hex()
        pending = self.folder / (".writing-" + token)
        try:
            meta = pending.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_nlink != 1:
                raise ValueError("unsafe checkpoint staging file")
            pending.unlink()
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(tag)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(pending, self.folder / name)
        except BaseException:
            pending.unlink(missing_ok=True)
            raise
        os.fsync(self.fd)

    def _read(self, name: str) -> bytes | None:
        try:
            fd = os.open(self.folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_BYTES + 32:
                raise ValueError("invalid checkpoint file")
            tag, payload = stream.read(32), stream.read(meta.st_size)
        expected = hmac.digest(self._key, name.encode() + b"\0" + payload, "sha256")
        if not hmac.compare_digest(tag, expected):
            raise ValueError("invalid checkpoint authentication")
        return payload

    def bind(self, ctx: RepoContext, cfg: MaraConfig, providers: Mapping[str, Provider], base: str | None) -> None:
        from .context import repo_map

        files = sorted((Path(__file__).parent / "prompts").glob("*.md"))
        files.extend(sorted(Path(__file__).parent.rglob("*.py")))
        models = {}
        for name, provider in providers.items():
            inner = provider.inner if isinstance(provider, Limited) else provider
            models[name] = [type(inner).__module__, type(inner).__qualname__, inner.spec.model_dump_json(), inner.model]
            models[name].append(_digest(getattr(inner, "labels", None)))
            fixtures = getattr(inner, "fixtures", None)
            if fixtures:
                files.extend(sorted(Path(fixtures).glob("*.json")))
        assets = [(str(p), hashlib.sha256(p.read_bytes()).hexdigest()) for p in dict.fromkeys(files)]
        self.binding = _digest([__version__, str(self.folder), str(ctx.root), ctx.identity, ctx.coverage(), ctx.summary(), base,
                                ctx.max_batch_chars, repo_map.MAX_TOTAL_CHARS, cfg.model_dump_json(), models, assets])
        previous = self._read("review")
        if previous is None:
            if any(not item.name.startswith(".writing-") for item in self.folder.iterdir()):
                raise ValueError("expected empty checkpoint directory")
            self._write("review", self.binding.encode())
        elif previous != self.binding.encode():
            raise ValueError("review changed since checkpoint")

    def name(self, stage: str, batch: RepoContext, view: str = "") -> str:
        return _digest([self.binding, stage, list(batch.content), view])

    def restore(self, name: str, codec: TypeAdapter[T], providers: list[Provider], calls: int) -> T | None:
        payload = self._read(name)
        if payload is None:
            return None
        data = json.loads(payload)
        value = codec.validate_json(data["result"], strict=True)
        for provider, served in zip(providers, data["served"], strict=True):
            provider.served_models.update(served)
        if self.budget.limit is not None:
            for _ in range(calls):
                if not self.budget.take():
                    raise ValueError("checkpoint exceeds exchange limit")
        self.reused += calls
        return value

    def save(self, name: str, codec: TypeAdapter[T], providers: list[Provider], result: T) -> None:
        data = {"result": codec.dump_json(result).decode(), "served": [sorted(p.served_models) for p in providers]}
        self._write(name, json.dumps(data).encode())


@contextmanager
def session(target: Path, output: Path, budget: ExchangeBudget) -> Iterator[Checkpoints | None]:
    location = os.getenv("MARA_RESUME_DIR")
    if location is None:
        yield None
        return
    if os.name != "posix":
        raise ValueError("checkpoint recovery requires POSIX locking")
    import fcntl

    folder = Path(location)
    secret = Path(os.getenv("MARA_RESUME_KEY_FILE", ""))
    _private(folder, target, output, directory=True)
    _private(secret, target, output, directory=False)
    if secret.is_relative_to(folder) or secret.stat().st_size != 32:
        raise ValueError("separate 32-byte checkpoint key required")
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        key = secret.read_bytes()
        if len(key) != 32:
            raise ValueError("checkpoint key size changed")
        state = Checkpoints(folder, key, fd, budget)
        if state._read("finished") is not None:
            raise ValueError("review already finished, use a new checkpoint directory")
        yield state
        if state.binding:
            state._write("finished", state.binding.encode())
    finally:
        os.close(fd)
