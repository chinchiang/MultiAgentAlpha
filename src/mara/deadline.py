"""Review deadline and cooperative cancellation. A main-thread POSIX review can interrupt blocking work."""

from __future__ import annotations

import signal
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import WRAPPER_ASSIGNMENTS, wraps
from pathlib import Path

from .journal import create, private_file

until: float | None = None
_end: ContextVar[float | None] = ContextVar("review_end", default=None)
_cancel: ContextVar[threading.Event | None] = ContextVar("review_cancel", default=None)


def remaining() -> float | None:
    end = _end.get()
    event = _cancel.get()
    if event and event.is_set():
        raise SystemExit("review cancelled")
    if end is None:
        return None
    left = end - time.monotonic()
    if left <= 0:
        raise SystemExit("review deadline expired")
    return left


def timed(run):
    @wraps(run, assigned=(*WRAPPER_ASSIGNMENTS, "__kwdefaults__"))
    def wrapped(self, *args, **kwargs):
        token = _cancel.set(self.cancel)
        try:
            with deadline(self.cfg.limits.max_seconds, self.checkpoint):
                remaining()
                report = run(self, *args, **kwargs)
                remaining()
                return report
        finally:
            _cancel.reset(token)

    return wrapped


@contextmanager
def deadline(seconds: int | None, directory: Path | None) -> Iterator[None]:
    global until
    if seconds is None or _end.get() is not None:
        yield
        return
    interrupt = (hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
                 and not signal.getitimer(signal.ITIMER_REAL)[0])
    left = float(seconds)
    if directory:
        clock = directory / "deadline"
        if not clock.exists():
            if (directory / "started").exists():
                raise ValueError("recovery deadline missing")
            create(clock, str(time.time() + seconds).encode())
        private_file(clock)
        left = float(clock.read_text(encoding="ascii")) - time.time()
    if not 0 < left <= seconds:
        raise ValueError("review deadline expired or clock moved backwards")

    def expire(*_: object) -> None:
        raise SystemExit("review deadline expired")

    token = _end.set(time.monotonic() + left)
    if not interrupt:
        try:
            yield
            remaining()
        finally:
            _end.reset(token)
        return
    old = signal.signal(signal.SIGALRM, expire)
    try:
        until = time.monotonic() + left
        signal.setitimer(signal.ITIMER_REAL, left)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
        until = None
        _end.reset(token)


def propagated(function):
    """Each parallel exchange gets its own copy of the calling review's deadline and cancellation event."""
    from contextvars import copy_context

    context = copy_context()

    def invoke(item):
        return context.copy().run(function, item)

    return invoke
