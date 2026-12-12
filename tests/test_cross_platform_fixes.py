"""Regression tests for cross-platform and workbench cleanup fixes:
1. server.serve() schedules delayed removal of the browser redirect file carrying #token=... instead of leaving it on
   disk for the server's entire lifetime (and cancels the timer on shutdown).
2. publication._lock() on win32 seeks to byte 0 and retries LK_NBLCK on contention rather than failing after 10 s with
   LK_LOCK."""

from __future__ import annotations

import sys
import threading
import types
from pathlib import Path

from mara.report import publication
from mara.web import server


def test_serve_schedules_delayed_cleanup_of_browser_redirect_file(tmp_path, monkeypatch):
    """After opening the browser on the redirect page, serve() schedules a daemon timer to unlink it while the server
    keeps running, and cancels the timer on shutdown."""
    opened: list[Path] = []
    timers: list[dict] = []

    class _FakeTimer:
        def __init__(self, interval, fn, args=None, kwargs=None):
            self.interval = interval
            self.fn = fn
            self.args = args or ()
            self.kwargs = kwargs or {}
            self.daemon = False
            self.started = False
            self.cancelled = False
            timers.append({"timer": self})

        def start(self):
            self.started = True

        def cancel(self):
            self.cancelled = True

    class _FakeServer:
        url = "http://127.0.0.1:8765/"
        token = "tok123"
        port = 8765

        def __init__(self):
            self.root = tmp_path
            self.out_dir = tmp_path
            self.runs = types.SimpleNamespace(runs_dir=tmp_path / "runs", stop_survivors=lambda: [])
            self.jobs = types.SimpleNamespace(stop_survivors=lambda: [])

        def serve_forever(self):
            # Simulate timer firing while server is still running: redirect file should already be unlinked
            assert len(timers) == 1
            t = timers[0]["timer"]
            assert t.started and t.daemon and t.interval == server.REDIRECT_TTL_SECONDS
            t.fn(*t.args, **t.kwargs)
            assert not opened[0].exists(), "redirect file must be removed once the timer fires"
            raise KeyboardInterrupt

        def close(self):
            pass

    monkeypatch.setattr(server, "make_server", lambda **_k: _FakeServer())
    monkeypatch.setattr(server, "_stop_on_signals", lambda: {})
    monkeypatch.setattr(server.threading, "Timer", _FakeTimer)

    def _fake_open(uri: str) -> bool:
        opened.append(Path(uri.removeprefix("file://")))
        return True

    monkeypatch.setitem(sys.modules, "webbrowser", types.SimpleNamespace(open=_fake_open))
    server.serve(host="127.0.0.1", port=8765, root=tmp_path, out_dir=tmp_path, open_browser=True, echo=lambda _m: None)
    assert timers[0]["timer"].cancelled


def test_publication_win32_lock_seeks_zero_and_retries_nonblocking(tmp_path, monkeypatch):
    """On win32, _lock() uses LK_NBLCK with retry (never failing after LK_LOCK's 10 s limit) and locks/unlocks byte 0."""
    calls: list[tuple[int, int, int]] = []
    attempts = {"n": 0}
    sleeps: list[float] = []

    def _locking(fd: int, mode: int, nbytes: int) -> None:
        pos = __import__("os").lseek(fd, 0, __import__("os").SEEK_CUR)
        calls.append((mode, nbytes, pos))
        if mode == 2:  # LK_NBLCK
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise OSError("locked")

    fake_msvcrt = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, LK_LOCK=1, locking=_locking)
    monkeypatch.setattr(publication.sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(publication.time, "sleep", sleeps.append)

    # Pre-populate the lock file with non-empty bytes so "ab" would position at EOF (> 0) if not seek(0)'d
    lock_dir = tmp_path / publication.LOCK_DIR
    lock_dir.mkdir()
    (lock_dir / "lock").write_bytes(b"existing-bytes")

    entered = threading.Event()
    with publication._lock(tmp_path):
        entered.set()
    assert entered.is_set()
    # 3 LK_NBLCK attempts at offset 0 (2 retries -> 2 sleeps), then 1 LK_UNLCK at offset 0
    assert calls == [(2, 1, 0), (2, 1, 0), (2, 1, 0), (0, 1, 0)]
    assert len(sleeps) == 2
