"""Children run in a process group of their own, and stopped with it, so that a stop reaches the tools a child started
too. The workbench (GLOSSARY.md: workbench; docs/adr/0006-local-web-workbench.md, whose children run in their own
process groups so that the server stops them itself) starts its children with new_group (mara.web.procs.spawn) and
stops them with stop and stop_all; the calibration runner (scripts/calibration_run.py) and the model evaluation
(scripts/model_eval.py run) run theirs with run_child. mara.web.procs.stop_survivor, which holds no Popen, signals a
survivor's group itself.

A child is the leader of a new process group (POSIX: a new session; Windows: CREATE_NEW_PROCESS_GROUP). Stopping it
sends SIGTERM to the group (terminate() on Windows), waits a grace time, then SIGKILL (kill() on Windows) to what still
runs. run_child runs one child to its end as subprocess.run does, and while it runs in the main thread, a SIGTERM or
SIGINT to the parent, one the parent did not ignore, stops the child and its group and ends the parent with SystemExit, naming the signal and the
child: the group of its own keeps a terminal's Ctrl-C from reaching the child, so the parent stops the child itself
(terminate: SIGTERM to the group, then kill: SIGKILL after the grace).

Not pure: it starts, signals and waits for processes, installs signal handlers while run_child runs, and reads the
clock (the deadlines of a stop).
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any

STOP_GRACE_SECONDS = 10.0
KILL_WAIT_SECONDS = 5.0  # how long a stop waits for the children it killed to exit
_POLL_SECONDS = 0.2  # how often run_child's wait wakes to look whether a signal's grace has passed
_SIGNALS = (signal.SIGTERM, signal.SIGINT)


def new_group() -> dict[str, Any]:
    """The subprocess.Popen keywords that make a child the leader of a process group of its own."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def terminate(proc: subprocess.Popen[Any]) -> None:
    """Ask the child and its process group to exit (SIGTERM; terminate() on Windows)."""
    try:
        if sys.platform != "win32":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def kill(proc: subprocess.Popen[Any]) -> None:
    """Kill the child and its process group (SIGKILL on POSIX; taskkill /T /F with kill() fallback on Windows)."""
    try:
        if sys.platform != "win32":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            try:
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _wait_until(to_wait: list[subprocess.Popen[Any]], deadline: float) -> None:
    for proc in to_wait:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass


def stop_all(to_stop: Sequence[subprocess.Popen[Any]], grace: float, *,
             kill: Callable[[subprocess.Popen[Any]], None] = kill) -> None:
    """Terminate every child still running; kill, with `kill`, those still running `grace` seconds later and give them
    up to KILL_WAIT_SECONDS more to exit, each wait one deadline for all."""
    running = [p for p in to_stop if p.poll() is None]
    for p in running:
        terminate(p)
    _wait_until(running, time.monotonic() + grace)
    to_kill = [p for p in running if p.poll() is None]
    for p in to_kill:
        kill(p)
    _wait_until(to_kill, time.monotonic() + KILL_WAIT_SECONDS)


def stop(proc: subprocess.Popen[Any], grace: float = STOP_GRACE_SECONDS) -> None:
    """Terminate the child and its process group; kill it when it has not exited after `grace` seconds."""
    stop_all([proc], grace)


def _named(argv: Sequence[str]) -> str:
    """The first seven parts of `argv`, as a stop names the child: the program given to `-c` shown as <code>."""
    parts = list(argv)[:7]
    return " ".join("<code>" if i and parts[i - 1] == "-c" else p for i, p in enumerate(parts))


def _group_running(proc: subprocess.Popen[Any]) -> bool:
    """Whether signal 0 reaches a process of the child's group (POSIX: a zombie not yet reaped counts, one this process
    may not signal does not; False on Windows, where a group is not signalled)."""
    if sys.platform == "win32":
        return False
    try:
        os.killpg(proc.pid, 0)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    return True


def run_child(argv: Sequence[str], *, capture_output: bool = False, grace: float = STOP_GRACE_SECONDS,
              timeout: float | None = None, **popen: Any) -> subprocess.CompletedProcess[Any]:
    """Run `argv` to its end in a process group of its own and return it as subprocess.run does (`capture_output`, and
    every other keyword subprocess.Popen takes, as there). In the main thread, a SIGTERM or SIGINT to this process sends
    SIGTERM to the child's group (terminate) and, `grace` seconds after the first such signal, SIGKILL to what of the
    group still runs (kill), the child ended or not; once the group no longer runs or has been sent SIGKILL, SystemExit
    is raised naming the first signal and the child (its pid and the first seven parts of `argv`, a `-c` program shown
    as <code>). A signal this process ignored when run_child was called (SIG_IGN, as in a job a shell put in the
    background) stays ignored. The handler raises nothing: a signal that comes before the child exists is acted on once
    it does, and one that comes while the child is stopped only stops it again. KILL_WAIT_SECONDS after the kill, the
    child's pipes are no longer read: a process that left the group (setsid) and holds them cannot keep this process
    waiting. Any other exception out of the wait (an error reading its pipes, say) stops the child too (stop, with
    `grace`), then propagates; subprocess.run kills its child in that case. The handlers that were there before are put
    back either way. In another thread no handler is installed. A timeout in seconds kills the group and raises TimeoutExpired."""
    deadline = None if timeout is None else time.monotonic() + timeout
    if capture_output:
        popen.setdefault("stdout", subprocess.PIPE)
        popen.setdefault("stderr", subprocess.PIPE)
    previous: dict[signal.Signals, Any] = {}
    received: list[tuple[int, float]] = []  # (signal, when) of each signal, the first one acted on
    started: list[subprocess.Popen[Any]] = []
    killed_at: float | None = None  # when the group was sent SIGKILL

    def on_signal(signum: int, frame: object) -> None:
        received.append((signum, time.monotonic()))
        if started:
            terminate(started[0])

    if threading.current_thread() is threading.main_thread():
        for sig in _SIGNALS:
            if signal.getsignal(sig) is not signal.SIG_IGN:
                previous[sig] = signal.signal(sig, on_signal)
    try:
        proc = subprocess.Popen(list(argv), **popen, **new_group())
        started.append(proc)
        if received:  # signalled while the child was being started
            terminate(proc)
        try:
            out = err = None
            while True:
                try:
                    # never an untimed wait: one resumed after the handler would not see the grace pass
                    out, err = proc.communicate(timeout=_POLL_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    if timeout is not None and deadline is not None and not received and time.monotonic() >= deadline:
                        kill(proc)
                        raise subprocess.TimeoutExpired(_named(argv), timeout) from None
                    if received and killed_at is None and time.monotonic() - received[0][1] >= grace:
                        kill(proc)
                        killed_at = time.monotonic()
                    if killed_at is not None and time.monotonic() - killed_at >= KILL_WAIT_SECONDS:
                        proc.wait(timeout=KILL_WAIT_SECONDS)  # the child itself is dead; only its pipes are held
                        break
        except BaseException:
            stop(proc, grace)
            raise
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    # after the handlers are put back, so that no signal comes between this look at the group and the SystemExit
    while received and killed_at is None and _group_running(proc):  # what of the group outlived the child
        if time.monotonic() - received[0][1] >= grace:
            kill(proc)
            killed_at = time.monotonic()
        else:
            time.sleep(_POLL_SECONDS)
    if received:
        name = signal.Signals(received[0][0]).name
        raise SystemExit(f"{name}: the child {proc.pid} ({_named(argv)} ...) and its process group no longer run; "
                         "no further child starts")
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, err)
