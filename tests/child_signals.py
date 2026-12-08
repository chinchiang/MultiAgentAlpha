"""Drivers of a child that runs until stopped, for the tests of a parent stopping its child with its process group
(tests/test_process_group.py, the calibration runner's and the model evaluation's tests): the child writes its pid and
its grandchild's to a file, and the test waits for both to be gone. A child's end is read from /proc (needs_proc), so
these tests run where there is one (Linux) and are skipped elsewhere."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

needs_proc = pytest.mark.skipif(not Path("/proc/self/stat").is_file(), reason="a child's end is read from /proc/<pid>/stat")

# A child that starts a grandchild, writes both pids to the file it is given, then runs until stopped.
CHILD = """
import subprocess, sys, time
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
open(sys.argv[1], "w").write(f"{__import__('os').getpid()} {grandchild.pid}")
time.sleep(120)
"""

def gone(pid: int) -> bool:
    """No process with this pid, or a zombie its new parent has not reaped yet."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0]
    except FileNotFoundError:
        return True
    return state == "Z"


def wait_gone(pids: list[int], within: float = 15.0) -> list[int]:
    deadline = time.monotonic() + within
    while time.monotonic() < deadline and not all(gone(p) for p in pids):
        time.sleep(0.05)
    return [p for p in pids if not gone(p)]


def start_driver(tmp_path: Path, driver: str, *args: str) -> tuple[subprocess.Popen[str], list[int]]:
    """Start `driver` with the src/ of this checkout first on PYTHONPATH; wait for the child to write its and its
    grandchild's pids; return the driver and the two pids."""
    pids = tmp_path / "pids"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), os.environ.get("PYTHONPATH", "")])}
    driver_proc = subprocess.Popen([sys.executable, "-c", driver, *args, str(pids)], cwd=tmp_path, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not (pids.is_file() and pids.read_text().strip()):
        time.sleep(0.05)
    assert pids.is_file(), "the child never wrote its pids"
    return driver_proc, [int(p) for p in pids.read_text().split()]


def ended(driver: subprocess.Popen[str], within: float = 20.0) -> bool:
    """Whether the driver has exited within `within` seconds; a driver still waiting on a child it failed to stop has
    not, and the test goes on to find which child still runs."""
    try:
        driver.wait(timeout=within)
    except subprocess.TimeoutExpired:
        return False
    return True


@contextmanager
def left_nothing_running(driver: subprocess.Popen[str], *pids: int) -> Iterator[None]:
    """Whatever the test finds, kill what of the driver and the children it names still runs once the test is done."""
    try:
        yield
    finally:
        for pid in pids:
            if not gone(pid):
                os.kill(pid, signal.SIGKILL)
        if driver.poll() is None:
            driver.kill()
