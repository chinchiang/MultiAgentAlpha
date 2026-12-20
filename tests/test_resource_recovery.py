"""Real kernel resource limits in a disposable Linux process, with no change to the caller's limits."""
from __future__ import annotations

import errno
import gc
import json
import os
import signal
import subprocess
import sys
import tracemalloc
from pathlib import Path

import pytest

from mara.context.snapshot import content_store

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux process limits and fd accounting")


def cycle(directory: Path) -> int:
    with content_store(True, directory / "target", directory) as store:
        for i in range(8):
            store[str(i)] = chr(65 + i) * 65536
        for i in reversed(range(8)):
            assert store[str(i)] == chr(65 + i) * 65536
        return os.fstat(store.stream.fileno()).st_size


def exercise(directory: Path, rounds: int) -> dict:
    import resource

    def descriptors():
        return len(os.listdir("/proc/self/fd"))

    tracemalloc.start()
    for _ in range(10):
        size = cycle(directory)
    gc.collect()
    before = descriptors()
    initial = tracemalloc.get_traced_memory()[0]
    for _ in range(rounds):
        assert cycle(directory) == size
        assert descriptors() == before
    gc.collect()
    retained = tracemalloc.get_traced_memory()[0] - initial
    tracemalloc.stop()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    held = []
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, 32), hard))
        for _ in range(32):
            try:
                held.append(os.open(os.devnull, os.O_RDONLY))
            except OSError as exc:
                assert exc.errno == errno.EMFILE
                break
        with pytest.raises(OSError) as no_handle:
            cycle(directory)
        assert no_handle.value.errno == errno.EMFILE
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    assert descriptors() == before and cycle(directory) == size

    limits = resource.getrlimit(resource.RLIMIT_FSIZE)
    previous = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (1024, limits[1]))
        with pytest.raises(OSError) as full:
            cycle(directory)
        assert full.value.errno == errno.EFBIG
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, limits)
        signal.signal(signal.SIGXFSZ, previous)
    assert cycle(directory) == size
    return {"cycles": rounds, "snapshot_bytes": size, "retained_bytes": retained, "initial_fds": before,
            "final_fds": descriptors(), "errors": [no_handle.value.errno, full.value.errno]}


def cycles() -> int:
    rounds = int(os.getenv("MARA_RESOURCE_CYCLES", "30"))
    if not 1 <= rounds <= 10000:
        raise ValueError("expected 1 to 10000 cycles")
    return rounds


def test_resource_recovery(tmp_path):
    rounds = cycles()
    cmd = [sys.executable, str(Path(__file__).resolve()), str(tmp_path)]
    result = json.loads(subprocess.check_output(cmd, timeout=120))
    assert result["cycles"] == rounds and result["snapshot_bytes"] == 524288
    assert result["retained_bytes"] < 65536
    assert result["initial_fds"] == result["final_fds"]
    assert result["errors"] == [errno.EMFILE, errno.EFBIG]
    assert not list(tmp_path.iterdir())
    print(json.dumps(result))


if __name__ == "__main__":
    print(json.dumps(exercise(Path(sys.argv[1]), cycles())))
