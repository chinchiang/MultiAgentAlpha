"""Bound resource and progress alerts, and verify the real offline child exits with a publication."""
import json
import sys

import pytest

from scripts import offline_soak as soak


def test_guard_limits():
    ok = {"rss_kib": 512 * 1024 - 1, "fds": 255, "free": 2**30, "idle_s": 179}
    assert soak.alerts(ok) == []
    for key, value in (("rss_kib", 512 * 1024), ("fds", 256), ("free", 2**30 - 1), ("idle_s", 180)):
        assert soak.alerts({**ok, key: value}) == [key]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux procfs")
def test_monitored_worker(tmp_path):
    out = tmp_path / "evidence"
    result = soak.run(out, 1, 8, interval=0.25)
    assert result["elapsed"] >= 1 and result["completed"] >= 80
    assert result["attempts"] == 3 * result["completed"]
    rows = [json.loads(line) for line in (out / "resources.jsonl").read_text().splitlines()]
    assert rows and all(row["rss_kib"] > 0 and row["fds"] > 0 and not row["alerts"] for row in rows)
    assert json.loads((out / "result.json").read_text()) == result
    with pytest.raises(FileExistsError):
        soak.run(out, 1, 8)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux procfs")
def test_procfs_disappears_while_exiting(tmp_path, monkeypatch):
    out = tmp_path / "probe"
    original = soak.sample
    missing = []

    def sample(pid, path):
        if b"completed=" in (out / "worker.log").read_bytes():
            missing.append(pid)
            raise KeyError("VmRSS")
        return original(pid, path)

    monkeypatch.setattr(soak, "sample", sample)
    command = soak.subprocess.Popen

    def linger(cmd, **kwargs):
        # Keep the worker alive for a moment after it wrote its final counts.
        code = "import runpy, sys, time; sys.argv.pop(0); runpy.run_path(sys.argv[0], run_name='__main__'); time.sleep(0.5)"
        return command([cmd[0], "-u", "-c", code, *cmd[2:]], **kwargs)

    monkeypatch.setattr(soak.subprocess, "Popen", linger)
    assert soak.run(out, 1, 8, interval=0.1)["completed"] >= 80 and missing
