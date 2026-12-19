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
