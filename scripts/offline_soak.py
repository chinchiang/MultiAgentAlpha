"""Monitor the offline retry and publication workload on Linux. Only a verified completion writes result.json."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from mara.report.publication import REQUIRED_REPORT_FILES, read_publication  # noqa: E402


def alerts(row: dict) -> list[str]:
    return [name for name, failed in (
        ("rss_kib", row["rss_kib"] >= 512 * 1024), ("fds", row["fds"] >= 256),
        ("free", row["free"] < 2**30), ("idle_s", row["idle_s"] >= 180),
    ) if failed]


def sample(pid: int, out: Path) -> dict:
    proc = Path("/proc") / str(pid)
    status = (proc / "status").read_text()
    fields = {line.split(":")[0]: int(line.split()[1]) for line in status.splitlines()
              if line.startswith(("VmRSS:", "VmHWM:", "Threads:"))}
    return {"rss_kib": fields["VmRSS"], "peak_kib": fields["VmHWM"], "threads": fields["Threads"],
            "fds": len(list((proc / "fd").iterdir())), "free": shutil.disk_usage(out).free}


def finish(out: Path, duration: int, workers: int) -> dict:
    lines = (out / "worker.log").read_text().splitlines()
    last = json.loads(lines[-2])
    count = last["completed"]
    record = read_publication(out / "published")
    if (last["workers"] != workers or last["elapsed"] < duration or count < 80 or count % (workers * 2)
            or not lines[-1].startswith(f"completed={count} attempts={count * 3} seconds=")):
        raise ValueError("incomplete workload")
    if (not record or not count - workers * 2 <= int(record.id) < count
            or any((out / "published" / name).read_text() != record.id for name in REQUIRED_REPORT_FILES)):
        raise ValueError("inconsistent publication")
    return {**last, "duration": duration, "attempts": count * 3, "publication": record.id}


def run(out: Path, duration: int, workers: int, interval: float = 15) -> dict:
    if not 1 <= duration <= 72 * 3600 or workers not in (8, 16, 32) or not 0 < interval <= 30:
        raise ValueError("invalid load parameters")
    out = out.resolve()
    out.mkdir(mode=0o700)
    start = updated = time.monotonic()
    started = dt.datetime.now(dt.UTC).isoformat()
    env = dict(os.environ, MARA_SOAK_SECONDS=str(duration), MARA_SOAK_WORKERS=str(workers))
    cmd = [sys.executable, "-u", str(Path(__file__).resolve()), "--worker", "--out", str(out)]
    size = 0
    with (out / "worker.log").open("xb") as log, (out / "resources.jsonl").open("x") as stream:
        with subprocess.Popen(cmd, stdout=log, env=env, cwd=ROOT) as child:
            try:
                while True:
                    try:
                        code = child.wait(timeout=interval)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    now = time.monotonic()
                    current = os.fstat(log.fileno()).st_size
                    if current > size:
                        size, updated = current, now
                        os.fsync(log.fileno())
                    try:
                        row = sample(child.pid, out)
                    except (OSError, KeyError):
                        # Linux may drop VmRSS before the child's exit status becomes available.
                        try:
                            code = child.wait(timeout=2)
                        except subprocess.TimeoutExpired as exc:
                            raise RuntimeError("worker still running without resource telemetry") from exc
                        break
                    row.update(seconds=now - start, idle_s=now - updated)
                    row["alerts"] = alerts(row)
                    stream.write(json.dumps(row) + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                    if row["alerts"]:
                        raise RuntimeError(f"load stopped: {row['alerts']}")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
            if code:
                raise RuntimeError(f"worker exited {code}")
        os.fsync(log.fileno())
    result = {**finish(out, duration, workers), "started": started, "ended": dt.datetime.now(dt.UTC).isoformat()}
    (out / "result.json").write_text(json.dumps(result) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux" or not __debug__:
        parser.error("requires Linux and enabled assertions")
    if args.worker:
        from tests.test_operational_recovery import test_service_recovers_under_contention

        test_service_recovers_under_contention(args.out)
    else:
        print(json.dumps(run(args.out, args.seconds, args.workers)))
