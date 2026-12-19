"""Bounded contention and recovery probes. Set MARA_SOAK_SECONDS for a longer offline run."""
from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import pytest

from mara.providers.openai_compatible import OpenAICompatibleProvider
from mara.report.publication import REQUIRED_REPORT_FILES, publish, read_publication
from tests.test_live_providers import GOOD, _call, _chat, _spec


def test_service_recovers_under_contention(tmp_path):
    duration = int(os.environ.get("MARA_SOAK_SECONDS", "0"))
    workers = int(os.environ.get("MARA_SOAK_WORKERS", "8"))
    assert workers in (8, 16, 32)
    assert 0 <= duration <= 72 * 3600
    started_cpu = time.process_time()
    next_report = 0.0
    destination = tmp_path / "published"
    destination.mkdir()
    started = time.monotonic()

    def review(index):
        calls = 0

        def respond(request):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ReadTimeout("offline", request=request)
            if calls == 2:
                return httpx.Response(503)
            return _chat(json.dumps(GOOD))

        spec = _spec()
        with httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(respond)) as client:
            reply = _call(OpenAICompatibleProvider(spec, client=client, sleep=lambda seconds: None))
            assert reply.data == GOOD and calls == 3
        with TemporaryDirectory(dir=tmp_path) as directory:
            staging = Path(directory)
            for name in REQUIRED_REPORT_FILES:
                (staging / name).write_text(str(index))
            publish(staging, destination, publication_id=str(index))
        return index

    count = 0
    with ThreadPoolExecutor(max_workers=workers) as executor:
        while True:
            batch = set(executor.map(review, range(count, count + workers * 2)))
            count += len(batch)
            result = read_publication(destination)
            assert result and int(result.id) in batch
            assert all((destination / name).read_text() == result.id for name in REQUIRED_REPORT_FILES)
            elapsed = time.monotonic() - started
            if duration and (elapsed >= next_report or elapsed >= duration):
                print(json.dumps({"workers": workers, "completed": count, "elapsed": elapsed,
                                  "cpu_seconds": time.process_time() - started_cpu,
                                  "report_bytes": sum(p.stat().st_size for p in destination.iterdir() if p.is_file())}), flush=True)
                next_report = elapsed + 60
            if count >= 80 and elapsed >= duration:
                break
            if duration:
                time.sleep(.12)
    print(f"completed={count} attempts={3 * count} seconds={time.monotonic() - started:.2f}")


def test_exhaustion_then_next_request_recovers():
    attempts = 0

    def respond(request):
        nonlocal attempts
        attempts += 1
        return httpx.Response(429) if attempts <= 3 else _chat(json.dumps(GOOD))

    spec = _spec()
    with httpx.Client(base_url=spec.base_url, transport=httpx.MockTransport(respond)) as client:
        provider = OpenAICompatibleProvider(spec, client=client, sleep=lambda seconds: None)
        with pytest.raises(RuntimeError, match="provider_http_error:429"):
            _call(provider)
        assert attempts == 3
        assert _call(provider).data == GOOD and attempts == 4
