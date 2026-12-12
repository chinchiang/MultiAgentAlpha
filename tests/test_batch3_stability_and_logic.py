"""Regression tests for Batch 3 stability and logic fixes:
1. GeminiProvider URL-encodes spec.model in the request path.
2. BedrockProvider classifies botocore network/timeout errors as provider_connection_failed, not provider_auth_failed.
3. reviewer_round verifies cross-batch provenance quotes against the full RepoContext (not only the single batch).
4. runner._sha256 guards its _HASHED cache with a lock.
5. ChildTable._wait clears child.proc even if on_exit raises, and ChildTable.stop does not report stopped twice.
6. JobRegistry cancel vs timeout race: a job cancelled before timeout wins stays cancelled, not timed_out."""

from __future__ import annotations

import json
import threading

import httpx
import pytest

from mara import reviewer_round
from mara.agents.context_agent import ContextItem, ContextView
from mara.audit import Audit
from mara.config import load_config
from mara.context.repo_map import RepoContext
from mara.progress import Progress
from mara.providers.base import STOP_END, Provider, RawReply
from mara.providers.bedrock_provider import BedrockProvider
from mara.providers.gemini_provider import GeminiProvider
from mara.tools import runner
from mara.web import jobs, procs
from mara.workspace import Workspace

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]


def test_gemini_provider_url_encodes_model_id():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode("ascii"))
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "{}"}]}}]})

    spec = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).models[0].model_copy(
        update={"provider": "gemini", "family": "gemini", "model": "../evil?x=1#frag",
                "base_url": None, "data_residency": "vendor_api_zdr"})
    client = httpx.Client(base_url="https://generativelanguage.googleapis.com/v1beta",
                          transport=httpx.MockTransport(handler))
    prov = GeminiProvider(spec, client=client, sleep=lambda _s: None)
    prov.complete(system="s", user="u", schema={"type": "object"}, role="reviewer")
    client.close()
    assert seen == ["/v1beta/models/..%2Fevil%3Fx%3D1%23frag:generateContent"]


@pytest.mark.parametrize("exc_name", [
    "EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError", "ConnectionClosedError",
])
def test_bedrock_provider_maps_botocore_network_errors_to_connection_failed(exc_name):
    exc_cls = type(exc_name, (Exception,), {"__module__": "botocore.exceptions"})

    class _FailingClient:
        class messages:
            @staticmethod
            def stream(**_kw):
                raise exc_cls("connection failed to https://bedrock.example")

    spec = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).models[0].model_copy(
        update={"provider": "bedrock", "family": "anthropic", "model": "global.anthropic.claude-opus-5-5",
                "region": "ap-southeast-1", "base_url": None, "data_residency": "vendor_api_zdr"})
    prov = BedrockProvider(spec, client=_FailingClient())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match=r"^provider_connection_failed$"):
        prov.complete(system="s", user="u", schema={"type": "object"}, role="reviewer")


def test_reviewer_round_verifies_cross_batch_context_view_provenance(tmp_path):
    """In a multi-batch review, a reviewer citing a file from context_view that lives in another batch must still pass
    provenance verification against the full RepoContext."""
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).model_copy(
        update={"dimensions": ["architecture"]})
    # Two files large enough to split across two batches when max_chars is small via monkeypatch on ctx.batches
    ctx = RepoContext(root=tmp_path, content={
        "a.py": "def entry(): return helper()\n",
        "b.py": "def helper(): return secret_query()\n",
    })
    ctx_view = ContextView(source_family="anthropic", source_model="m", items=[
        ContextItem(kind="container", name="helper", technology="Python",
                    file="b.py", line=1, quote="def helper(): return secret_query()"),
    ])

    class _CrossBatchReviewer(Provider):
        def complete(self, *, user: str, **kwargs) -> RawReply:
            if "a.py" in user and "b.py" not in user.split("<derived_data")[0]:
                return RawReply(STOP_END, answer_text=json.dumps({"findings": [{
                    "title": "cross-batch auth bypass", "cwe": "CWE-862", "standard_refs": [],
                    "provenance": [
                        {"file": "a.py", "line": 1, "quote": "def entry(): return helper()"},
                        {"file": "b.py", "line": 1, "quote": "def helper(): return secret_query()"},
                    ],
                    "reachability": "reachable", "reachability_argument": "calls helper",
                    "exploit_sketch": "call entry",
                    "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                    "model_confidence": 0.8,
                }]}))
            return RawReply(STOP_END, answer_text=json.dumps({"findings": []}))

    # Force two single-file batches
    orig_batches = ctx.batches
    def _two_batches():
        yield RepoContext(root=tmp_path, content={"a.py": ctx.content["a.py"]})
        yield RepoContext(root=tmp_path, content={"b.py": ctx.content["b.py"]})
    assert orig_batches is not None
    ctx.batches = _two_batches  # type: ignore[method-assign]

    providers = {n: _CrossBatchReviewer(cfg.model_by_name(n)) for n in cfg.roles.reviewers}
    audit = Audit()
    found = reviewer_round.run(ctx, ctx_view, cfg=cfg, providers=providers, audit=audit,
                               say=lambda _m: None, progress=Progress(), egress_blocked=False)
    assert len(found.findings) == 1
    assert all(p.verified for p in found.findings[0].provenance)
    assert audit["findings_with_unverified_quotes"] == 0


def test_runner_sha256_uses_lock_around_cache():
    assert hasattr(runner, "_HASHED_LOCK") and isinstance(runner._HASHED_LOCK, type(threading.Lock()))


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_child_table_wait_clears_proc_on_on_exit_error_and_stop_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr(procs, "stop", lambda _p, **_k: None)
    table = procs.ChildTable()
    done = threading.Event()

    class _FakeProc:
        pid = 99999
        def wait(self):
            done.wait(timeout=2.0)
            return 0
        def poll(self):
            return None if not done.is_set() else 0

    def bad_exit(_cid, _code, _stopped):
        raise RuntimeError("boom")

    table.start("t", "c1", ["true"], cwd=tmp_path, log_path=tmp_path / "l.log", env={},
                tag=None, on_exit=bad_exit, starter=lambda *_a, **_k: _FakeProc())
    done.set()
    table._children[("t", "c1")].waiter.join(timeout=2.0)
    assert table._children[("t", "c1")].proc is None

    # Second: stop() on an already-stopped child whose proc.poll() is still None must return "exited", not "stopped"
    block = threading.Event()
    class _SlowProc:
        pid = 99998
        def wait(self):
            block.wait(timeout=2.0)
            return -15
        def poll(self):
            return None

    table.start("t", "c2", ["true"], cwd=tmp_path, log_path=tmp_path / "l2.log", env={},
                tag=None, on_exit=lambda *_: None, starter=lambda *_a, **_k: _SlowProc())
    # Mark already stopped as if another thread won table.lock first
    with table.lock:
        table._children[("t", "c2")].stopped = True
    # Release proc so waiter.join finishes quickly
    block.set()
    assert table.stop("t", "c2") == "exited"


def test_job_registry_cancel_wins_over_concurrent_timeout(tmp_path, monkeypatch):
    """If cancel() stops a job while _time_out() is racing, the job must be recorded cancelled, not timed_out."""
    table = procs.ChildTable()
    reg = jobs.JobRegistry(ROOT, tmp_path, table=table)
    reg.timeouts["install_tools"] = 60.0
    started = threading.Event()
    release = threading.Event()
    entered_stop = threading.Event()
    allow_timeout_stop = threading.Event()

    class _FakeProc:
        pid = 88888
        def wait(self):
            started.set()
            release.wait(timeout=3.0)
            return -15
        def poll(self):
            return None if not release.is_set() else -15

    monkeypatch.setattr(procs, "spawn", lambda *_a, **_k: _FakeProc())
    orig_stop = procs.stop
    def _fake_stop(proc, grace=procs.STOP_GRACE_SECONDS):
        release.set()
    monkeypatch.setattr(procs, "stop", _fake_stop)
    assert orig_stop is not None

    job = reg.create(jobs.JobRequest(kind="install_tools"))
    job_id = job["id"]
    assert started.wait(timeout=2.0)

    # Simulate _time_out firing and racing with cancel(): intercept children.stop for _time_out
    orig_children_stop = reg.children.stop
    def _racing_stop(cid):
        if threading.current_thread().name == "timeout-racer":
            entered_stop.set()
            allow_timeout_stop.wait(timeout=2.0)
        return orig_children_stop(cid)
    monkeypatch.setattr(reg.children, "stop", _racing_stop)

    t = threading.Thread(target=reg._time_out, args=(job_id,), name="timeout-racer")
    t.start()
    assert entered_stop.wait(timeout=2.0)
    # Now user cancels before timeout's stop runs
    result = reg.cancel(job_id)
    allow_timeout_stop.set()
    t.join(timeout=2.0)
    assert result["status"] == "cancelled"
    assert reg.get(job_id)["status"] == "cancelled"
