"""Offline scale acceptance. Measure three independent Linux review processes with a simulated provider outage."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.checkpoints import ProviderOutage  # noqa: E402
from mara.config import LimitsConfig, load_config  # noqa: E402
from mara.pipeline import Pipeline  # noqa: E402
from mara.providers.mock import MockProvider  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def corpus(target: Path, files: int) -> None:
    target.mkdir()
    for i in range(files):
        (target / f"entry{i}.py").write_bytes((f"entry = {1000 + i}\n" + "sample_value = 123456789\n" * 999).encode())


class OutageMock(MockProvider):
    """Count actual provider calls, including unsuccessful ones. Only the configured worker fails."""

    fail_after: int | None = None
    reviewer_calls = 0
    failures = 0

    def complete(self, **kwargs):
        role = kwargs["role"]
        if role.startswith("reviewer:"):
            self.reviewer_calls += 1
            if self.fail_after is not None and self.reviewer_calls > self.fail_after:
                self.calls.append(role)
                self.failures += 1
                raise RuntimeError("provider_service_unavailable:503")
            if role != "reviewer:vulnerabilities" or '<file path="entry0.py">' not in kwargs["user"]:
                from mara.providers.base import STOP_END, RawReply

                self.calls.append(role)
                return RawReply(STOP_END, structured={"findings": []})
        return super().complete(**kwargs)


def worker(root: Path, phase: str, after: int, spool: bool) -> dict:
    import resource

    cfg = load_config(ROOT / "config/mara.mock.yaml", Workspace(ROOT))
    cfg.limits = LimitsConfig(max_repository_chars=32_000_000, max_exchanges=4000, spool_context=spool)
    pipe = Pipeline(cfg, root=ROOT, out_dir=root / phase)
    panel = {m.name: OutageMock(m, str(root / "mock")) for m in cfg.models}
    pipe.providers.update(panel)
    if phase == "outage":
        panel[cfg.roles.reviewers[0]].fail_after = after * len(cfg.dimensions)
    start = time.monotonic()
    try:
        report = pipe.run(root / "target", sarif_dir=root / "empty", provider_mode="mock")
    except ProviderOutage:
        if phase != "outage":
            raise
        result = {"paused": True}
    else:
        audit = dict(report.bias_audit)
        restored = audit.pop("restored_exchanges", 0)
        fingerprint = report.model_dump(mode="json", include={"coverage", "findings", "votes", "consensus", "dimensions",
                                                               "review_status", "gate_passed", "provider_manifest"})
        digest = hashlib.sha256(json.dumps([fingerprint, audit], sort_keys=True).encode()).hexdigest()
        result = {"paused": False, "restored": restored, "digest": digest, "files": len(report.coverage["included"]),
                  "complete": report.coverage["complete"], "batches": audit["context_calls"], "votes": len(report.votes),
                  "content_hash": report.coverage["content_hash"], "reviewers": audit["reviewer_calls"]}
    return {**result, "requests": sum(len(p.calls) for p in panel.values()), "failed": sum(p.failures for p in panel.values()),
            "elapsed_s": round(time.monotonic() - start, 3), "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}


def reconcile(normal: dict, outage: dict, resumed: dict, files: int) -> dict:
    if not outage["paused"] or outage["failed"] <= 0 or normal["failed"] or resumed["failed"]:
        raise ValueError("outage not isolated")
    if normal["digest"] != resumed["digest"] or not normal["complete"] or normal["files"] != files or not normal["votes"]:
        raise ValueError("incomplete or divergent review")
    saved = normal["requests"] - resumed["requests"]
    if saved <= 0 or saved != resumed["restored"] or saved > outage["requests"] - outage["failed"]:
        raise ValueError("invalid restored request accounting")
    return {"saved_vs_restart": saved, "extra_vs_uninterrupted": outage["requests"] - saved,
            "total_with_outage": outage["requests"] + resumed["requests"]}


def run(files: int, after: int, spool: bool) -> dict:
    if not 1 <= files <= 1000 or after < 0:
        raise ValueError("invalid corpus or interruption point")
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        corpus(root / "target", files)
        for name in ("mock", "empty", "batches"):
            (root / name).mkdir(mode=0o700)
        key = root / "key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))
        # One synthetic finding brings the skeptic, red team and judges into the measurement.
        for path in (ROOT / "fixtures/mock-responses").glob("*.json"):
            if path.name.startswith(("judge_", "skeptic_", "redteam_")):
                (root / "mock" / path.name).write_bytes(path.read_bytes())
        fixture = "reviewer_vulnerabilities_anthropic.json"
        item = json.loads((ROOT / "fixtures/mock-responses" / fixture).read_bytes())["findings"][0]
        item.update(title="Synthetic scale marker", provenance=[dict(file="entry0.py", line=1, quote="entry = 1000")],
                    reachability_argument="offline test marker", exploit_sketch="offline test marker")
        (root / "mock" / fixture).write_text(json.dumps({"findings": [item]}))
        for phase in ("normal", "outage", "resumed"):
            env = {k: v for k, v in os.environ.items() if not k.startswith("MARA_RESUME_")}
            if phase != "normal":
                env.update(MARA_RESUME_DIR=str(root / "batches"), MARA_RESUME_KEY_FILE=str(key))
            cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", phase, "--root", str(root), "--after", str(after)]
            if not spool:
                cmd.append("--memory")
            results[phase] = json.loads(subprocess.check_output(cmd, env=env, timeout=3600))
    return {"mode": "mock", "actual_usd": None, "lines": files * 1000, "spool": spool, **results,
            **reconcile(**results, files=files)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=1000)
    parser.add_argument("--after", type=int, default=42)
    parser.add_argument("--memory", action="store_true")
    parser.add_argument("--worker", choices=["normal", "outage", "resumed"], help=argparse.SUPPRESS)
    parser.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("peak RSS measurement requires Linux")
    value = worker(args.root, args.worker, args.after, not args.memory) if args.worker else run(args.files, args.after, not args.memory)
    print(json.dumps(value, sort_keys=True, indent=2))
