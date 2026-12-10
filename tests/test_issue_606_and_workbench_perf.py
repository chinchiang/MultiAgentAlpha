"""Regression tests for Issue #606 (detached model_eval run) and workbench performance / Windows cleanup."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

from mara import process_group
from mara.web import runs as runs_mod

ROOT = Path(__file__).resolve().parents[1]


def _load_model_eval_cli():
    spec = importlib.util.spec_from_file_location("model_eval_cli_test", ROOT / "scripts" / "model_eval.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_model_eval_run_detach_writes_pid_and_log(tmp_path, monkeypatch, capsys):
    cli = _load_model_eval_cli()
    seen: list[tuple[list[str], dict]] = []

    class _FakeProc:
        pid = 42424

    def fake_popen(argv, **kw):
        seen.append((argv, kw))
        return _FakeProc()

    monkeypatch.setattr(cli.subprocess, "Popen", fake_popen)
    out_dir = tmp_path / "eval-out"
    ns = argparse.Namespace(
        config=ROOT / "config" / "mara.yaml",
        out=out_dir,
        tool="cyberseceval",
        datasets="/data/cse",
        detach=True,
    )
    assert cli.cmd_run(ns) == 0
    assert (out_dir / "run.pid").read_text(encoding="utf-8").strip() == "42424"
    assert (out_dir / "run.log").is_file()
    assert len(seen) == 1
    argv, kw = seen[0]
    assert "--detach" not in argv
    assert "--tool" in argv and "cyberseceval" in argv
    assert "--datasets" in argv and "/data/cse" in argv
    assert ("creationflags" in kw) if sys.platform == "win32" else (kw.get("start_new_session") is True)
    printed = capsys.readouterr().out
    assert "42424" in printed and "run.log" in printed


def test_run_registry_list_respects_limit_and_evicts_caches(tmp_path, monkeypatch):
    reg = runs_mod.RunRegistry(ROOT, tmp_path)
    reg.runs_dir.mkdir(parents=True)
    for i in range(5):
        rid = f"20261209-12000{i}-abcdef"
        d = reg.runs_dir / rid
        d.mkdir()
        (d / "run.json").write_text(json.dumps({"id": rid, "status": "finished", "exit_code": 0}), encoding="utf-8")
        (d / "report.json").write_text(json.dumps({"gate_enforced": i % 2 == 0}), encoding="utf-8")

    listed = reg.list(limit=3)
    assert [r["id"] for r in listed] == [
        "20261209-120004-abcdef",
        "20261209-120003-abcdef",
        "20261209-120002-abcdef",
    ]

    monkeypatch.setattr(runs_mod, "MAX_CACHED_REPORTS", 2)
    for i in range(4):
        reg._gate_enforced(f"20261209-12000{i}-abcdef")
    assert len(reg._recorded_gates) == 2
    assert set(reg._recorded_gates) == {"20261209-120002-abcdef", "20261209-120003-abcdef"}


def test_windows_process_group_kill_invokes_taskkill_tree(monkeypatch):
    calls: list[list[str]] = []
    killed = {"n": 0}

    class _FakeProc:
        pid = 99999

        def kill(self):
            killed["n"] += 1

    monkeypatch.setattr(process_group.sys, "platform", "win32")
    monkeypatch.setattr(process_group.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    process_group.kill(_FakeProc())  # type: ignore[arg-type]
    assert calls == [["taskkill", "/PID", "99999", "/T", "/F"]]
    assert killed["n"] == 1
