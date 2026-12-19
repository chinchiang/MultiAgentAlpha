"""Exercise real CLI paths with isolated files and simulated network results."""
import io
import json
import subprocess
import sys

import pytest

from scripts import actions_inventory as actions
from scripts import assign_number, gen_calib_samples, install_tools


def test_generated_labels_match_the_reviewed_sample_set(monkeypatch, tmp_path):
    original = gen_calib_samples.OUT
    monkeypatch.setattr(gen_calib_samples, "OUT", tmp_path)
    gen_calib_samples.main()
    for name in gen_calib_samples.SAMPLES:
        path = tmp_path / name / "labels.json"
        assert json.loads(path.read_bytes()) == json.loads((original / name / "labels.json").read_bytes())
    first = list(gen_calib_samples.LABELS[0])
    first[4] = "absent needle"
    monkeypatch.setattr(gen_calib_samples, "LABELS", [first])
    with pytest.raises(SystemExit, match="needle not found"):
        gen_calib_samples.main()


def test_registry_assignment_dry_run_and_rebuild(tmp_path, monkeypatch):
    monkeypatch.setattr(assign_number, "ROOT", tmp_path)
    cover = tmp_path / "docs/parts/00_cover.md"
    cover.parent.mkdir(parents=True)
    old = assign_number.PLACEHOLDER
    number = "GSMD-RPT-2026-1201-01"
    cover.write_text(old + "（登錄簿配號待補）", encoding="utf-8")
    report = tmp_path / "docs" / (old + "_test.md")
    report.touch()
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        stdout = "docs/parts/00_cover.md\nignored.bin\nscripts/assign_number.py" if cmd[-1] == "ls-files" else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout)

    monkeypatch.setattr(assign_number.subprocess, "run", run)
    monkeypatch.setattr(sys, "argv", ["assign", "bad"])
    assert assign_number.main() == 2 and not calls
    monkeypatch.setattr(sys, "argv", ["assign", number, "--allocated-on", "2026-12-01", "--dry-run"])
    assert assign_number.main() == 0 and len(calls) == 1 and old in cover.read_text(encoding="utf-8")
    sys.argv.pop()
    assert assign_number.main() == 0
    assert cover.read_text(encoding="utf-8") == number + "（登錄簿配號 2026-12-01）"
    assert calls[2] == ["git", "mv", "-f", str(report), str(report.with_name(number + "_test.md"))]
    assert calls[-2][-1].endswith("check_citations.py")


def test_action_tag_resolution_and_cache(monkeypatch, tmp_path):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if "ls-files" in cmd:
            calls.pop()
            return subprocess.CompletedProcess(cmd, 0, stdout=".github/workflows/test.yml\0")
        assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
        return subprocess.CompletedProcess(cmd, 0, stdout="tag\trefs/tags/v1\npeeled\trefs/tags/v1^{}\nbranch\trefs/heads/v1\n")

    monkeypatch.setattr(actions.subprocess, "run", run)
    resolver = actions.Resolver(False)
    assert resolver.resolve("org/tool", "v1")[0] == "peeled"
    assert resolver.resolve("org/tool", "missing")[0] is None and len(calls) == 1
    path = tmp_path / ".github/workflows/test.yml"
    path.parent.mkdir(parents=True)
    path.write_text("on: push\njobs:\n  a:\n    steps:\n      - uses: org/tool@v1\n")
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["inventory", str(tmp_path), "--offline", "--no-zizmor", "--json", "--out", str(out)])
    assert actions.main() == 0
    assert json.loads(out.read_bytes())[0]["uses"][0]["ref"] == "v1" and len(calls) == 1


def test_partial_download_never_replaces_last_good_binary(tmp_path, monkeypatch):
    dest = tmp_path / "tool"
    dest.write_bytes(b"good")
    attempts = []

    def fetch(req, timeout):
        attempts.append(timeout)
        if len(attempts) <= 2:
            raise OSError("offline")
        return io.BytesIO(b"new")

    monkeypatch.setattr(install_tools.urllib.request, "urlopen", fetch)
    url = "https://example.invalid/tool"
    with pytest.raises(install_tools.InstallError, match="offline"):
        install_tools.download(url, dest, retries=2)
    assert dest.read_bytes() == b"good" and not (tmp_path / "tool.part").exists()
    assert install_tools.download(url, dest).read_bytes() == b"new"
    assert len(attempts) == 3


def test_fallback_reader_bounds_and_rejects_unsafe_files(tmp_path, monkeypatch):
    from mara.context import repo_map

    monkeypatch.setattr(repo_map.os, "supports_dir_fd", set())
    root = tmp_path / "project"
    root.mkdir()
    file = root / "test.txt"
    file.write_bytes(b"abcdef")
    assert repo_map._read_raw(root, file.relative_to(root), 2) == b"abc"
    with pytest.raises(ValueError, match="outside_root"):
        repo_map._read_raw(root, repo_map.Path("../outside"))
    with pytest.raises(ValueError, match="not_regular"):
        repo_map._read_raw(root, repo_map.Path("missing"))
    (root / "link").symlink_to(file)
    with pytest.raises(ValueError, match="symlink"):
        repo_map._read_raw(root, repo_map.Path("link"))


def test_environment_rechecks_db_after_rotation_and_at_hour_boundary(tmp_path, monkeypatch):
    from mara.web import env
    from mara.workspace import Workspace

    workspace = Workspace(tmp_path)
    db = env.trivy_db.db_path(tmp_path)
    db.parent.mkdir(parents=True, exist_ok=True)
    db.write_bytes(b"ok")
    checks = []
    hour = [0]
    monkeypatch.setattr(env, "_trivy_cache", {})
    monkeypatch.setattr(env, "_hour", lambda: hour[0])

    def check(cache, limit):
        checks.append(db.read_bytes())
        return checks[-1] == b"ok", ["checked"]

    monkeypatch.setattr(env.trivy_db, "check", check)
    for _ in range(2):
        state = env.trivy(tmp_path, workspace=workspace)
        assert state["ok"] and "_checked_hour" not in state
    hour[0] += 1
    assert env.trivy(tmp_path, workspace=workspace)["ok"]
    db.write_bytes(b"invalid")
    assert not env.trivy(tmp_path, workspace=workspace)["ok"]
    assert checks == [b"ok", b"ok", b"invalid"]


def test_environment_does_not_claim_node_available_on_error(monkeypatch):
    from mara.web import env

    monkeypatch.setattr(env, "_node_cache", {})
    monkeypatch.setattr(env, "node_exe", lambda: None)
    assert env.node()["path"] is None
    monkeypatch.setattr(env, "node_exe", lambda: "missing-node")

    def unavailable(*args, **kwargs):
        raise OSError("not installed")

    monkeypatch.setattr(env.subprocess, "run", unavailable)
    assert env.node() == {"ok": False, "version": None, "path": "missing-node"}


def test_psirt_stage_transitions_and_empty_references():
    from mara import psirt_ledger as ledger

    stages = {}
    item = {"stages": stages, "deadlines": {}, "finding": "F", "product": "P"}
    data = {"items": {"event": item}}

    def state():
        return ledger.status_rows(data)[0]["state"]

    assert "NOT delivered" in state()
    stages["internal_handoff"] = {"sent_at": "sent"}
    assert "legal deadlines unknown" in state()
    item["clock_kind"] = "psirt_confirmed_event"
    for name, message in (("early_warning", "early warning"), ("notification", "72 h"), ("final_report", "final report")):
        assert message in state()
        with pytest.raises(ValueError):
            ledger.record_stage(data, "event", name, " ")
        ledger.record_stage(data, "event", name, "reference")
    assert state() == "all stages recorded"
    with pytest.raises(ValueError):
        ledger.confirm_event(data, "event", {}, "")
    with pytest.raises(ValueError):
        ledger.close_item(data, "event", "")
    ledger.close_item(data, "event", "resolved")
    assert state().startswith("closed ")


def test_increment_recovers_only_readable_changed_files(tmp_path, monkeypatch):
    from mara.context import repo_map

    ctx = repo_map.RepoContext(tmp_path)
    ctx.omitted = dict.fromkeys(["api.py", "missing.py"], "repository_size_limit")
    monkeypatch.setattr(repo_map, "_git", lambda *args: "a" * 40)
    monkeypatch.setattr(repo_map, "git_changed_files", lambda *args, **kw: [] if "diff_filter" in kw else ["api.py", "missing.py", "new.py"])
    monkeypatch.setattr(repo_map, "redact_secrets", lambda text: text.replace("private", "removed"))
    (tmp_path / "api.py").write_text('@app.get("/index")\n# private\n')
    assert repo_map.restrict_to_increment(ctx, "main") == (["api.py"], [])
    assert ctx.redacted == ["api.py"] and "private" not in ctx.content["api.py"]
    assert ctx.entry_points
    assert ctx.omitted == {"missing.py": "unreadable_unsafe_or_oversize", "new.py": "changed_file_not_in_bundle"}


def test_invalid_model_inventory_cannot_be_updated(tmp_path):
    from mara import mlbom

    path = tmp_path / "manifest.yaml"
    path.write_text("models: [{model_id: x}, {model_id: x}]")
    with pytest.raises(ValueError, match="duplicate"):
        mlbom.load_manifest(path)
    path.write_text("models: [{model_id: x, files: [{path: a, sha256: invalid}]}]")
    with pytest.raises(ValueError, match="valid sha256"):
        mlbom.load_manifest(path)
    with pytest.raises(KeyError):
        mlbom.write_manifest_files(path, "other", [])
    with pytest.raises(KeyError):
        mlbom.write_manifest_source_revision(path, "other", "revision")
    with pytest.raises(FileNotFoundError):
        mlbom.hash_dir(tmp_path / "missing")


def test_trivy_cannot_trust_corrupt_metadata(tmp_path):
    from mara.tools import trivy_db

    for path in (trivy_db.metadata_path(tmp_path), trivy_db.record_path(tmp_path)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{")
    assert trivy_db.read_metadata(tmp_path) is None
    assert trivy_db.read_record(tmp_path) is None
    assert trivy_db.age_hours({"UpdatedAt": "invalid"}) is None
