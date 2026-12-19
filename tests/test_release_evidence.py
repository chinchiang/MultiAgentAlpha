import datetime as dt
import json
from types import SimpleNamespace

import pytest

from scripts import human_queue_issues as issues
from scripts import review_gate as gate


def test_release_requires_independent_approval_and_recent_sync(tmp_path, monkeypatch):
    root = tmp_path / "root"
    tools = root / "tools"
    tools.mkdir(parents=True)
    config = SimpleNamespace(human_queue=SimpleNamespace(backlog_file="queue.json", label="security"))
    now = dt.datetime(2026, 12, 19, tzinfo=dt.UTC)
    policy = '[semgrep]\nowner="alice"\napproval="decision/1"\nsha256="digest"\n'
    (tools / "exception-owners.toml").write_text(policy)
    for name in ("semgrep", "model-eval", "cyberseceval"):
        (tools / f"osv-{name}.toml").write_text('[[IgnoredVulns]]\nid="CVE"' if name == "semgrep" else "")
    registry = tmp_path / "registry"
    monkeypatch.setenv("MARA_APPROVAL_REGISTRY", str(registry))
    assert gate.release_evidence(root, config, now)
    approval = policy + 'active=true\nexpires=2027-01-01\n[tickets]\nrepo="o/r"\n'
    registry.write_text(approval)
    sync = dict(repo="o/r", label="security", source="github_issues", open=0, unrecorded=0, updated_at=now.isoformat())
    path = root / "queue.json"
    path.write_text(json.dumps(sync))
    assert not gate.release_evidence(root, config, now)
    for change in ("active=false", "expires=2026-12-18", 'owner="bob"', 'sha256="wrong"'):
        field = change.partition("=")[0]
        registry.write_text("\n".join(change if line.startswith(field + "=") else line for line in approval.splitlines()))
        assert gate.release_evidence(root, config, now)
    registry.write_text(approval)
    for bad in ({"open": 0}, {"repo": "o/s"}, {"unrecorded": 1}, {"updated_at": "2026-12-17T00:00:00Z"},
                {"updated_at": "2026-12-20T00:00:00Z"}):
        path.write_text(json.dumps(bad if "open" in bad else sync | bad))
        assert gate.release_evidence(root, config, now)


def test_mock_queue_never_authorizes_writes(tmp_path, monkeypatch, mock_report):
    import mara.report.publication as publication

    record = SimpleNamespace(id="fresh", queue=b"{}")
    monkeypatch.setattr(publication, "read_publication", lambda path: record)
    queue = tmp_path / "queue.json"
    queue.write_bytes(record.queue)
    report = mock_report[1].model_copy(deep=True)
    report.coverage["commit"] = head = "a" * 40
    path = tmp_path / "report.json"
    path.write_text(report.model_dump_json())
    with pytest.raises(ValueError, match="live"):
        issues.verified_queue(queue, tmp_path, record.id, head)
    report.provider_mode = "live"
    path.write_text(report.model_dump_json())
    assert issues.verified_queue(queue, tmp_path, record.id, head) == b"{}"
    with pytest.raises(ValueError):
        issues.verified_queue(queue, tmp_path, record.id, "b" * 40)
    queue.write_bytes(b"changed")
    with pytest.raises(ValueError):
        issues.verified_queue(queue, tmp_path, record.id, head)


def test_demo_workflow_never_files():
    workflow = (gate.ROOT / ".github/workflows/mara-review.yml").read_text()
    job = workflow.split("  human-queue:", 1)[1]
    assert "--queue " not in job and "issues: write" not in job
