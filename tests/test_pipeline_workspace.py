"""A review's MARA workspace (mara.workspace; Pipeline(cfg, root=...)): the ticket backlog, the check that no trust
anchor lies inside the target, the decision files and the training register come from the workspace the pipeline was
given, else from the one MARA_HOME named when it was built, and from that one alone for the whole review, whatever
MARA_HOME says later."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mara.config import load_config
from mara.pipeline import Pipeline
from mara.workspace import (
    Workspace,  # noqa: E402
    WorkspaceInsideTarget,
)

ROOT = Path(__file__).resolve().parents[1]
TARGET, SARIF = ROOT / "fixtures" / "vuln-sample", ROOT / "fixtures" / "vuln-sample-sarif"
FIXTURES = str(ROOT / "fixtures" / "mock-responses")
REGISTER = ("curriculum_version: '2026-09'\nvalidity_days: 365\npass_mark: 0.8\nrecords:\n"
            "  - {person: alice, role: adjudicator, curriculum_version: '2026-09', date: 2026-09-20, assessor: quiz, evidence: quiz}\n")


def _workspace(path: Path) -> Path:
    """A MARA workspace with alice as a trained adjudicator."""
    (path / "training").mkdir(parents=True)
    (path / "training" / "records.yaml").write_text(REGISTER, encoding="utf-8")
    return path


def _decided(workspace: Path, tmp_path: Path, monkeypatch) -> int:
    """Review the fixture in `workspace` (named by MARA_HOME for this one review), then decide every queued finding
    there, as the ticket sync writes it; the number of decisions."""
    with monkeypatch.context() as m:
        m.setenv("MARA_HOME", str(workspace))
        first = Pipeline(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)), mock_fixtures=FIXTURES,
                         out_dir=tmp_path / "first").run(TARGET, sarif_dir=SARIF, provider_mode="mock")
    d = workspace / "calib" / "decisions"
    d.mkdir(parents=True, exist_ok=True)
    for n, item in enumerate(first.human_queue, 1):
        rec = {k: getattr(item, k) for k in ("key", "target_id", "revision", "context_hash", "dimension", "file", "line", "cwe", "quote_verified")}
        rec.update(decision="false_positive", decision_event_id=1000 + n, decided_by="alice", decided_at="2026-10-01T08:00:00Z",
                   issue=n, finding_id=item.finding_id)
        (d / f"{item.key}.json").write_text(json.dumps(rec), encoding="utf-8")
    assert first.human_queue, "the seeded review queues findings to decide"
    return len(first.human_queue)


def test_a_pipeline_reads_its_evidence_from_the_workspace_it_is_given_not_mara_home(tmp_path, monkeypatch):
    given, elsewhere = _workspace(tmp_path / "given"), tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("MARA_HOME", str(elsewhere))
    monkeypatch.chdir(elsewhere)
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    decided = _decided(given, tmp_path, monkeypatch)
    # when it is built: the ticket backlog, over its limit only in the given workspace
    (given / cfg.human_queue.backlog_file).write_text(json.dumps({"open": cfg.human_queue.backlog_limit + 1}), encoding="utf-8")
    assert Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "x", root=given).queue_tightened
    (given / cfg.human_queue.backlog_file).unlink()
    # when it scores: the decisions and the register that says alice is trained, both only in the given workspace
    second = Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "second", root=given).run(TARGET, sarif_dir=SARIF,
                                                                                                  provider_mode="mock")
    assert second.bias_audit["human_decisions_applied"] == decided
    # when it starts: the given workspace inside the target is refused, though MARA_HOME lies outside it
    with pytest.raises(WorkspaceInsideTarget):
        Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "third", root=TARGET).run(TARGET, sarif_dir=SARIF,
                                                                                                 provider_mode="mock")


def test_a_pipeline_keeps_the_workspace_mara_home_named_when_it_was_built(tmp_path, monkeypatch):
    built, later = _workspace(tmp_path / "built"), tmp_path / "later"
    later.mkdir()
    monkeypatch.chdir(later)
    decided = _decided(built, tmp_path, monkeypatch)
    monkeypatch.setenv("MARA_HOME", str(built))
    pipe = Pipeline(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)), mock_fixtures=FIXTURES, out_dir=tmp_path / "second")
    monkeypatch.setenv("MARA_HOME", str(later))  # a workspace with no decisions and no register
    report = pipe.run(TARGET, sarif_dir=SARIF, provider_mode="mock")
    assert report.bias_audit["human_decisions_applied"] == decided


def _with_a_self_hosted_model(cfg):
    """`cfg` with one self-hosted model beside its mock panel (in no role, so no exchange reaches it) and the ML-BOM
    signature required: the ML-BOM, its signature bundle and the model evaluations are then read for it. Its endpoint
    is a local address nothing listens on, and the pipeline's provider for it is replaced by a mock one."""
    live = load_config(ROOT / "config" / "mara.yaml", Workspace(ROOT))
    # no CA bundle: the live config's names a file on the operator's host, absent elsewhere (CI), and a loopback
    # http:// endpoint needs none; no key variable: the credential guard removes the one it names, and a provider whose
    # named variable holds no key is not built
    spec = next(m for m in live.models if m.provider == "openai_compatible").model_copy(
        update={"name": "self-hosted", "base_url": "http://127.0.0.1:9/v1", "ca_bundle": None, "api_key_env": None})
    ml_bom = cfg.ml_bom.model_copy(update={"path": live.ml_bom.path, "bundle": live.ml_bom.bundle, "require_signature": True})
    return cfg.model_copy(update={"models": [*cfg.models, spec], "ml_bom": ml_bom}), spec


def test_a_pipeline_reads_a_self_hosted_models_evidence_from_the_workspace_it_is_given(tmp_path, monkeypatch):
    from mara.providers import make_provider

    given, elsewhere = tmp_path / "given", tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("MARA_HOME", str(elsewhere))
    monkeypatch.chdir(elsewhere)
    cfg, spec = _with_a_self_hosted_model(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)))
    (given / "sbom").mkdir(parents=True)
    (given / cfg.ml_bom.path).write_text((ROOT / "sbom" / "ml-bom.cdx.json").read_text(encoding="utf-8"), encoding="utf-8")
    (given / cfg.ml_bom.bundle).write_text("{}", encoding="utf-8")  # present; cosign then decides, never "not found"
    (given / "calib").mkdir()
    (given / "calib" / "model-eval-2026-10-01.json").write_text(json.dumps(
        {"date": "2026-10-01", "mode": "live", "families": {spec.family.value: {"verdict": {"overall": "pass"}}}}), encoding="utf-8")
    pipe = Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "out", root=given)
    assert pipe.ml_bom_status["self-hosted"].status == "pending", "the given workspace's ML-BOM lists the model, pending"
    pipe.providers["self-hosted"] = make_provider(cfg.models[0], FIXTURES)
    report = pipe.run(TARGET, sarif_dir=SARIF, provider_mode="mock")
    assert report.model_eval[spec.family.value].status == "pass"
    assert report.ml_bom_signature is not None and "not found" not in report.ml_bom_signature


def test_a_pipeline_looks_its_calibration_samples_up_in_the_workspace_it_is_given(tmp_path, monkeypatch):
    import shutil

    given, elsewhere = tmp_path / "given", tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("MARA_HOME", str(elsewhere))
    monkeypatch.chdir(elsewhere)
    sample = given / "calib" / "samples" / "s1"
    shutil.copytree(TARGET, sample)
    (sample / "labels.json").write_text(json.dumps({"sample": "s1", "labels": [
        {"dimension": "secrets", "cwe": "CWE-798", "file": "app.py", "line": 3, "quote": "q", "title": "seeded"}]}), encoding="utf-8")
    report = Pipeline(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)), mock_fixtures=FIXTURES, out_dir=tmp_path / "out",
                      root=given).run(sample, sarif_dir=SARIF, provider_mode="mock", calibration_sample=True)
    assert report.target == str(sample.resolve())


def test_a_pipeline_runs_the_tools_installed_in_the_workspace_it_is_given_not_below_mara_home(tmp_path, monkeypatch):
    """With the default tool runner and no MARA_TOOLS_DIR the tool directory is <workspace>/.mara-tools of the workspace
    the pipeline was given, whatever MARA_HOME names; a gitleaks installed there, with the workspace's lock, is the one
    that starts."""
    import subprocess

    from mara.tools import runner
    from tests import tool_installs
    from tests.test_tool_env import EMPTY_SARIF, _fake_tool

    given, elsewhere = tmp_path / "given", tmp_path / "elsewhere"
    given.mkdir()
    elsewhere.mkdir()
    monkeypatch.delenv("MARA_TOOLS_DIR", raising=False)
    monkeypatch.setenv("MARA_HOME", str(elsewhere))
    monkeypatch.chdir(elsewhere)
    binary = _fake_tool(given / ".mara-tools", "gitleaks")
    tool_installs.manifest(given / ".mara-tools", "gitleaks")
    tool_installs.lock_into(given)
    started: list[Path] = []
    real_run = subprocess.run

    def fake_subprocess_run(cmd, *a, **kw):
        if Path(cmd[0]).stem != "gitleaks":  # runner.subprocess is the shared module: git and the rest run as they are (the
            # stem: a fake tool is gitleaks.cmd on Windows)
            return real_run(cmd, *a, **kw)
        started.append(Path(cmd[0]))
        Path(cmd[cmd.index("--report-path") + 1]).write_text(EMPTY_SARIF, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(runner.subprocess, "run", fake_subprocess_run)
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "out", root=given).run(TARGET, provider_mode="mock")
    assert started == [binary]


def test_a_pipeline_is_given_the_root_of_its_workspace_and_keeps_it_as_its_root(tmp_path):
    """`root` is the directory the pipeline reads MARA's own files from; the Workspace value is built from it."""
    given = tmp_path / "given"
    given.mkdir()
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    pipe = Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "out", root=given)
    assert pipe.root == given.resolve()


def test_the_tool_directory_checked_against_the_target_is_the_one_the_runner_will_use(tmp_path, monkeypatch):
    """The refusal of a trust anchor inside the target looks at the tool directory the pipeline runs its tools from: the
    one the environment named when it was built, not whichever it names when the review starts."""
    root = tmp_path / "root"
    root.mkdir()
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    monkeypatch.setenv("MARA_TOOLS_DIR", str(TARGET / ".mara-tools"))   # inside the target when the pipeline is built
    pipe = Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "out", root=root)
    monkeypatch.setenv("MARA_TOOLS_DIR", str(tmp_path / "elsewhere"))   # outside it when the review starts
    with pytest.raises(WorkspaceInsideTarget, match="tool directory"):
        pipe.run(TARGET, sarif_dir=SARIF, provider_mode="mock")
