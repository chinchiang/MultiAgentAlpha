"""Regression tests for security, robustness and configurability fixes (v0.21.38)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path

import httpx
import pytest

from mara import exchange, mlbom, policy, psirt_ledger
from mara.agents import base, context_agent, redteam, reviewer
from mara.ballot_round import Ballots
from mara.config import MaraConfig, ModelSpec, PsirtConfig, load_config
from mara.context.repo_map import RepoContext, build_context
from mara.decisions import TrainingRequirement
from mara.govdocs import drill_status
from mara.pipeline import Pipeline
from mara.providers.base import STOP_END, Provider, RawReply
from mara.providers.gemini_provider import GeminiProvider
from mara.report.markdown_out import render_markdown
from mara.schemas import (
    Finding,
    JudgeVote,
    MlBomEntry,
    ModelFamily,
    Provenance,
    RedTeamNote,
    ReviewReport,
)
from mara.scoring import jury
from mara.scoring.outcome import OutcomePolicy
from mara.tools import csp_eval
from mara.tools.runner import ToolRun
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]


def test_redteam_strips_language_tagged_fences_without_eating_following_prose():
    for fence in ("```bash", "```python", "~~~sh"):
        close = "~~~" if fence.startswith("~") else "```"
        text = f"Requires network access.\n{fence}\nplain_payload_line_without_keywords()\n{close}\nAn account is not needed."
        clean, stripped = redteam.strip_exploit_code(text)
        assert stripped, fence
        assert "plain_payload_line_without_keywords" not in clean, fence
        assert clean == "Requires network access.\nAn account is not needed.", fence


def test_json_null_answer_counts_as_invalid_item_for_extraction_roles():
    class NullReply(Provider):
        def __init__(self):
            super().__init__(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).models[0])

        def complete(self, **kwargs):
            return RawReply(STOP_END, answer_text="null")

    ctx = build_context(ROOT / "fixtures" / "vuln-sample")
    _, rev = reviewer.review_dimension(NullReply(), ctx, "input_validation", base.Canary())
    _, (c_rec,) = context_agent.run_context_agent(NullReply(), ctx)
    for rec in (rev, c_rec):
        assert (rec.kind, rec.invalid_items, rec.voided) == (exchange.OK, 1, True), rec.role


def test_pipeline_does_not_double_run_gitleaks_when_sarif_dir_missing(tmp_path):
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    calls: list[list[str] | None] = []

    def fake_tools(target, out_dir, enabled=None):
        calls.append(enabled)
        return [ToolRun(tool="gitleaks", ran=True, results=[], note="ok")]

    pipe = Pipeline(cfg, out_dir=tmp_path / "out", run_tools=fake_tools)
    pipe._tools(tmp_path, tmp_path / "does-not-exist", "live", None)
    assert calls == [None]


def test_csp_eval_skips_symlinks(tmp_path):
    outside = tmp_path / "outside.html"
    meta_tag = "<meta " + 'http-equiv="Content-Security-Policy" content="' + "default-src 'self'" + '">'
    outside.write_text(meta_tag, encoding="utf-8")
    root = tmp_path / "target"
    root.mkdir()
    link = root / "index.html"
    try:
        os.symlink(outside, link)
    except OSError:
        pytest.skip("symlinks unavailable in this environment")
    skipped: list[str] = []
    policies, truncated = csp_eval.extract_policies(root, skipped=skipped)
    assert policies == [] and not truncated
    assert any("symlink" in s for s in skipped)


def test_mlbom_http_fetch_rejects_oversized_response(monkeypatch):
    class _FakeResp(io.BytesIO):
        headers = {"Content-Type": "application/json"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _FakeOpener:
        def open(self, req, timeout=60):
            return _FakeResp(b"x" * 32)

    monkeypatch.setattr(mlbom, "MAX_HTTP_BYTES", 16)
    monkeypatch.setattr(mlbom.urllib.request, "build_opener", lambda *a, **kw: _FakeOpener())
    with pytest.raises(ValueError, match="exceeds 16 bytes"):
        mlbom._http_fetch("https://huggingface.co/api/models/org/repo")


def test_psirt_handshake_and_swap_drill_reject_future_dates(tmp_path):
    now = dt.datetime(2026, 12, 9, tzinfo=dt.UTC)
    hs = tmp_path / "handshake.json"
    hs.write_text(json.dumps({"sent_at": "2027-01-01T00:00:00Z", "ok": True, "status_code": 200}), encoding="utf-8")
    ok, msg = psirt_ledger.handshake_status(hs, max_age_days=90, now=now)
    assert not ok and "future" in msg

    cfg = load_config(ROOT / "config" / "mara.yaml", Workspace(ROOT))
    drills_file = tmp_path / "drills.yaml"
    drills_file.write_text(
        "drills:\n"
        "  - date: '2027-01-01'\n"
        "    kind: live\n"
        "    replaced_family: anthropic\n"
        "    standby_family: deepseek\n"
        "    duration_hours: 1.0\n"
        "    outcome: pass\n",
        encoding="utf-8",
    )
    statuses = drill_status(cfg, ROOT, drills_path=drills_file, today=dt.date(2026, 12, 9), workspace=Workspace(ROOT))
    anthropic_status = next(s for s in statuses if s.family == "anthropic")
    assert not anthropic_status.drill_ok


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://",
        "https://user:pass@psirt.example.com/hook",
        "https://psirt.example.com/hook?token=secret",
        "https://psirt.example.com/hook#frag",
    ],
)
def test_p6_psirt_scope_rejects_unsafe_webhook_urls(bad_url):
    cfg = MaraConfig.model_construct(
        psirt=PsirtConfig(
            enabled=True,
            webhook_url=bad_url,
            product="prod",
            token_env="PSIRT_TOKEN",
            trigger_tiers=["A"],
            trigger_severities=["Critical"],
        )
    )
    res = policy.p6_psirt_scope(cfg)
    assert not res.passed


def test_training_requirement_from_config_file_handles_yaml_error(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("training: [unclosed", encoding="utf-8")
    req = TrainingRequirement.from_config_file(bad, tmp_path)
    assert req.required is True and "unreadable" in req.problem


def test_markdown_escapes_ml_bom_and_bias_audit():
    rep = ReviewReport(
        target="t",
        generated_at="2026-12-09T00:00:00Z",
        provider_mode="mock",
        families_used=[ModelFamily.ANTHROPIC],
        findings=[],
        skeptic=[],
        redteam=[],
        votes=[],
        consensus=[],
        dimensions=[],
        overall_score=None,
        gate_passed=True,
        ml_bom={
            "m*1": MlBomEntry(
                model_id="org/m",
                status="complete",
                component="comp_[1]",
                version="1.0",
                sha256="abcdef0123456789",
            )
        },
        bias_audit={"note": "[link](https://evil.invalid)"},
    )
    md = render_markdown(rep)
    assert "[link](https://evil.invalid)" not in md
    assert "&#91;link&#93;" in md


def test_gemini_empty_candidates_without_block_reason_is_empty_not_refusal():
    spec = ModelSpec.model_construct(name="g", provider="gemini", model="gemini-test", api_key_env=None)

    def handler(req):
        return httpx.Response(200, json={"candidates": [], "usageMetadata": {"promptTokenCount": 5}})

    client = httpx.Client(base_url="https://generativelanguage.googleapis.com/v1beta", transport=httpx.MockTransport(handler))
    p = GeminiProvider(spec, client=client)
    out = exchange.call(p, system_extra="s", user="u", schema={}, role="reviewer")
    assert out.empty and not out.refused
    p.close()


def test_configurable_internet_exposed_and_context_dimensions(tmp_path):
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    f = Finding(
        id="F-1",
        dimension="input_validation",
        title="t",
        cwe="CWE-79",
        cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        claim="c",
        reachability_argument="r",
        exploit_sketch="e",
        model_confidence=0.9,
        provenance=[Provenance(file="a.py", line=1, quote="return request.args['x']", verified=True)],
        source_family=ModelFamily.ANTHROPIC,
        source_model="claude-test",
        finder_families=[ModelFamily.ANTHROPIC],
    )
    votes = [
        JudgeVote(finding_id="F-1", judge_family=fam, judge_model="m", pass_id=p, verdict="true_positive",
                  severity_band="High", reason="ok", presentation_order=0)
        for fam in (ModelFamily.GEMINI, ModelFamily.GLM)
        for p in ("forward", "reverse")
    ]
    ballots = Ballots(
        skeptic={},
        unchallenged=frozenset(),
        redteam={"F-1": RedTeamNote(finding_id="F-1", exploitable="yes", preconditions="none",
                                    source_family=ModelFamily.GEMINI, source_model="m")},
        votes=votes,
    )
    j = jury.Jury(weights={ModelFamily.ANTHROPIC: 1.0, ModelFamily.GEMINI: 1.0, ModelFamily.GLM: 1.0},
                  self_judge_discount=0.5, min_independent_judges=2)
    pol = OutcomePolicy.from_config(cfg, alpha_threshold=0.4, exclude_tier_c=False)
    exposed = jury.score([f], ballots, [], jury=j, policy=pol, internet_exposed=True)
    internal = jury.score([f], ballots, [], jury=j, policy=pol, internet_exposed=False)
    assert exposed.rows[0].ssvc_decision == "Act"
    assert internal.rows[0].ssvc_decision == "Attend"

    seen_prompts: list[str] = []

    class _Capture(Provider):
        def __init__(self):
            super().__init__(cfg.models[0])

        def complete(self, *, user, **kwargs):
            seen_prompts.append(user)
            return RawReply(STOP_END, structured={"findings": []})

    ctx = RepoContext(root=tmp_path, content={"a.py": "x = 1\n"})
    cv = context_agent.ContextView(
        items=[context_agent.ContextItem(kind="boundary", name="api", summary="api boundary", file="a.py", line=1, quote="x = 1")],
        source_family=ModelFamily.ANTHROPIC,
        source_model="m",
    )
    reviewer.review_dimension(_Capture(), ctx, "input_validation", context_view=cv)
    reviewer.review_dimension(_Capture(), ctx, "input_validation", context_view=cv, context_dimensions=("input_validation",))
    assert "<derived_data" not in seen_prompts[0]
    assert "<derived_data" in seen_prompts[1] and '"name": "api"' in seen_prompts[1]
