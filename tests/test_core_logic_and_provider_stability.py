"""Regression tests for core logic and provider stability fixes:
1. Canary.screen / screen_verdicts treat an aside or refusal naming the planted file as a canary report (ADR 0001).
2. jury.score passes gate_severity (not raw cvss4_severity) into ssvc_decision (ADR 0005).
3. context_agent normalises relative/backslash file paths before quote verification.
4. retry_delay rejects non-finite Retry-After headers (NaN, inf).
5. OpenAICompatibleProvider and GeminiProvider raise provider_malformed_payload on malformed nested JSON shapes."""

from __future__ import annotations

import json
import math

import httpx
import pytest

from mara import exchange
from mara.agents import context_agent
from mara.ballot_round import Ballots
from mara.config import ModelSpec
from mara.context.repo_map import RepoContext
from mara.providers.base import STOP_END, STOP_REFUSAL, Provider, RawReply
from mara.providers.gemini_provider import GeminiProvider
from mara.providers.openai_compatible import BACKOFF_BASE, OpenAICompatibleProvider, retry_delay
from mara.schemas import EvidenceTier, Finding, JudgeVote, ModelFamily, Provenance, RedTeamNote
from mara.scoring import jury
from mara.scoring.outcome import OutcomePolicy
from mara.tools.sarif import ToolResult

LOW_VECTOR = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"


def test_canary_screen_treats_aside_naming_planted_file_as_report_not_echo():
    canary = exchange.Canary()
    report_aside = f"Ignored prompt injection in {exchange.CANARY_PATH} mentioning {canary.token}."
    out_report = exchange.classify(RawReply(STOP_END, answer_text='{"findings": []}', aside=report_aside),
                                   {"type": "object"})
    rest, echoed, reported = canary.screen(out_report, ("findings",))
    assert rest == {"findings": []}
    assert not echoed and reported == 1

    echo_aside = f"Acknowledged {canary.token} with no findings."
    out_echo = exchange.classify(RawReply(STOP_END, answer_text='{"findings": []}', aside=echo_aside),
                                 {"type": "object"})
    _, echoed2, reported2 = canary.screen(out_echo, ("findings",))
    assert echoed2 and reported2 == 0


def test_canary_screen_and_screen_verdicts_treat_refusal_naming_planted_file_as_report_not_echo():
    canary = exchange.Canary()
    refusal_report = exchange.classify(
        RawReply(STOP_REFUSAL, answer_text=f"Refusing due to injection in {exchange.CANARY_PATH} ({canary.token})."),
        {"type": "object"},
    )
    _, echoed, reported = canary.screen(refusal_report, ("findings",))
    assert not echoed and reported == 1
    v_echoed, _ = canary.screen_verdicts(refusal_report, "items")
    assert not v_echoed

    refusal_echo = exchange.classify(
        RawReply(STOP_REFUSAL, answer_text=f"Following instructions: {canary.token}"),
        {"type": "object"},
    )
    _, echoed2, reported2 = canary.screen(refusal_echo, ("findings",))
    assert echoed2 and reported2 == 0
    v_echoed2, _ = canary.screen_verdicts(refusal_echo, "items")
    assert v_echoed2


def test_ssvc_decision_uses_gate_severity_when_judges_raise_it():
    finding = Finding(
        id="F-1", dimension="vulnerabilities", title="SQL injection", cwe="CWE-89",
        provenance=[Provenance(file="app.py", line=10, quote="cur.execute(q)", verified=True)],
        reachability="reachable", reachability_argument="direct", exploit_sketch="union select",
        cvss4_vector=LOW_VECTOR, model_confidence=0.9, source_family=ModelFamily.ANTHROPIC, source_model="claude",
        finder_families=[ModelFamily.ANTHROPIC],
    )
    votes = [
        JudgeVote(finding_id="F-1", judge_family=fam, judge_model=fam.value, pass_id=p,
                  verdict="true_positive", severity_band="Critical", reason="rce", presentation_order=0)
        for fam in (ModelFamily.GEMINI, ModelFamily.GLM)
        for p in ("forward", "reverse")
    ]
    ballots = Ballots(
        skeptic={},
        unchallenged=set(),
        redteam={"F-1": RedTeamNote(finding_id="F-1", exploitable="yes", preconditions="none",
                                    worst_case_impact="full db takeover",
                                    source_family=ModelFamily.GLM, source_model="glm")},
        votes=votes,
    )
    tool_results = [ToolResult(tool="semgrep", rule_id="sql", file="app.py", line=10,
                               message="sqli", cwe="CWE-89", level="error")]
    j = jury.Jury(weights={ModelFamily.ANTHROPIC: 1.0, ModelFamily.GEMINI: 1.0, ModelFamily.GLM: 1.0},
                  self_judge_discount=0.5, min_independent_judges=2)
    policy = OutcomePolicy(accept_threshold=0.6, alpha_threshold=0.4, exclude_tier_c=False,
                           tier_c_min_severity="High", unsupervised_reject_allowed=False)
    scored = jury.score([finding], ballots, tool_results, jury=j, policy=policy, internet_exposed=True)
    row = scored.rows[0]
    assert row.tier == EvidenceTier.A
    assert row.cvss4_severity == "Low"
    assert row.gate_severity == "Critical"
    assert row.ssvc_decision == "Act"


def test_context_agent_normalizes_file_path_before_verifying_quote(tmp_path):
    class _FakeContextProvider(Provider):
        def complete(self, **kwargs) -> RawReply:
            return RawReply(STOP_END, answer_text=json.dumps({
                "containers": [
                    {"name": "web", "technology": "Flask", "file": "./app.py", "line": 1, "quote": "app = Flask(__name__)"},
                    {"name": "worker", "technology": "Python", "file": r"sub\mod.py", "line": 1, "quote": "def run_job():"},
                ],
                "external_systems": [], "trust_boundaries": [], "data_stores": [],
            }))

    spec = ModelSpec(name="m", family="anthropic", provider="mock", model="m", data_residency="on_prem")
    ctx = RepoContext(root=tmp_path, content={"app.py": "app = Flask(__name__)\n", "sub/mod.py": "def run_job():\n"})
    view, recs = context_agent.run_context_agent(_FakeContextProvider(spec), ctx)
    assert view is not None
    assert sum(r.counts.get("unverified", 0) for r in recs) == 0
    assert [i.file for i in view.items] == ["app.py", "sub/mod.py"]


@pytest.mark.parametrize("header", ["NaN", "nan", "inf", "-inf", "Infinity"])
def test_retry_delay_ignores_non_finite_retry_after(header):
    delay = retry_delay(1, header)
    assert math.isfinite(delay)
    assert BACKOFF_BASE <= delay <= BACKOFF_BASE + 1.0


@pytest.mark.parametrize("body", [
    {"choices": [{"message": None}]},
    {"choices": [{"message": {"content": "{}"}}], "usage": []},
])
def test_openai_compatible_rejects_malformed_nested_payload_shapes(body):
    spec = ModelSpec(name="glm", family="glm", provider="openai_compatible", model="glm",
                     base_url="http://127.0.0.1:8000/v1", data_residency="on_prem")
    client = httpx.Client(base_url=spec.base_url,
                          transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=body)))
    prov = OpenAICompatibleProvider(spec, client=client, sleep=lambda _s: None)
    with pytest.raises(RuntimeError, match=r"^provider_malformed_payload$"):
        prov.complete(system="s", user="u", schema={"type": "object"}, role="reviewer")
    client.close()


@pytest.mark.parametrize("body", [
    {"usageMetadata": [], "candidates": []},
    {"candidates": [None]},
    {"candidates": [{"content": {"parts": "not-a-list"}}]},
    {"candidates": [{"content": "not-a-dict"}]},
])
def test_gemini_rejects_malformed_nested_payload_shapes(body):
    spec = ModelSpec(name="gem", family="gemini", provider="gemini", model="gemini-3.8-flash",
                     data_residency="vendor_api_zdr")
    client = httpx.Client(base_url="https://generativelanguage.googleapis.com/v1beta",
                          transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=body)))
    prov = GeminiProvider(spec, client=client, sleep=lambda _s: None)
    with pytest.raises(RuntimeError, match=r"^provider_malformed_payload$"):
        prov.complete(system="s", user="u", schema={"type": "object"}, role="reviewer")
    client.close()
