"""Visibility of citations across batches and family accounting across presentations."""

import json
from pathlib import Path

import pytest

from mara.agents import context_agent, reviewer
from mara.context.repo_map import RepoContext
from mara.providers.base import STOP_END, RawReply
from mara.scoring.jury import alpha_units
from tests.fake_panel import Panel
from tests.scored_rows import CONFIRMED, FOUR_JUDGE_PANEL, MOCK, ModelFamily, finding, score, votes


def _review(places, dimension="architecture"):
    raw = finding().model_dump(mode="json")
    raw["provenance"] = places
    panel = Panel().always("reviewer", RawReply(STOP_END, answer_text=json.dumps({"findings": [raw]})))
    ctx = RepoContext(root=Path("."), content={"app.py": "unsafe()"})
    full = RepoContext(root=ctx.root, content={**ctx.content, "other.py": "first()\nsecond()"})
    item = context_agent.ContextItem(kind="trust_boundary", name="boundary", file="other.py", line=1, quote="first()")
    view = context_agent.ContextView(source_family="anthropic", source_model="test", items=[item])
    return reviewer.review_dimension(next(iter(panel.providers.values())), ctx, dimension, context_view=view, verify_ctx=full)[0]


@pytest.mark.parametrize("file,line,quote,issue", [
    ("other.py", 1, "first()", None), ("other.py", 2, "second()", "outside_view"),
    ("absent.py", 1, "unsafe()", "missing_file"), ("app.py", 1, "invented()", "quote_mismatch"),
    ("app.py", 20, "unsafe()", "line_out_of_range"), ("app.py", 1, "unsafe()", None),
])
def test_visibility(file, line, quote, issue):
    [f] = _review([dict(file=file, line=line, quote=quote, verified=True, verification_issue="missing_file")])
    assert f.quote_verified == (issue is None)
    assert f.provenance[0].verification_issue == issue


def test_no_derived_view_or_partial_credit():
    places = [dict(file="app.py", line=1, quote="unsafe()"), dict(file="other.py", line=1, quote="first()")]
    [f] = _review(places, "vulnerabilities")
    assert not f.quote_verified
    assert f.provenance[1].verification_issue == "outside_view"
    assert _review(places * 2) == []
    assert _review([dict(places[0], line=True)]) == []


@pytest.mark.parametrize("scenario", ["valid", "mixed", "duplicate", "missing", "absent", "flip", "co_reporter", "empty", "unverified"])
def test_panel_matrix(scenario):
    f = finding(verified=scenario != "unverified")
    ballots = votes(f.id, CONFIRMED)
    family = ballots[0].judge_family
    if scenario == "mixed":
        ballots[0].judge_model = "different"
    if scenario == "duplicate":
        ballots.append(ballots[0])
    if scenario == "missing":
        ballots.pop(0)
    if scenario == "empty":
        ballots.clear()
    if scenario == "co_reporter":
        f.co_reporter_families = [family]
    if scenario == "flip":
        ballots[0].verdict = "false_positive"
    result = score([f], ballots, cfg=FOUR_JUDGE_PANEL if scenario == "absent" else MOCK)
    [row] = result.rows
    assert row.accepted == (scenario == "valid")
    assert row.needs_human == (scenario != "valid")
    assert bool(row.human_reasons) == row.needs_human
    assert row.required_independent_judges == 2
    assert row.accept_threshold is not None
    if scenario in ("mixed", "duplicate", "missing"):
        assert row.invalid_families == [family]
        assert family not in row.counted_families
        assert row.votes_tp == 2
        assert alpha_units([f.id], ballots)[f.id] == ["true_positive"]
    if scenario == "absent":
        assert row.absent_independent_families == [ModelFamily.MISTRAL]
    if scenario == "flip":
        assert result.position_flips == 1
    if scenario == "co_reporter":
        assert row.independent_judges == 1


def test_unverified_tool_match():
    from mara.tools.sarif import ToolResult

    tool = ToolResult("semgrep", "sql", "error", "SQL injection", "app.py", 1, "CWE-89")
    for verified in [True, False]:
        f = finding(verified=verified)
        [row] = score([f], votes(f.id, CONFIRMED), tool_results=[tool]).rows
        assert row.tool_corroborated == verified
        assert row.accepted == verified


def test_context_rejects_non_integer_and_non_object():
    data = dict(containers=[dict(file="app.py", line=True, quote="unsafe()", name="app"), "invalid"],
                trust_boundaries=[], data_stores=[], external_systems=[])
    panel = Panel().always("context", RawReply(STOP_END, structured=data))
    ctx = RepoContext(root=Path("."), content={"app.py": "unsafe()"})
    view, records = context_agent.run_context_agent(next(iter(panel.providers.values())), ctx)
    assert view is None
    assert records[0].invalid_items == 2


def test_deployment_identity():
    from mara.bias.diversity import identity_conflicts

    a = dict(type="bedrock", family="anthropic", model="one", served_models=["same"])
    b = dict(type="openai_compatible", family="glm", model="two", served_models=["SAME"])
    assert identity_conflicts([a, b]) == {"anthropic", "glm"}
    assert identity_conflicts([a, dict(b, served_models=["other"])]) == set()
    assert identity_conflicts([dict(a, served_models=["v1", "v2"])]) == {"anthropic"}


def test_identity_removes_votes():
    from dataclasses import replace

    from mara.ballot_round import Ballots
    from mara.scoring import jury
    from tests.scored_rows import policy

    f = finding()
    ballots = Ballots({}, frozenset(), {}, votes(f.id, CONFIRMED))
    panel = replace(jury.Jury.from_config(MOCK), identity_conflicts=frozenset(["deepseek"]))
    [row] = jury.score([f], ballots, [], jury=panel, policy=policy(), internet_exposed=False).rows
    assert row.votes_tp == 2 and row.identity_conflicts == ["deepseek"]
    assert "model_identity_conflict" in row.human_reasons and not row.accepted


def test_evidence_conflicts():
    from mara.schemas import RedTeamNote

    f = finding()
    note = RedTeamNote(finding_id=f.id, exploitable="no", preconditions="", source_family=ModelFamily.NEMOTRON, source_model="r")
    [row] = score([f], votes(f.id, CONFIRMED), redteam={f.id: note}).rows
    assert row.evidence_assessment == "contradicted" and "evidence_conflict" in row.human_reasons and not row.accepted
    f.reachability_argument = " "
    [row] = score([f], votes(f.id, CONFIRMED)).rows
    assert row.evidence_assessment == "insufficient" and row.needs_human


def test_generated_vote_permutations():
    import random

    rng = random.Random(1055)
    for _ in range(1000):
        f = finding(verified=rng.choice([True, False]))
        ballots = votes(f.id, CONFIRMED)
        valid = rng.choice([True, False])
        if not valid:
            ballots.append(rng.choice(ballots))
        rng.shuffle(ballots)
        [row] = score([f], ballots).rows
        assert row.accepted == (valid and f.quote_verified), ballots
        assert row.independent_judges == (2 if valid else 1)
