"""Exhaust the two passes of three small panels, changing one policy value at a time."""
from collections import Counter
from itertools import product

import pytest

from mara.schemas import ModelFamily
from mara.tools.sarif import ToolResult
from tests import scored_rows as rows


@pytest.mark.parametrize("panel,expected", [("three", (1, 79, 1, 0)), ("four", (7, 715, 4, 3)), ("fallback", (0, 729, 0, 0))])
def test_panel_sensitivity(panel, expected):
    cfg = (rows.FOUR_JUDGE_PANEL if panel == "four" else rows.MOCK).model_copy(deep=True)
    seats = [ModelFamily.DEEPSEEK, ModelFamily.NEMOTRON]
    findings = [rows.finding()]
    if panel == "fallback":
        seats.append(rows.FINDER)
        findings = rows.found_by(findings, *seats)
    elif panel == "four":
        seats.append(ModelFamily.MISTRAL)
    tools = [ToolResult("semgrep", "sql", "error", "SQL injection", "app.py", 1, "CWE-89")]
    ballots = rows.votes("F-1", dict.fromkeys(seats, "true_positive"))

    def outcomes(config):
        for choices in product(("true_positive", "false_positive", "needs_human"), repeat=len(ballots)):
            votes = [vote.model_copy(update={"verdict": choice}) for vote, choice in zip(ballots, choices, strict=True)]
            (row,) = rows.score(findings, votes, cfg=config, tool_results=tools).rows
            if row.jury_outcome in ("dropped", "rejected"):
                assert row.in_rejection_review
            yield row.jury_outcome, frozenset(row.families_agreeing)

    original = list(outcomes(cfg))
    counts = Counter(result for result, _ in original)
    assert tuple(counts[k] for k in ("accepted", "needs_human", "dropped", "rejected")) == expected
    for field, value in [("self_judge_discount", .25), ("self_judge_discount", .75), ("accept_threshold", .65),
                         ("human_threshold_alpha", .5), ("accept_threshold", .55)]:
        changed = cfg.model_copy(deep=True)
        setattr(changed.gate, field, value)
        comparisons = list(zip(original, outcomes(changed), strict=True))
        assert all(x[0] == y[0] for x, y in comparisons)
        delta = sum(x[1] != y[1] for x, y in comparisons)
        assert delta == {("three", .65): 16, ("four", .55): 126, ("fallback", .55): 126}.get((panel, value), 0)
