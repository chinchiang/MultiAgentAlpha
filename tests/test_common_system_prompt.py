"""Rules 2 and 6 of the common system prompt, which every model of a review is told under "Rules that are enforced by
code", say what the code does with a finding that has an unverified quote and with one the skeptic refutes or the jury
rejects (#524). A finding with an unverified quote is at tier D and a human decides it (`mara.scoring.tiers.assign_tier`,
`mara.scoring.outcome.decide`), and the reviewer agent counts it for its family (`findings_with_unverified_quotes`); a
finding the skeptic refutes or the jury rejects is not accepted automatically; a weight changes only when a human adopts
the one calibration suggests (`scripts/calibrate.py`'s `suggest_weights`), never in a review.

The tests read the prompt as the reviewer agent sends it, through the Provider seam (tests/SEAMS.md, "The agents: the
Provider seam"). They check that rule 2 keeps the harness's check, names neither discarding nor a weight, and says each
of the three things above about a finding with an unverified quote; and that rule 6 keeps its first and last sentences,
no longer says a jury rejection lowers a weight, and says what a refuted or rejected finding costs.

GLOSSARY.md terms: Jury, Rejected finding. It follows no ADR."""

import re
from pathlib import Path

import pytest

from mara import exchange
from mara.agents import reviewer
from mara.config import load_config
from mara.context.repo_map import build_context
from mara.providers.base import STOP_END, Provider, RawReply
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]


class _SystemCapture(Provider):
    def __init__(self):
        super().__init__(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).models[0])
        self.systems: list[str] = []

    def complete(self, *, system, **kwargs):
        self.systems.append(system)
        return RawReply(STOP_END, answer_text='{"findings": []}')


@pytest.fixture(scope="module")
def system(tmp_path_factory) -> str:
    root = tmp_path_factory.mktemp("repo")
    (root / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8")
    p = _SystemCapture()
    reviewer.review_dimension(p, build_context(root), "vulnerabilities", exchange.Canary())
    assert p.systems, "the reviewer agent sent no request"
    return p.systems[0]


def _rule(system: str, n: int) -> str:
    """Rule n of the numbered list, up to the next rule or the first blank line, its lines joined by single spaces."""
    m = re.search(rf"(?ms)^{n}\. (.*?)(?=^{n + 1}\. |^[ \t]*$)", system)
    assert m, f"no rule {n} in the system prompt"
    return " ".join(m.group(1).split())


def test_rule_2_says_a_finding_whose_quote_fails_the_check_goes_to_a_human_and_is_not_discarded(system):
    rule = _rule(system, 2)
    assert "The harness checks the quote exists near that line" in rule, rule
    assert "discarded" not in rule and "weight" not in rule, rule
    assert "never accepted automatically" in rule and "a human decides it" in rule, rule
    assert "it is put at the lowest evidence tier" in rule, rule
    assert "the findings whose quotes fail are counted for your family" in rule, rule


def test_rule_6_says_a_refuted_or_rejected_finding_is_not_accepted_and_a_human_adopts_the_suggested_weight(system):
    rule = _rule(system, 6)
    assert rule.startswith("Prefer fewer, well-evidenced findings over many speculative ones."), rule
    assert "rejects lower your family's weight" not in rule, rule
    assert "the skeptic refutes or the jury rejects is not accepted automatically" in rule, rule
    assert "lower the weight that calibration suggests for your family, which a human adopts or not" in rule, rule
    assert rule.endswith("If you find nothing in your dimension, return an empty list."), rule
