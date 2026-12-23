"""The findings the skeptic and the red team are sent as derived data leave out who found them (#643): the keys of
each are fixed, and neither a finder's family nor its model reaches the prompt either role is sent. The judges'
blinded findings have their own test (test_bias_and_scoring.py::test_blinding_strips_identity_and_scores_and_clips_length)."""

from pathlib import Path

import pytest

from mara import exchange
from mara.agents import redteam, skeptic
from mara.config import load_config
from mara.context.repo_map import build_context
from mara.providers.base import STOP_END, Provider, RawReply
from mara.schemas import Finding, ModelFamily, Provenance
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]
VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
# finder families and a model name that nothing else in either prompt says
FINDERS = [ModelFamily.NEMOTRON, ModelFamily.LLAMA, ModelFamily.MISTRAL]
FINDER_MODEL = "finder-model-qx7"


class _Capture(Provider):
    """A provider that records each user prompt it is sent and answers an empty object."""

    def __init__(self):
        super().__init__(load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).models[0])
        self.prompts: list[str] = []

    def complete(self, *, user, **kwargs):
        self.prompts.append(user)
        return RawReply(STOP_END, answer_text="{}")


@pytest.fixture
def ctx(tmp_path):
    (tmp_path / "app.py").write_text("import sqlite3\n\ndef orders(q):\n    return db.execute(q)\n", encoding="utf-8")
    return build_context(tmp_path)


def _finding() -> Finding:
    return Finding(id="F-1", dimension="vulnerabilities", title="SQL built from the query string", cwe="CWE-89",
                   provenance=[Provenance(file="app.py", line=4, quote="return db.execute(q)", verified=True)],
                   reachability="reachable", reachability_argument="q is the request's query string",
                   exploit_sketch="send q=1 OR 1=1", cvss4_vector=VECTOR, model_confidence=0.9,
                   source_family=FINDERS[0], source_model=FINDER_MODEL, finder_families=FINDERS)


@pytest.mark.parametrize("role, run, keys", [
    ("skeptic", skeptic.run_skeptic, ["claim", "cwe", "evidence", "finding_id", "reachability_argument"]),
    ("redteam", redteam.run_redteam, ["claim", "cwe", "evidence", "exploit_sketch", "finding_id"]),
], ids=["skeptic", "redteam"])
def test_the_derived_findings_a_role_is_sent_have_their_keys_and_name_no_finder(ctx, role, run, keys):
    p = _Capture()
    run(p, ctx, [_finding()])
    (prompt,) = p.prompts
    (sent,) = exchange.read_derived(prompt, "findings")
    assert sorted(sent) == keys, role
    assert sorted(sent["evidence"][0]) == ["file", "line", "quote"], role
    named = [name for name in [FINDER_MODEL, *FINDERS] if name.lower() in prompt.lower()]
    assert named == [], f"{role}: a finder's identity reaches the prompt"
