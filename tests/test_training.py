"""G-13: AI-literacy training register (EU AI Act Article 4): quiz grading, record validity and
expiry, coverage per role, CLI exit codes, governance check G-13, the config block, and the register the config names
for G-13, the register script and the human-queue sync."""

import datetime as dt
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from mara import training  # noqa: E402
from mara.config import load_config  # noqa: E402
from mara.workspace import Workspace  # noqa: E402
from tests.source_names import defines  # noqa: E402

SCRIPT = ROOT / "scripts" / "training_register.py"
QUIZ = ROOT / "training" / "quiz.yaml"
TODAY = dt.date(2026, 9, 12)


def _answers(role: str) -> dict[str, str]:
    return {q["id"]: q["answer"] for q in training.questions_for(training.load_quiz(QUIZ), role)}


def _register(tmp_path: Path) -> Path:
    p = tmp_path / "records.yaml"
    p.write_text((ROOT / "training" / "records.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    return p


# a repository path a rationale points at, optionally with the name it defines: src/mara/human_queue.py::tightening
_REPO_REF = re.compile(r"^(?:src|scripts|tests|docs|tools|training|config|fixtures|calib)/[\w./-]+\.\w+(?:::[\w.]+)?$")


def _repo_refs(rationale: str) -> list[str]:
    return [ref for ref in (tok.strip("(),;.") for tok in rationale.split()) if _REPO_REF.match(ref)]


def test_every_path_a_rationale_names_exists_and_defines_the_name_it_points_at():
    """A rationale pointing at code that moved reads true for as long as the file is still there, so a `path::name`
    pointer is checked down to the name."""
    for q in training.load_quiz(QUIZ):
        for ref in _repo_refs(q["rationale"]):
            file, _, name = ref.partition("::")
            assert (ROOT / file).is_file(), f"{q['id']}: {file} does not exist"
            assert not name or defines(ROOT / file, name), f"{q['id']}: {file} does not define {name}"


def test_a_pointer_to_a_name_the_file_no_longer_defines_is_found():
    assert _repo_refs("src/mara/human_queue.py::tightening; report section 15.2 on B17/B18 and calib/decisions/<key>.json") == [
        "src/mara/human_queue.py::tightening"]
    assert defines(ROOT / "src" / "mara" / "human_queue.py", "tightening")
    assert defines(ROOT / "src" / "mara" / "human_queue.py", "Tightening.record")
    assert not defines(ROOT / "src" / "mara" / "report" / "human_queue_out.py", "tightening"), "the file is there, the name is not"
    assert not defines(ROOT / "src" / "mara" / "human_queue.py", "Tightening.nothing")


def test_quiz_is_well_formed_and_every_rationale_points_at_something_real():
    quiz = training.load_quiz(QUIZ)
    assert len(quiz) >= 12 and all(set(q["options"]) >= {"a", "b"} for q in quiz)
    for q in quiz:
        for role in q.get("roles") or training.ROLES:
            assert role in training.ROLES, q["id"]
        # every rationale names a file in this repository or a report section
        refs = [tok.strip("(),;.") for tok in q["rationale"].split() if "/" in tok]
        assert any((ROOT / r.split("::")[0]).exists() for r in refs) or "report" in q["rationale"], q["id"]
    for role in training.ROLES:
        assert len(training.questions_for(quiz, role)) >= 8, role
    assert training.grade(quiz, "adjudicator", _answers("adjudicator")) == (1.0, [])
    score, wrong = training.grade(quiz, "developer", {**_answers("developer"), "T1": "a", "T3": "c"})
    assert wrong == ["T1", "T3"] and 0 < score < 1
    assert training.grade(quiz, "security", {})[0] == 0.0


def test_records_validity_expiry_and_coverage(tmp_path):
    reg = training.load_register(_register(tmp_path))
    assert reg.curriculum_version == "2026-09" and reg.records == [] and reg.valid(TODAY) == []
    rec = training.add_record(reg, "alice", "adjudicator", TODAY, score=0.9, assessor="quiz", evidence="quiz")
    assert rec.expires == TODAY + dt.timedelta(days=365)
    training.add_record(reg, "bob", "developer", TODAY - dt.timedelta(days=400), score=None, assessor="carol", evidence="TRN-1")
    training.save_register(reg)
    text = reg.path.read_text(encoding="utf-8")
    assert text.startswith("# AI-literacy training register") and "person: alice" in text  # header comments survive a save
    reg2 = training.load_register(reg.path)
    assert training.is_trained(reg2, "alice", "adjudicator", TODAY) and training.is_trained(reg2, "ALICE", "adjudicator", TODAY)
    assert not training.is_trained(reg2, "alice", "security", TODAY)
    assert not training.is_trained(reg2, "bob", "developer", TODAY), "expired 35 days ago"
    assert not training.is_trained(reg2, "alice", "adjudicator", TODAY + dt.timedelta(days=366)), "expires after validity_days"
    assert not training.is_trained(None, "alice", "adjudicator", TODAY)
    cov = training.coverage(reg2, training.ROLES, TODAY)
    assert [len(cov[r]) for r in training.ROLES] == [0, 0, 1]
    assert [r.person for r in reg2.expiring(TODAY + dt.timedelta(days=340))] == ["alice"]
    # a new curriculum version invalidates old records
    reg2.curriculum_version = "2027-01"
    assert reg2.valid(TODAY) == []
    with pytest.raises(ValueError):
        training.add_record(reg2, "x", "manager", TODAY, score=None, assessor="y", evidence="z")


def test_cli_assess_add_check_status(tmp_path):
    reg = _register(tmp_path)
    run = lambda *a: subprocess.run([sys.executable, str(SCRIPT), "--register", str(reg), "--today", "2026-09-12", *a],  # noqa: E731
                                    capture_output=True, text=True)
    assert run("check").returncode == 1 and "no valid record for: developer, security, adjudicator" in run("check").stdout
    good = ",".join(f"{k}={v}" for k, v in _answers("adjudicator").items())
    r = run("assess", "--person", "alice", "--role", "adjudicator", "--answers", good)
    assert r.returncode == 0 and "record written: alice adjudicator 2026-09 2026-09-12" in r.stdout
    bad = ",".join(f"{k}=a" for k in _answers("developer"))
    r = run("assess", "--person", "dave", "--role", "developer", "--answers", bad)
    assert r.returncode == 1 and "not passed" in r.stdout
    assert run("status", "--person", "dave", "--role", "developer").returncode == 1
    r = run("add", "--person", "erin", "--role", "security", "--assessor", "frank", "--evidence", "TRN-7")
    assert r.returncode == 0 and "assessor frank" in r.stdout
    r = run("check")
    assert r.returncode == 1 and "no valid record for: developer" in r.stdout and "security: 1 valid (erin)" in r.stdout
    assert run("status", "--person", "alice", "--role", "adjudicator").returncode == 0
    r = subprocess.run([sys.executable, str(SCRIPT), "--register", str(reg), "--today", "2027-09-13", "status", "--person", "alice", "--role", "adjudicator"],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "NOT trained" in r.stdout
    r = subprocess.run([sys.executable, str(SCRIPT), "show-quiz", "--role", "developer"], capture_output=True, text=True)
    assert r.returncode == 0 and "T10." in r.stdout and "T12." not in r.stdout


def test_governance_g13_fails_here_and_passes_with_a_trained_person_per_role(tmp_path):
    import governance_check as gc

    r = gc.check_g13(ROOT, TODAY, ROOT / "config" / "mara.yaml")
    assert r.status == gc.FAIL and "developer, security, adjudicator" in r.evidence and "training_register.py" in r.evidence
    root = tmp_path / "repo"
    (root / "training").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "training" / "curriculum.md").write_text("# curriculum\n", encoding="utf-8")
    (root / "config" / "mara.yaml").write_text(yaml.safe_dump({"training": {"required_roles": ["developer", "security", "adjudicator"]}}), encoding="utf-8")
    reg = _register(root / "training")
    r = gc.check_g13(root, TODAY, root / "config" / "mara.yaml", workspace=Workspace(root))
    assert r.status == gc.FAIL
    loaded = training.load_register(reg)
    for person, role in (("a", "developer"), ("b", "security"), ("c", "adjudicator")):
        training.add_record(loaded, person, role, TODAY - dt.timedelta(days=350), score=1.0, assessor="quiz", evidence="quiz")
    training.save_register(loaded)
    r = gc.check_g13(root, TODAY, root / "config" / "mara.yaml", workspace=Workspace(root))
    assert r.status == gc.PASS and "adjudicator：1 筆有效（c）" in r.evidence and "30 天內到期" in r.evidence
    later = TODAY + dt.timedelta(days=20)
    assert gc.check_g13(root, later, root / "config" / "mara.yaml", workspace=Workspace(root)).status == gc.FAIL, "all expired"
    (root / "training" / "curriculum.md").unlink()
    assert "curriculum.md" in gc.check_g13(root, TODAY, root / "config" / "mara.yaml", workspace=Workspace(root)).evidence


def test_config_training_block():
    cfg = load_config(ROOT / "config" / "mara.yaml", Workspace(ROOT))
    assert cfg.training.register_file == "training/records.yaml" and cfg.training.require_trained_adjudicator
    assert cfg.training.required_roles == ["developer", "security", "adjudicator"]


ELSEWHERE = "people/register.yaml"  # a training.register_file other than the default, below the workspace


def _workspace_with_register_elsewhere(tmp_path: Path) -> Path:
    """A workspace whose config names ELSEWHERE as the register, with the curriculum and an empty register there."""
    root = tmp_path / "ws"
    (root / "training").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "training" / "curriculum.md").write_text("# curriculum\n", encoding="utf-8")
    (root / "config" / "mara.yaml").write_text(yaml.safe_dump({"training": {"register_file": ELSEWHERE}}), encoding="utf-8")
    (root / ELSEWHERE).parent.mkdir(parents=True)
    _register(root / "training").rename(root / ELSEWHERE)
    return root


def test_g13_reads_the_register_the_config_names(tmp_path):
    import governance_check as gc

    root = _workspace_with_register_elsewhere(tmp_path)
    loaded = training.load_register(root / ELSEWHERE)
    for person, role in (("a", "developer"), ("b", "security"), ("c", "adjudicator")):
        training.add_record(loaded, person, role, TODAY, score=1.0, assessor="quiz", evidence="quiz")
    training.save_register(loaded)
    r = gc.check_g13(root, TODAY, root / "config" / "mara.yaml", workspace=Workspace(root))
    assert r.status == gc.PASS, r.evidence
    (root / "training" / "records.yaml").write_text((root / ELSEWHERE).read_text(encoding="utf-8"), encoding="utf-8")
    (root / ELSEWHERE).unlink()
    r = gc.check_g13(root, TODAY, root / "config" / "mara.yaml", workspace=Workspace(root))
    assert r.status == gc.FAIL and f"`{ELSEWHERE}`" in r.evidence and "`training/records.yaml`" not in r.evidence, r.evidence


def _training_register(root: Path, *argv: str) -> subprocess.CompletedProcess:
    env = os.environ | {"MARA_HOME": str(root)}
    return subprocess.run([sys.executable, str(SCRIPT), "--today", "2026-09-12", *argv], capture_output=True, text=True, env=env)


def test_training_register_writes_and_reads_the_register_the_config_names(tmp_path):
    root = _workspace_with_register_elsewhere(tmp_path)
    r = _training_register(root, "add", "--person", "erin", "--role", "security", "--assessor", "frank", "--evidence", "TRN-7")
    assert r.returncode == 0, r.stderr
    assert [x.person for x in training.load_register(root / ELSEWHERE).records] == ["erin"]
    assert not (root / "training" / "records.yaml").exists()
    assert "security: 1 valid (erin)" in _training_register(root, "check").stdout


def test_training_register_takes_the_register_given_over_the_config_s(tmp_path):
    root = _workspace_with_register_elsewhere(tmp_path)
    given = _register(tmp_path)
    r = _training_register(root, "--register", str(given), "add", "--person", "erin", "--role", "security",
                           "--assessor", "frank", "--evidence", "TRN-7")
    assert r.returncode == 0, r.stderr
    assert [x.person for x in training.load_register(given).records] == ["erin"]
    assert training.load_register(root / ELSEWHERE).records == []


def test_training_register_refuses_a_config_whose_training_block_it_cannot_read(tmp_path):
    root = _workspace_with_register_elsewhere(tmp_path)
    for text in ("training: {register_file: [not, a, path]}\n", "training: just-a-string\n", "- a list\n", "training: [1, 2\n"):
        (root / "config" / "mara.yaml").write_text(text, encoding="utf-8")
        r = _training_register(root, "check")
        assert r.returncode == 2 and r.stderr.startswith("ERROR: ") and "mara.yaml" in r.stderr, (text, r.stderr)


@pytest.mark.parametrize("given", [False, True])
def test_the_human_queue_sync_reads_the_register_the_config_names_unless_one_is_given(tmp_path, monkeypatch, given):
    import human_queue_issues as hq

    root = _workspace_with_register_elsewhere(tmp_path)
    cfg = yaml.safe_load((ROOT / "config" / "mara.mock.yaml").read_text(encoding="utf-8"))
    cfg["training"] = {**cfg.get("training", {}), "register_file": ELSEWHERE}
    cfg["human_queue"] = {**cfg.get("human_queue", {}), "enabled": True, "ticketing": "github_issues"}
    (root / "config" / "mara.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    seen = []
    monkeypatch.setattr(hq, "sync_decisions", lambda *a, **k: seen.append(a[5]) or (0, 0, []))
    monkeypatch.setenv("MARA_HOME", str(root))
    argv = ["human_queue_issues.py", "--repo", "o/r", "--sync-decisions", "--dry-run"]
    argv += ["--register", str(tmp_path / "given.yaml")] if given else []
    monkeypatch.setattr(sys, "argv", argv)
    assert hq.main() == 0
    assert seen == [tmp_path / "given.yaml" if given else root / ELSEWHERE]
