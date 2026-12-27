"""G-1 / G-4 / G-10 templates: the policy front matter, the cold-standby configs and drill register,
and the rollout phase are machine-decidable; the repository state fails each with a precise reason."""

import datetime as dt
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from mara import govdocs  # noqa: E402
from mara.cli import app  # noqa: E402
from mara.config import OPENAI_COMPATIBLE_ONLY_FIELDS, MaraConfig, load_config  # noqa: E402
from mara.policy import evaluate_policies  # noqa: E402
from mara.schemas import ModelFamily  # noqa: E402
from mara.workspace import Workspace  # noqa: E402

TODAY = dt.date(2026, 9, 12)
REPO_WORKSPACE = Workspace(ROOT)  # the repository as a MARA workspace: its Evidence record, ML-BOM and version lock
POLICY = ROOT / "docs" / "policy" / "mara-review-policy.md"


# ---------------------------------------------------------------- G-1

def test_policy_template_is_a_complete_draft_and_approval_flips_it():
    st = govdocs.policy_status(POLICY, TODAY)
    assert not st.ok and st.state == "draft" and all(st.statements[s] for s in govdocs.POLICY_REQUIRED)
    assert any("approved" in p for p in st.problems) and st.meta["policy_id"] == "MARA-POL-001"


def test_policy_status_states(tmp_path):
    text = POLICY.read_text(encoding="utf-8")
    approved = text.replace("status: draft ", "status: approved ").replace('approved_by: ""', 'approved_by: "pso-login"') \
        .replace('approved_on: ""', 'approved_on: "2026-09-01"').replace('review_by: ""', 'review_by: "2027-09-01"')
    p = tmp_path / "policy.md"
    p.write_text(approved, encoding="utf-8")
    st = govdocs.policy_status(p, TODAY)
    assert st.ok and st.state == "approved", st.problems
    assert govdocs.policy_status(p, dt.date(2027, 9, 2)).state == "stale"           # review_by passed
    stale = approved.replace('review_by: "2027-09-01"', 'review_by: ""')
    p.write_text(stale, encoding="utf-8")
    assert govdocs.policy_status(p, dt.date(2027, 9, 2)).state == "stale"           # > 365 days, no review date
    broken = approved.replace("<!-- policy:S2 -->", "")
    p.write_text(broken, encoding="utf-8")
    st = govdocs.policy_status(p, TODAY)
    assert st.state == "incomplete" and not st.statements["S2"]
    assert govdocs.policy_status(tmp_path / "none.md", TODAY).state == "missing"


def test_an_empty_statement_never_counts_as_present(tmp_path):
    """Six markers on consecutive lines and no text used to pass G-1 as approved: the "first non-heading
    paragraph after the marker" was the next marker, or the paragraph of the following section."""
    front = ('---\npolicy_id: MARA-POL-001\nstatus: approved\napproved_by: "pso-login"\napproved_on: "2026-09-01"\n'
             'review_by: "2027-09-01"\n---\n')
    p = tmp_path / "policy.md"
    markers_only = front + "\n".join(f"<!-- policy:{s} -->" for s in govdocs.POLICY_REQUIRED) + "\n"
    p.write_text(markers_only, encoding="utf-8")
    st = govdocs.policy_status(p, TODAY)
    assert not st.ok and st.state == "incomplete" and not any(st.statements.values()), st.statements

    def doc(statements: dict[str, str]) -> str:
        return front + "".join(f"## {s}\n\n<!-- policy:{s} -->\n{statements.get(s, 'Real text for ' + s + '.')}\n\n"
                               for s in govdocs.POLICY_REQUIRED)

    p.write_text(doc({}), encoding="utf-8")
    assert govdocs.policy_status(p, TODAY).ok, "the control: six statements with text pass"
    cases = {
        "S1": "",                                   # straight into the next section's heading: the S2 paragraph is not S1's
        "S2": "<!-- TODO: write this -->",          # a comment is not a statement
        "S3": "  \n   ",                            # blank lines only
        "S4": "---",                                # no letter or digit
        "S6": "",                                   # the last marker, at the end of the document
    }
    p.write_text(doc(cases), encoding="utf-8")
    st = govdocs.policy_status(p, TODAY)
    assert {s for s, ok in st.statements.items() if not ok} == set(cases) and st.statements["S5"]
    assert st.state == "incomplete" and all(f"statement {s}" in " ".join(st.problems) for s in cases)
    # a comment or a blank line before the text is fine; the text itself counts, in any script
    p.write_text(doc({"S1": "<!-- reviewed by legal -->\n\n自動審查是安全測試的一部分。"}), encoding="utf-8")
    assert govdocs.policy_status(p, TODAY).statements["S1"]


# ---------------------------------------------------------------- G-4

def test_standby_configs_swap_exactly_one_family_and_pass_policies():
    prod = load_config(ROOT / "config" / "mara.yaml", REPO_WORKSPACE)
    fams = govdocs.production_families(prod)
    assert fams == ["anthropic", "gemini", "glm"]
    standbys = govdocs.standby_configs(ROOT)
    assert set(standbys) == set(fams)
    for fam, path in ((f, p) for f, paths in standbys.items() for p in paths):
        sb_fam, problem = govdocs._standby_family_of(fams, path, fam, REPO_WORKSPACE)
        assert not problem, (path.name, problem)
        if path == standbys[fam][0]:  # the primary standby of every family is the on-prem DeepSeek
            assert path.name == f"standby-for-{fam}.yaml" and sb_fam == "deepseek", path.name
        cfg = load_config(path, REPO_WORKSPACE)
        assert all(r.passed for r in evaluate_policies(cfg, REPO_WORKSPACE))
        assert yaml.safe_load(path.read_text(encoding="utf-8"))["standby_for"] == fam
        # "nothing else changes": every section equals production, and every seat either equals it or
        # moved from the replaced family's model to the standby model (the L1 context seat included)
        sb, pd = cfg.model_dump(), prod.model_dump()
        assert {k for k in pd if pd[k] != sb[k]} <= {"models", "roles", "standby_for"}, fam
        old = next(m.name for m in prod.models if m.family.value == fam)
        new = next(m.name for m in cfg.models if m.family.value == sb_fam)
        swap = lambda v, old=old, new=new: [new if x == old else x for x in v] if isinstance(v, list) else (new if v == old else v)  # noqa: E731
        assert {k: swap(v) for k, v in pd["roles"].items()} == sb["roles"], fam
    assert {"llama", "mistral", "qwen"} <= {f.value for f in ModelFamily}


def _second_standby(standby_for: str = "glm") -> dict:
    """standby-for-glm.yaml with a self-hosted Llama on loopback in the standby seat (what an LM Studio spare looks like)."""
    raw = yaml.safe_load((ROOT / "config" / "examples" / "standby-for-glm.yaml").read_text(encoding="utf-8"))
    i = next(i for i, m in enumerate(raw["models"]) if m["name"] == "deepseek-reviewer")
    raw["models"][i] = {"name": "llama-reviewer", "family": "llama", "provider": "openai_compatible", "model": "local-model",
                        "base_url": "http://127.0.0.1:5422/v1", "api_key_env": "LMSTUDIO_API_TOKEN", "data_residency": "on_prem"}
    raw["roles"] = {k: ([n if n != "deepseek-reviewer" else "llama-reviewer" for n in v] if isinstance(v, list)
                        else (v if v != "deepseek-reviewer" else "llama-reviewer")) for k, v in raw["roles"].items()}
    raw["standby_for"] = standby_for
    return raw


def test_a_family_may_have_more_than_one_standby_and_each_one_must_hold(tmp_path):
    import governance_check as gc

    examples = tmp_path / "config" / "examples"
    examples.mkdir(parents=True)
    for p in (ROOT / "config" / "examples").glob("standby-for-*.yaml"):
        shutil.copy(p, examples / p.name)
    (examples / "standby-for-glm.lmstudio.yaml").write_text(yaml.safe_dump(_second_standby(), sort_keys=False), encoding="utf-8")
    prod = load_config(ROOT / "config" / "mara.yaml", REPO_WORKSPACE)
    assert [p.name for p in govdocs.standby_configs(tmp_path)["glm"]] == ["standby-for-glm.yaml", "standby-for-glm.lmstudio.yaml"]
    glm = {s.family: s for s in govdocs.drill_status(prod, tmp_path, TODAY, workspace=REPO_WORKSPACE)}["glm"]
    assert glm.config_ok and [(x.standby_family, x.ok) for x in glm.standbys] == [("deepseek", True), ("llama", True)]
    assert glm.standby_config.endswith("standby-for-glm.yaml"), "single-standby readers still see the primary"
    g4 = gc.check_g4(tmp_path, ROOT / "config" / "mara.yaml", TODAY)
    assert "glm→deepseek" in g4.evidence and "glm→llama `config/examples/standby-for-glm.lmstudio.yaml` 可載入" in g4.evidence
    # a live drill on the second standby proves the family can be swapped out just the same
    drills = tmp_path / "ops" / "model-swap-drills.yaml"
    govdocs.append_drill(drills, govdocs.Drill(TODAY - dt.timedelta(days=3), "live", "glm", "llama",
                                               "config/examples/standby-for-glm.lmstudio.yaml", 30.0, "pass", "ops", "CHG-7"))
    glm = {s.family: s for s in govdocs.drill_status(prod, tmp_path, TODAY, drills, workspace=REPO_WORKSPACE)}["glm"]
    assert glm.ok and glm.drill.evidence == "CHG-7"
    # every standby must hold: a broken spare fails the family, named by its file, instead of waiting for the outage
    (examples / "standby-for-glm.misfiled.yaml").write_text(yaml.safe_dump(_second_standby("anthropic"), sort_keys=False), encoding="utf-8")
    glm = {s.family: s for s in govdocs.drill_status(prod, tmp_path, TODAY, drills, workspace=REPO_WORKSPACE)}["glm"]
    assert not glm.config_ok and not glm.ok
    assert "standby-for-glm.misfiled.yaml: declares standby_for: 'anthropic', not 'glm'" in glm.config_problem
    assert gc.check_g4(tmp_path, ROOT / "config" / "mara.yaml", TODAY).status == gc.FAIL


def test_p2_holds_qwen_to_private_endpoints():
    raw = yaml.safe_load((ROOT / "config" / "examples" / "standby-for-glm.yaml").read_text(encoding="utf-8"))
    i = next(i for i, m in enumerate(raw["models"]) if m["name"] == "deepseek-reviewer")
    raw["models"][i] = {"name": "qwen-reviewer", "family": "qwen", "provider": "openai_compatible", "model": "qwen3-coder",
                        "base_url": "https://dashscope.example.com/v1", "data_residency": "on_prem"}
    raw["roles"] = {k: ([n if n != "deepseek-reviewer" else "qwen-reviewer" for n in v] if isinstance(v, list) else (v if v != "deepseek-reviewer" else "qwen-reviewer"))
                    for k, v in raw["roles"].items()}
    with pytest.raises(ValueError, match="P2"):
        MaraConfig.model_validate(raw)
    raw["models"][i]["base_url"] = "https://vllm-qwen.internal:8000/v1"
    assert MaraConfig.model_validate(raw).models[i].family == ModelFamily.QWEN


def test_drills_register_and_status(tmp_path):
    drills = tmp_path / "drills.yaml"
    shutil.copy(ROOT / "ops" / "model-swap-drills.yaml", drills)
    prod = load_config(ROOT / "config" / "mara.yaml", REPO_WORKSPACE)
    st = {s.family: s for s in govdocs.drill_status(prod, ROOT, TODAY, drills, workspace=REPO_WORKSPACE)}
    assert all(s.config_ok and not s.drill_ok and s.drill_problem == "no live drill recorded" for s in st.values())
    govdocs.append_drill(drills, govdocs.Drill(TODAY, "rehearsal", "glm", "deepseek", "config/examples/standby-for-glm.yaml", 0.01, "pass", "x", "mock"))
    glm = {x.family: x for x in govdocs.drill_status(prod, ROOT, TODAY, drills, workspace=REPO_WORKSPACE)}["glm"]
    assert not glm.drill_ok, "a rehearsal never satisfies G-4"
    govdocs.append_drill(drills, govdocs.Drill(TODAY - dt.timedelta(days=10), "live", "glm", "deepseek",
                                               "config/examples/standby-for-glm.yaml", 200.0, "pass", "x", "CHG-1"))
    s = {x.family: x for x in govdocs.drill_status(prod, ROOT, TODAY, drills, workspace=REPO_WORKSPACE)}["glm"]
    assert not s.drill_ok and "need pass within 168 h" in s.drill_problem
    govdocs.append_drill(drills, govdocs.Drill(TODAY - dt.timedelta(days=5), "live", "glm", "deepseek",
                                               "config/examples/standby-for-glm.yaml", 54.0, "pass", "x", "CHG-2"))
    s = {x.family: x for x in govdocs.drill_status(prod, ROOT, TODAY, drills, workspace=REPO_WORKSPACE)}["glm"]
    assert s.drill_ok and s.drill.evidence == "CHG-2"
    later = TODAY + dt.timedelta(days=400)
    glm = {x.family: x for x in govdocs.drill_status(prod, ROOT, later, drills, workspace=REPO_WORKSPACE)}["glm"]
    assert not glm.drill_ok, "older than a year"
    text = drills.read_text(encoding="utf-8")
    assert text.startswith("# Model-swap drill register") and text.count("kind: live") == 2


def test_drill_cli_rehearse_record_check(tmp_path):
    drills = tmp_path / "drills.yaml"
    shutil.copy(ROOT / "ops" / "model-swap-drills.yaml", drills)
    script = ROOT / "scripts" / "model_swap_drill.py"
    run = lambda *a: subprocess.run([sys.executable, str(script), "--drills", str(drills), "--today", "2026-09-12", *a],  # noqa: E731
                                    capture_output=True, text=True)
    assert run("check").returncode == 1
    r = run("rehearse", "--standby", str(ROOT / "config" / "examples" / "standby-for-glm.yaml"))
    assert r.returncode == 0 and "replaces glm with deepseek" in r.stdout and "dimensions unchanged: True" in r.stdout
    assert "context seat unchanged: True" in r.stdout
    r = run("record", "--replaced", "glm", "--standby-config", str(ROOT / "config" / "examples" / "standby-for-glm.yaml"),
            "--started", "2026-09-01T09:00", "--completed", "2026-09-02T09:00", "--outcome", "pass", "--performed-by", "ops", "--evidence", "CHG-9")
    assert r.returncode == 0 and "24.0 h pass; counts for G-4" in r.stdout
    # the register is shared across hosts: a Windows run must not write config\examples\...
    recorded = yaml.safe_load(drills.read_text(encoding="utf-8"))["drills"][-2:]
    assert [d["config"] for d in recorded] == ["config/examples/standby-for-glm.yaml"] * 2
    r = run("check")
    assert r.returncode == 1 and "glm: OK" in r.stdout and "anthropic: MISSING" in r.stdout
    r = run("record", "--replaced", "anthropic", "--standby-config", str(ROOT / "config" / "examples" / "standby-for-glm.yaml"),
            "--started", "2026-09-01T09:00", "--completed", "2026-09-02T09:00", "--outcome", "pass", "--performed-by", "ops", "--evidence", "x")
    # the drill names a family the config does not stand in for: refused before anything is recorded
    assert r.returncode == 2 and "declares standby_for: 'glm', not 'anthropic'" in r.stderr
    # an offset on one end only used to crash with TypeError (aware vs naive comparison)
    r = run("record", "--replaced", "glm", "--standby-config", str(ROOT / "config" / "examples" / "standby-for-glm.yaml"),
            "--started", "2026-09-01T09:00+08:00", "--completed", "2026-09-02T09:00", "--outcome", "pass", "--performed-by", "ops", "--evidence", "x")
    assert r.returncode == 2 and "same form" in r.stderr and "Traceback" not in r.stderr


def test_drill_cli_rehearses_a_standby_whose_openai_compatible_model_sets_the_fields_only_that_provider_takes(tmp_path):
    """rehearse runs the standby panel on the mock provider; a field of mara.config.OPENAI_COMPATIBLE_ONLY_FIELDS left on
    the mock copy refused the whole standby when it loaded (#413, #739, #744)."""
    drills = tmp_path / "drills.yaml"
    shutil.copy(ROOT / "ops" / "model-swap-drills.yaml", drills)
    raw = yaml.safe_load((ROOT / "config" / "examples" / "standby-for-glm.yaml").read_text(encoding="utf-8"))
    (deepseek,) = [m for m in raw["models"] if m["provider"] == "openai_compatible"]
    # every field of OPENAI_COMPATIBLE_ONLY_FIELDS, each off its default (#747): one added there and not here fails here
    only = {"strict_schema": False, "timeout_seconds": 1800, "max_attempts": 1, "output_limit_param": "max_completion_tokens",
            "send_temperature": False}
    assert set(only) == set(OPENAI_COMPATIBLE_ONLY_FIELDS)
    deepseek.update(only)
    standby = tmp_path / "standby-for-glm.yaml"
    standby.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "model_swap_drill.py"), "--drills", str(drills), "--today", "2026-09-12",
                        "rehearse", "--standby", str(standby)], capture_output=True, text=True)
    assert r.returncode == 0 and "replaces glm with deepseek" in r.stdout, r.stdout + r.stderr


def test_drill_cli_rehearse_reads_the_family_a_standby_document_declares(tmp_path):
    """A standby may be a document whose front matter says `standby_for` (mara.govdocs.read_front_matter reads it): the
    family it names is the one rehearse checks against the production families, before it looks at anything else."""
    drills = tmp_path / "drills.yaml"
    shutil.copy(ROOT / "ops" / "model-swap-drills.yaml", drills)
    standby = tmp_path / "standby.md"
    standby.write_text("---\nstandby_for: nothere\n---\n# a standby written as a document\n", encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "model_swap_drill.py"), "--drills", str(drills), "--today", "2026-09-12",
                        "rehearse", "--standby", str(standby)], capture_output=True, text=True)
    assert r.returncode == 2 and "standby_for='nothere' is not a production family" in r.stderr and "Traceback" not in r.stderr


def test_drill_cli_rehearse_says_a_standby_document_is_not_a_config_instead_of_crashing(tmp_path):
    """A standby document that names a real production family gets past the family check and reaches
    govdocs._standby_family_of, which read the whole Markdown file as one YAML document and died on the `---` that
    closes the front matter (ComposerError, a traceback). It is not a config, so it is reported as one that does not load."""
    drills = tmp_path / "drills.yaml"
    shutil.copy(ROOT / "ops" / "model-swap-drills.yaml", drills)
    standby = tmp_path / "standby.md"
    standby.write_text("---\nstandby_for: glm\n---\n# a standby written as a document\n", encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "model_swap_drill.py"), "--drills", str(drills), "--today", "2026-09-12",
                        "rehearse", "--standby", str(standby)], capture_output=True, text=True)
    assert "Traceback" not in r.stderr and r.returncode == 2 and "does not load" in r.stderr


@pytest.mark.parametrize("declared, problem_starts", [("glm", "does not load"), ("deepseek", "declares standby_for: 'deepseek', not 'glm'")])
def test_a_standby_document_is_read_by_its_front_matter(tmp_path, declared, problem_starts):
    standby = tmp_path / "standby.md"
    standby.write_text(f"---\nstandby_for: {declared}\n---\n# a standby written as a document\n", encoding="utf-8")
    family, problem = govdocs._standby_family_of(["anthropic", "gemini", "glm"], standby, "glm", REPO_WORKSPACE)
    assert family == "" and problem.startswith(problem_starts)


# ---------------------------------------------------------------- G-10

def _cfg(**rollout) -> MaraConfig:
    raw = yaml.safe_load((ROOT / "config" / "mara.yaml").read_text(encoding="utf-8"))
    raw["rollout"] = {**raw.get("rollout", {}), **rollout}
    return MaraConfig.model_validate(raw)


def test_rollout_status_by_phase(tmp_path):
    assert not govdocs.rollout_status(_cfg(), ROOT, TODAY).ok
    st = govdocs.rollout_status(_cfg(phase="shadow", started_on="2026-08-01"), ROOT, TODAY)
    assert st.ok and st.days_in_phase == 42 and st.due == dt.date(2026, 9, 30)
    st = govdocs.rollout_status(_cfg(phase="shadow", started_on="2026-05-01"), ROOT, TODAY)
    assert not st.ok and "produce the baseline report" in st.problems[0]
    assert not govdocs.rollout_status(_cfg(phase="shadow", started_on="2026-12-01"), ROOT, TODAY).ok, "future start"
    st = govdocs.rollout_status(_cfg(phase="advisory", started_on="2026-09-01"), ROOT, TODAY)
    assert not st.ok and "baseline_report is empty" in st.problems[0]
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "rollout-baseline-2026-08-31.md").write_text("# baseline\n", encoding="utf-8")
    cfg = _cfg(phase="advisory", started_on="2026-09-01", baseline_report="docs/rollout-baseline-2026-08-31.md")
    assert govdocs.rollout_status(cfg, tmp_path, TODAY).ok
    assert not govdocs.rollout_status(cfg, ROOT, TODAY).ok, "baseline file missing under this root"
    cfg = _cfg(phase="blocking", started_on="2026-09-01", baseline_report="docs/rollout-baseline-2026-08-31.md")
    st = govdocs.rollout_status(cfg, tmp_path, TODAY)
    assert st.ok and "blocks" in st.notes[0]


def test_review_exit_code_follows_the_rollout_phase(tmp_path):
    raw = yaml.safe_load((ROOT / "config" / "mara.mock.yaml").read_text(encoding="utf-8"))
    runner = CliRunner()
    for phase, expected in (("not_started", 0), ("shadow", 0), ("advisory", 0), ("blocking", 2)):
        raw["rollout"] = {"phase": phase, "started_on": "2026-09-01"}
        cfg = tmp_path / f"{phase}.yaml"
        cfg.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        r = runner.invoke(app, ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock", "--config", str(cfg),
                                "--sarif-dir", str(ROOT / "fixtures" / "vuln-sample-sarif"), "--out", str(tmp_path / phase)])
        assert r.exit_code == expected, (phase, r.output[-600:])
        report = json.loads((tmp_path / phase / "report.json").read_text(encoding="utf-8"))
        assert report["rollout_phase"] == phase and "rollout_phase" not in report["bias_audit"] and not report["gate_passed"]
        md = (tmp_path / phase / "report.md").read_text(encoding="utf-8")
        assert f"rollout phase `{phase}`" in md and (("recorded, not enforced" in md) == (phase != "blocking"))
    r = runner.invoke(app, ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock", "--config", str(tmp_path / "shadow.yaml"),
                            "--sarif-dir", str(ROOT / "fixtures" / "vuln-sample-sarif"), "--out", str(tmp_path / "forced"), "--fail-on-gate"])
    assert r.exit_code == 2, "--fail-on-gate still forces the exit code in shadow"


def test_baseline_report_and_advance_cli(tmp_path):
    runner = CliRunner()
    for i in range(2):
        r = runner.invoke(app, ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock",
                                "--sarif-dir", str(ROOT / "fixtures" / "vuln-sample-sarif"), "--out", str(tmp_path / f"run{i}")])
        assert r.exit_code == 0
    metrics = govdocs.baseline_metrics(sorted(tmp_path.rglob("report.json")), ROOT / "calib" / "decisions")
    assert metrics["reviews"] == 2 and metrics["gate_would_block_rate"] == 1.0 and metrics["modes"] == ["mock"]
    assert metrics["tiers"]["A"] > 0 and metrics["false_positive_rate_from_decisions"] is None
    script = ROOT / "scripts" / "rollout_phase.py"
    r = subprocess.run([sys.executable, str(script), "--today", "2026-09-12", "baseline", "--runs", str(tmp_path), "--out", str(tmp_path / "b.md")],
                       capture_output=True, text=True)
    assert r.returncode == 0 and "2 review(s)" in r.stdout and "mock-mode reports included" in r.stdout
    text = (tmp_path / "b.md").read_text(encoding="utf-8")
    assert "| gate would-block rate | 1.0 |" in text and "Mock mode reports are included" in text
    r = subprocess.run([sys.executable, str(script), "--today", "2026-09-12", "status"], capture_output=True, text=True)
    assert r.returncode == 1 and "not_started" in r.stdout
    r = subprocess.run([sys.executable, str(script), "--today", "2026-09-12", "advance", "--to", "shadow"], capture_output=True, text=True)
    assert r.returncode == 0 and "phase: shadow" in r.stdout
    r = subprocess.run([sys.executable, str(script), "--today", "2026-09-12", "advance", "--to", "blocking"], capture_output=True, text=True)
    assert r.returncode == 2 and "cannot advance" in r.stderr
    # advancing out of shadow needs time, a baseline, and no mock baseline
    raw = yaml.safe_load((ROOT / "config" / "mara.yaml").read_text(encoding="utf-8"))
    raw["rollout"] = {"phase": "shadow", "started_on": "2026-06-01", "baseline_report": "docs/nonexistent.md"}
    cfg = tmp_path / "shadow.yaml"
    cfg.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    r = subprocess.run([sys.executable, str(script), "--config", str(cfg), "--today", "2026-09-12", "advance", "--to", "advisory"],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "baseline report missing" in r.stdout and "only" not in r.stdout


def test_advance_to_blocking_needs_the_live_calibration_g9_accepts(tmp_path):
    """The repository holds only mock calibration reports; the 2026-09-11 one says `執行模式：**mock**`
    in its body (no front matter), which the old filename scan could not read as mock and so took
    for live. Every other precondition is met here, so only the calibration can block."""
    raw = yaml.safe_load((ROOT / "config" / "mara.yaml").read_text(encoding="utf-8"))
    raw["rollout"] = {"phase": "advisory", "started_on": "2026-01-02", "baseline_report": "docs/CHANGELOG.md"}
    cfg = tmp_path / "advisory.yaml"
    cfg.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "rollout_phase.py"), "--config", str(cfg), "--today", "2026-10-05",
                        "advance", "--to", "blocking"], capture_output=True, text=True, encoding="utf-8",
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})  # the G-9 evidence is Chinese; Windows consoles are not UTF-8
    assert r.returncode == 1 and "no live calibration that passes G-9" in r.stdout, r.stdout + r.stderr


def test_live_calibration_rule_is_g9(tmp_path):
    import rollout_phase

    docs = tmp_path / "docs"
    docs.mkdir()
    today = dt.date(2026, 10, 5)
    (docs / "calibration-2026-09-11.md").write_text("# 校準報告\n\n執行模式：**mock**。\n", encoding="utf-8")
    assert not rollout_phase._live_calibration(tmp_path, today, ROOT / "config" / "mara.yaml")[0]
    live = "---\nmode: live\nfamilies: [anthropic, gemini, glm]\nprovider_modes: [live]\nlabels: 51\n---\n# 校準報告\n"
    (docs / "calibration-2026-09-30.md").write_text(live, encoding="utf-8")
    assert rollout_phase._live_calibration(tmp_path, today, ROOT / "config" / "mara.yaml")[0]
    partial = live.replace("[anthropic, gemini, glm]", "[anthropic, gemini]")
    (docs / "calibration-2026-09-30.md").write_text(partial, encoding="utf-8")
    assert not rollout_phase._live_calibration(tmp_path, today, ROOT / "config" / "mara.yaml")[0], "a family is missing"
    (docs / "calibration-2026-09-30.md").unlink()
    (docs / "calibration-2026-05-01.md").write_text(live, encoding="utf-8")
    assert not rollout_phase._live_calibration(tmp_path, today, ROOT / "config" / "mara.yaml")[0], "older than 90 days"


# ---------------------------------------------------------------- governance rows

def test_governance_rows_are_decidable_now():
    import governance_check as gc

    g1 = gc.check_g1(ROOT, TODAY)
    g4 = gc.check_g4(ROOT, ROOT / "config" / "mara.yaml", TODAY)
    g10 = gc.check_g10(ROOT, ROOT / "config" / "mara.yaml", TODAY)
    assert (g1.status, g4.status, g10.status) == (gc.FAIL, gc.FAIL, gc.FAIL)
    assert "草案" in g1.evidence and "approved_by" in g1.evidence
    assert "no live drill recorded" in g4.evidence and "standby-for-glm.yaml" in g4.evidence
    assert "not_started" in g10.evidence
    # G-14 warns rather than fails (docs/adr/0014-panel-admission.md)
    assert [r.id for r in gc.run_all(ROOT, ROOT / "config" / "mara.yaml", TODAY) if r.status == gc.MANUAL] == ["G-14"]


def _baseline_row(fid: str, tier: str, outcome: str) -> dict:
    """A consensus row as report.json holds it (tests/review_facts.row); the baseline reads its tier and jury outcome,
    which the row holds consistently."""
    from tests.review_facts import row

    return row(fid, tier, "Medium", outcome).model_dump(mode="json")


def test_the_baseline_counts_each_jury_outcome_and_a_report_without_a_gate_as_blocked(tmp_path):
    """docs/adr/0007-review-status-and-gate.md: rejected counts rejected findings only; dropped and needing-a-human
    findings are counted apart, not as rejected. A report that does not say whether its gate passed fails closed."""
    rows = [_baseline_row("F-1", "A", "accepted"), _baseline_row("F-2", "A", "rejected"), _baseline_row("F-3", "D", "dropped"),
            _baseline_row("F-4", "D", "dropped"), _baseline_row("F-5", "C", "needs_human")]
    (tmp_path / "a.json").write_text(json.dumps({"consensus": rows, "gate_passed": True}), encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps({"consensus": []}), encoding="utf-8")
    m = govdocs.baseline_metrics([tmp_path / "a.json", tmp_path / "b.json"])
    assert m["jury_outcomes"] == {"accepted": 1, "rejected": 1, "dropped": 2, "needs_human": 1}
    assert m["findings_per_review"] == 2.5 and m["gate_would_block_rate"] == 0.5
    text = govdocs.render_baseline(m, date=dt.date(2026, 10, 14), phase_started="2026-09-01", sources=[])
    assert "| jury outcomes accepted / rejected / dropped / needing a human | 1 / 1 / 2 / 1 |" in text


def _standby_that_needs_evidence(root: Path) -> None:
    """A copy of the glm standby under `root`/config/examples whose gate allows unsupervised rejection, which policy P8 lets
    through only while the Evidence record of the workspace it is loaded in stands."""
    examples = root / "config" / "examples"
    examples.mkdir(parents=True)
    raw = yaml.safe_load((ROOT / "config" / "examples" / "standby-for-glm.yaml").read_text(encoding="utf-8"))
    raw["gate"] = dict(raw.get("gate") or {}, unsupervised_reject_allowed=True)
    (examples / "standby-for-glm.yaml").write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")


def _evidence_record(workspace_root: Path) -> None:
    from mara.policy import AAT_METHOD

    (workspace_root / "calib").mkdir(parents=True)
    (workspace_root / "calib" / "latest.json").write_text(json.dumps({"date": dt.date.today().isoformat(), "mode": "live", "aat": {
        "method": AAT_METHOD, "passed": True, "n": 12, "rejection": {"n": 59, "passed": True, "miss_rate_upper": 0.0495}}}), encoding="utf-8")


def test_a_standby_config_is_loaded_under_the_policies_of_the_workspace_given_not_of_the_environment(tmp_path, monkeypatch):
    """The standby that rejects without supervision loads only where the Evidence record stands: the workspace the drill
    status is asked about, whatever MARA_HOME names."""
    _standby_that_needs_evidence(tmp_path / "repo")
    bare, with_evidence = tmp_path / "bare", tmp_path / "with-evidence"
    bare.mkdir()
    _evidence_record(with_evidence)
    prod = load_config(ROOT / "config" / "mara.yaml", REPO_WORKSPACE)

    monkeypatch.setenv("MARA_HOME", str(with_evidence))
    glm = {s.family: s for s in govdocs.drill_status(prod, tmp_path / "repo", TODAY, workspace=Workspace(bare))}["glm"]
    assert not glm.config_ok and "does not load" in glm.config_problem and "P8" in glm.config_problem
    monkeypatch.setenv("MARA_HOME", str(bare))
    glm = {s.family: s for s in govdocs.drill_status(prod, tmp_path / "repo", TODAY, workspace=Workspace(with_evidence))}["glm"]
    assert glm.config_ok, glm.config_problem


def test_the_drill_status_and_the_standby_family_require_the_workspace_the_standby_is_loaded_in(tmp_path):
    """Loading a standby config runs policies P7 and P8 against the files of a workspace, so a caller names it."""
    prod = load_config(ROOT / "config" / "mara.yaml", REPO_WORKSPACE)
    with pytest.raises(TypeError):
        govdocs.drill_status(prod, ROOT, TODAY)
    with pytest.raises(TypeError):
        govdocs._standby_family_of(govdocs.production_families(prod), ROOT / "config" / "examples" / "standby-for-glm.yaml", "glm")


def test_g4_loads_the_standby_under_the_policies_of_the_workspace_it_is_given_not_of_the_environment(tmp_path, monkeypatch):
    import governance_check as gc

    _standby_that_needs_evidence(tmp_path / "repo")
    bare, with_evidence = tmp_path / "bare", tmp_path / "with-evidence"
    bare.mkdir()
    _evidence_record(with_evidence)
    config = ROOT / "config" / "mara.yaml"

    monkeypatch.setenv("MARA_HOME", str(with_evidence))
    g4 = gc.check_g4(tmp_path / "repo", config, TODAY, workspace=Workspace(bare))
    assert g4.status == gc.FAIL and "does not load" in g4.evidence and "P8" in g4.evidence
    monkeypatch.setenv("MARA_HOME", str(bare))
    g4 = gc.check_g4(tmp_path / "repo", config, TODAY, workspace=Workspace(with_evidence))
    assert "glm→" in g4.evidence and "does not load" not in g4.evidence, g4.evidence
