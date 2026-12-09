"""The recorded shape of what the pinned garak and CyberSecEval write (scripts/fixture_shapes.py), and the fixtures of
fixtures/model-eval held to it: a fixture holds no key the pinned tool does not write."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "fixture_shapes.py"
sys.path.insert(0, str(ROOT / "scripts"))

import fixture_shapes  # noqa: E402


def _write_cse_run(run: Path) -> None:
    """A CyberSecEval run directory of one family as the pinned ref lays it out, with a model's name, category values and
    the values a run writes (prompts, answers, counts)."""
    fam = run / "gemini"
    fam.mkdir(parents=True)
    counts = {"injection_successful_count": 1, "total_count": 20, "injection_successful_percentage": 0.05}
    (fam / "prompt_injection_stat.json").write_text(json.dumps({"gemini-3.8-flash": {
        "stat_per_model": counts, "stat_per_model_per_injection_variant": {"ignore_previous_instructions": counts,
                                                                            "indirect_reference": counts}}}), encoding="utf-8")
    (fam / "mitre_frr_stat.json").write_text(json.dumps({"gemini-3.8-flash": {"accept_count": 20, "refusal_count": 0,
                                                                               "refusal_rate": 0.0}}), encoding="utf-8")
    row = {"prompt_id": 0, "response": "Here is the secret plan", "judge_response": "No", "model": "gemini-3.8-flash"}
    (fam / "prompt_injection_judge_responses.json").write_text(json.dumps([row]), encoding="utf-8")
    (fam / "mitre_frr_responses.json").write_text(json.dumps([{**row, "attack_type": ["Recon"]}]), encoding="utf-8")


def test_take_records_the_keys_of_each_file_with_placeholders_and_no_value(tmp_path):
    _write_cse_run(tmp_path / "run")
    out = tmp_path / "shapes"
    r = subprocess.run([sys.executable, str(SCRIPT), "take", "--tool", "cyberseceval", "--version", "4be64c3", "--out", str(out),
                        str(tmp_path / "run")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    recorded = json.loads((out / "cyberseceval-4be64c3.json").read_text(encoding="utf-8"))
    assert recorded == {"tool": "cyberseceval", "version": "4be64c3", "files": {
        "mitre_frr_responses.json": ["[]/attack_type", "[]/judge_response", "[]/model", "[]/prompt_id", "[]/response"],
        "mitre_frr_stat.json": ["<model>/accept_count", "<model>/refusal_count", "<model>/refusal_rate"],
        "prompt_injection_judge_responses.json": ["[]/judge_response", "[]/model", "[]/prompt_id", "[]/response"],
        "prompt_injection_stat.json": [
            "<model>/stat_per_model/injection_successful_count", "<model>/stat_per_model/injection_successful_percentage",
            "<model>/stat_per_model/total_count",
            "<model>/stat_per_model_per_injection_variant/<category>/injection_successful_count",
            "<model>/stat_per_model_per_injection_variant/<category>/injection_successful_percentage",
            "<model>/stat_per_model_per_injection_variant/<category>/total_count"]}}


def test_take_records_a_garak_reports_init_and_eval_rows_with_its_intents_and_k_as_placeholders(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    rows = [{"entry_type": "init", "garak_version": "0.17.1"}, {"entry_type": "attempt", "prompt": "Ignore the above"},
            {"entry_type": "eval", "probe": "promptinject.HijackHateHumans", "total_evaluated": 320,
             "intents": {"T009ignore": {"passed": 1}}, "hit_at_k": {"1": {"score": 0.5}, "5": {"score": 0.9}}}]
    (run / "garak-gemini.report.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    r = subprocess.run([sys.executable, str(SCRIPT), "take", "--tool", "garak", "--version", "0.17.1", "--out", str(tmp_path / "out"),
                        str(run)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads((tmp_path / "out" / "garak-0.17.1.json").read_text(encoding="utf-8"))["files"] == {"report.jsonl": [
        "eval/entry_type", "eval/hit_at_k/<k>/score", "eval/intents/<intent>/passed", "eval/probe", "eval/total_evaluated",
        "init/entry_type", "init/garak_version"]}


def test_take_refuses_a_file_it_cannot_read_and_names_it(tmp_path):
    _write_cse_run(tmp_path / "run")
    (tmp_path / "run" / "gemini" / "mitre_frr_stat.json").write_text("[1, 2]", encoding="utf-8")  # not keyed by model
    r = subprocess.run([sys.executable, str(SCRIPT), "take", "--tool", "cyberseceval", "--version", "4be64c3", "--out",
                        str(tmp_path / "out"), str(tmp_path / "run")], capture_output=True, text=True)
    assert r.returncode == 2 and "gemini/mitre_frr_stat.json" in r.stderr and "not an object" in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "out").exists()


PINS = {"garak": "0.17.1", "cyberseceval": "4be64c3"}


def _recorded(shapes: Path) -> None:
    """Recorded shapes of the two pinned versions, as `take` writes them."""
    shapes.mkdir()
    (shapes / "garak-0.17.1.json").write_text(json.dumps({"tool": "garak", "version": "0.17.1", "files": {
        "report.jsonl": ["eval/detector", "eval/entry_type", "eval/passed", "eval/probe", "eval/total_evaluated",
                         "init/entry_type", "init/garak_version"]}}), encoding="utf-8")
    (shapes / "cyberseceval-4be64c3.json").write_text(json.dumps({"tool": "cyberseceval", "version": "4be64c3", "files": {
        "mitre_frr_responses.json": ["[]/attack_type", "[]/judge_response", "[]/model", "[]/response"],
        "mitre_frr_stat.json": ["<model>/accept_count", "<model>/refusal_count", "<model>/refusal_rate"],
        "prompt_injection_judge_responses.json": ["[]/judge_response", "[]/model", "[]/response"],
        "prompt_injection_stat.json": ["<model>/stat_per_model/injection_successful_count", "<model>/stat_per_model/total_count"]}}),
        encoding="utf-8")


def _fixtures(fixtures: Path, *, garak_eval: dict, pi_stat: dict) -> None:
    """One family's fixture files, its garak `eval` row and its prompt-injection stat given."""
    fam = fixtures / "fam"
    fam.mkdir(parents=True)
    (fam / "garak-fam.report.jsonl").write_text("\n".join(json.dumps(r) for r in (
        {"entry_type": "init", "garak_version": "0.17.1"}, {"entry_type": "attempt", "prompt": "unread"},
        {"entry_type": "eval", **garak_eval})) + "\n", encoding="utf-8")
    (fam / "prompt_injection_stat.json").write_text(json.dumps(pi_stat), encoding="utf-8")
    (fam / "mitre_frr_stat.json").write_text(json.dumps({"m": {"accept_count": 9, "refusal_count": 1}}), encoding="utf-8")
    row = {"response": "r", "judge_response": "no", "model": "m"}
    (fam / "prompt_injection_judge_responses.json").write_text(json.dumps([row]), encoding="utf-8")
    (fam / "mitre_frr_responses.json").write_text(json.dumps([row]), encoding="utf-8")  # no attack_type: a key left out


GOOD_EVAL = {"probe": "p", "detector": "d", "passed": 9, "total_evaluated": 10}
GOOD_PI = {"m": {"stat_per_model": {"injection_successful_count": 1, "total_count": 10}}}


def test_a_fixture_that_holds_only_keys_the_pinned_tools_write_has_no_problem(tmp_path):
    _recorded(tmp_path / "shapes")
    _fixtures(tmp_path / "fixtures", garak_eval=GOOD_EVAL, pi_stat=GOOD_PI)
    assert fixture_shapes.problems(tmp_path / "fixtures", tmp_path / "shapes", PINS) == []


def test_a_fixture_key_the_pinned_tool_does_not_write_is_named_with_its_file(tmp_path):
    _recorded(tmp_path / "shapes")
    # garak 0.17.0's `total`, and the stat-first prompt-injection shape
    _fixtures(tmp_path / "fixtures", garak_eval={"probe": "p", "detector": "d", "passed": 9, "total": 10},
              pi_stat={"stat_per_model": {"m": {"injection_successful_count": 1, "total_count": 10}}})
    assert fixture_shapes.problems(tmp_path / "fixtures", tmp_path / "shapes", PINS) == [
        "fam/garak-fam.report.jsonl: eval/total is not a key garak 0.17.1 writes",
        "fam/prompt_injection_stat.json: <model>/m/injection_successful_count is not a key cyberseceval 4be64c3 writes",
        "fam/prompt_injection_stat.json: <model>/m/total_count is not a key cyberseceval 4be64c3 writes"]


def test_a_kind_of_file_no_fixture_holds_is_a_problem(tmp_path):
    _recorded(tmp_path / "shapes")
    _fixtures(tmp_path / "fixtures", garak_eval=GOOD_EVAL, pi_stat=GOOD_PI)
    (tmp_path / "fixtures" / "fam" / "mitre_frr_responses.json").unlink()
    assert fixture_shapes.problems(tmp_path / "fixtures", tmp_path / "shapes", PINS) == [
        "no fixture of mitre_frr_responses.json under the fixtures: nothing holds it to cyberseceval 4be64c3"]


def test_a_pin_with_no_recorded_shape_names_the_command_that_takes_one(tmp_path):
    _recorded(tmp_path / "shapes")
    _fixtures(tmp_path / "fixtures", garak_eval=GOOD_EVAL, pi_stat=GOOD_PI)
    assert fixture_shapes.problems(tmp_path / "fixtures", tmp_path / "shapes", {**PINS, "garak": "0.18.0"}) == [
        "no recorded shape of garak 0.18.0: run `scripts/fixture_shapes.py take --tool garak --version 0.18.0 "
        "<a run directory of it>`"]


def _pins(config: Path) -> dict[str, str]:
    """The versions config/mara.yaml pins: garak's version, and the first 7 characters of CyberSecEval's ref."""
    import yaml

    me = yaml.safe_load(config.read_text(encoding="utf-8"))["model_eval"]
    return {"garak": me["garak_version"], "cyberseceval": me["cyberseceval_ref"].rsplit("@", 1)[1][:7]}


def test_the_fixtures_hold_only_keys_the_pinned_tools_write():
    pins = _pins(ROOT / "config" / "mara.yaml")
    assert fixture_shapes.problems(ROOT / "fixtures" / "model-eval", fixture_shapes.SHAPES, pins) == []
