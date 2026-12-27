"""The calibration loop runs end to end on a labelled sample with label-driven mock families."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from mara.config import load_config  # noqa: E402
from mara.pipeline import Pipeline  # noqa: E402
from mara.workspace import Workspace  # noqa: E402
from tests.aat_records import (  # noqa: E402
    aat_decision,
    aat_finding,
    aat_posterior,
    aat_run,
    accepted_row,
    dropped_row,
    rejected_row,
    trained_register,
)


def test_label_driven_mock_and_calibrate(root, tmp_path):
    cfg = load_config(root / "config" / "mara.mock.yaml", Workspace(ROOT))
    sample = root / "calib" / "samples" / "s1-fastapi-inventory"
    out = tmp_path / "calib-out" / sample.name
    pipe = Pipeline(cfg, out_dir=out)
    report = pipe.run(sample, provider_mode="mock")
    labels = json.loads((sample / "labels.json").read_text())["labels"]
    assert report.findings, "label-driven mock produced no findings"
    assert all(f.finder_families for f in report.findings)
    assert report.bias_audit["reviewer_refusals[nemotron]"] == 1  # nemotron profile refuses error_handling
    fake = [f for f in report.findings if "mock false positive" in f.title]
    assert fake and not any(p.verified for p in fake[0].provenance)
    hit = sum(1 for lab in labels for f in report.findings
              if f.provenance[0].file == lab["file"] and abs(f.provenance[0].line - lab["line"]) <= 3 and f.cwe == lab["cwe"])
    assert hit >= len(labels) * 0.6
    (out / "report.json").write_text(report.model_dump_json(), encoding="utf-8")
    rep_md = tmp_path / "calibration.md"
    cp = subprocess.run(
        [sys.executable, str(root / "scripts" / "calibrate.py"), "--out-dir", str(tmp_path / "calib-out"),
         "--samples-dir", str(root / "calib" / "samples"), "--report", str(rep_md)],
        capture_output=True, text=True, cwd=root,
    )
    assert cp.returncode == 0, cp.stderr
    text = rep_md.read_text(encoding="utf-8")
    assert "anthropic" in text and "建議家族權重" in text
    assert "computed=" in cp.stdout and "suggested=" in cp.stdout
    # one sample gives every mock family fewer calls than the threshold's minimum: judged, reported, and the exit is still 0
    assert "### 2.2 面板准入門檻" in text and "樣本不足" in text
    import calibrate

    # a review this MARA makes counts its reviewer items, so calibration measures the unverified-quote rate on it
    measured = calibrate.admission_measurements([(sample.name, json.loads(report.model_dump_json()), labels)], ["anthropic"])
    assert measured["anthropic"]["unverified_quote"].sample, measured


def _calibration_run_mock(tmp_path: Path, home: Path) -> subprocess.CompletedProcess:
    """scripts/calibration_run.py --mode mock as a subprocess on the samples under tmp_path/samples, its reviews under
    tmp_path/out, its report at tmp_path/r.md and MARA_HOME at `home`; the tool directory is the one the tests' MARA_TOOLS_DIR
    names (tests/conftest.py's isolate_mara_tools_dir), which the subprocess inherits."""
    import os

    env = {**os.environ, "MARA_HOME": str(home), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "calibration_run.py"), "--mode", "mock", "--samples-dir", str(tmp_path / "samples"),
                           "--out-dir", str(tmp_path / "out"), "--report", str(tmp_path / "r.md")],
                          capture_output=True, text=True, encoding="utf-8", env=env, cwd=ROOT)


def test_calibration_run_never_takes_an_exit_2_without_a_report_for_a_review(tmp_path):
    """Exit 2 is a blocked gate (a completed review) but also any typer usage error; the loop took both as
    success and calibrated on whatever report.json an earlier run had left in calib-out."""
    import shutil

    sample = tmp_path / "samples" / "s1"
    shutil.copytree(ROOT / "calib" / "samples" / "s1-fastapi-inventory", sample)
    stale = tmp_path / "out" / "s1" / "report.json"
    stale.parent.mkdir(parents=True)
    stale.write_text('{"stale": true}', encoding="utf-8")
    # MARA_HOME inside the sample: `mara review` refuses it with a usage error (exit 2) and writes no report
    r = _calibration_run_mock(tmp_path, sample / "home")
    assert r.returncode == 1 and "review of s1 failed (exit 2, no report written)" in r.stderr, r.stdout + r.stderr
    assert not stale.exists() and not (tmp_path / "r.md").exists()


def test_calibration_run_in_mock_mode_reaches_calibrate_and_writes_its_report(tmp_path):
    """The runner's steps after the reviews, run for real: the locked tools on each sample, each reported and skipped
    since the tool directory the tests name is empty, then calibrate.py, which writes the report."""
    import shutil

    shutil.copytree(ROOT / "calib" / "samples" / "s1-fastapi-inventory", tmp_path / "samples" / "s1")
    (tmp_path / "home").mkdir()
    r = _calibration_run_mock(tmp_path, tmp_path / "home")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "r.md").is_file() and "mode: mock" in (tmp_path / "r.md").read_text(encoding="utf-8")

# ------------------------------------------------------------------ the answer key never reaches a model

def test_calibration_answer_key_is_excluded_from_the_bundle(root, tmp_path):
    from mara.context.repo_map import build_context
    from tests.tracked import tracked_files

    samples = sorted({f.split("/")[2] for f in tracked_files(root) if f.startswith("calib/samples/") and f.count("/") >= 3})
    assert samples
    for sample in (root / "calib" / "samples" / name for name in samples):
        ctx = build_context(sample)
        assert "labels.json" not in ctx.content, sample.name
        assert ctx.excluded["labels.json"] == "calibration_answer_key" and ctx.complete, sample.name
        assert "labels.json" not in ctx.bundle()
    # recognised by content: an unrelated labels.json (e.g. a GitHub label set) is still reviewed
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "labels.json").write_text(json.dumps([{"name": "bug", "color": "d73a4a"}]), encoding="utf-8")
    assert "labels.json" in build_context(tmp_path).content
    (tmp_path / "labels.json").write_text(json.dumps({"labels": [{"name": "bug"}]}), encoding="utf-8")
    assert "labels.json" in build_context(tmp_path).content


def test_live_calibration_refuses_runs_that_bundled_the_answer_key(tmp_path, monkeypatch):
    import calibrate

    run = {"provider_mode": "live", "provider_manifest": [{"type": "anthropic", "family": "anthropic", "model": "claude-opus-5"}],
           "config_hash": "hash", "revision": "rev", "coverage": {"included": ["main.py", "labels.json"]}}
    monkeypatch.setattr(sys, "argv", ["calibrate", "--mode", "live", "--out-dir", str(tmp_path)])
    monkeypatch.setattr(calibrate, "load_runs", lambda *_, **__: [("s1", run, [])])
    import pytest
    with pytest.raises(SystemExit, match="answer key labels.json was in the reviewed bundle of \\['s1'\\]"):
        calibrate.main()


def test_runs_without_their_own_labels_are_skipped_not_scored_against_nothing(tmp_path, capsys):
    import calibrate

    (tmp_path / "out" / "unlabelled-corpus").mkdir(parents=True)
    (tmp_path / "out" / "unlabelled-corpus" / "report.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
    (tmp_path / "samples").mkdir()
    from mara.workspace import Workspace

    training = calibrate.training_requirement(Workspace(tmp_path))
    assert calibrate.load_runs(tmp_path / "out", tmp_path / "samples", tmp_path / "none", training) == []
    assert "unlabelled-corpus: SKIPPED" in capsys.readouterr().err


# ------------------------------------------------------------------ per-role refusals, refutation and weight discounts (#30/#38)

def test_audit_rates_reports_per_role_refusals_and_invalid_output():
    import calibrate

    rep = {"bias_audit": {
        "exchange_version": 8,
        "reviewer_calls[anthropic]": 10, "reviewer_refusals[anthropic]": 2, "invalid_findings_dropped[anthropic]": 3,
        "reviewer_items[anthropic]": 15,
        "skeptic_calls[anthropic]": 5, "skeptic_refusals[anthropic]": 1, "skeptic_invalid_items[anthropic]": 1,
        "skeptic_items[anthropic]": 10, "skeptic_refuted[anthropic]": 2, "skeptic_unverified_controls[anthropic]": 1,
        "redteam_calls[anthropic]": 4, "redteam_refusals[anthropic]": 1, "redteam_invalid_items[anthropic]": 1,
        "redteam_items[anthropic]": 8,
        "judge_calls[anthropic]": 8, "judge_refusals[anthropic]": 2, "judge_invalid_items[anthropic]": 1, "judge_items[anthropic]": 20,
    }}
    r = calibrate.audit_rates([("s", rep, [])], ["anthropic"])["anthropic"]
    # refusals over calls, invalid output over the items handled (the judge's twice its forward-pass items)
    assert r["refusal_rate"] == 0.2 and r["invalid_rate"] == 0.2
    assert r["skeptic_refusal_rate"] == 0.2 and r["skeptic_invalid_rate"] == 0.1 and r["skeptic_refuted"] == 2
    assert r["redteam_refusal_rate"] == 0.25 and r["redteam_invalid_rate"] == 0.125
    assert r["judge_refusal_rate"] == 0.25 and r["judge_invalid_rate"] == 0.025
    assert r["skeptic_unverified_controls"] == 1


_ADMISSION_AUDIT = {
    "reviewer_calls[glm]": 30, "reviewer_refusals[glm]": 1, "reviewer_items[glm]": 40, "findings_with_unverified_quotes[glm]": 14,
    "skeptic_calls[glm]": 25, "skeptic_refusals[glm]": 2, "redteam_calls[glm]": 21, "redteam_refusals[glm]": 0,
    "judge_calls[glm]": 22, "judge_refusals[glm]": 3,
}


def test_admission_measurements_are_each_role_s_refusals_and_the_reviewer_s_unverified_quotes_over_its_items():
    """docs/adr/0014-panel-admission.md: summed over the runs, per family."""
    import calibrate

    from mara.panel_admission import Measurement

    rep = {"bias_audit": {**_ADMISSION_AUDIT, "exchange_version": 8}}
    m = calibrate.admission_measurements([("s1", rep, []), ("s2", rep, [])], ["glm"])
    assert m == {"glm": {"reviewer_refusal": Measurement(2, 60), "skeptic_refusal": Measurement(4, 50),
                         "redteam_refusal": Measurement(0, 42), "judge_refusal": Measurement(6, 44),
                         "unverified_quote": Measurement(28, 80)}}


def test_a_review_made_before_reviewer_items_existed_measures_no_unverified_quote_rate():
    """Exchange version 7 counted no reviewer items: a family with none and a report without the counter look alike."""
    import calibrate

    from mara.panel_admission import Measurement

    rep = {"bias_audit": {**_ADMISSION_AUDIT, "exchange_version": 7}}
    m = calibrate.admission_measurements([("s1", rep, [])], ["glm"])["glm"]
    assert m["unverified_quote"] == Measurement(14, None)
    assert m["judge_refusal"] == Measurement(3, 22)


def test_the_report_gives_the_admission_verdicts_and_its_front_matter_the_measurements(tmp_path):
    import calibrate

    from mara import panel_admission
    from mara.evidence import read_front_matter
    from mara.panel_admission import Measurement

    measured = {"glm": {"reviewer_refusal": Measurement(1, 30), "skeptic_refusal": Measurement(2, 25),
                        "redteam_refusal": Measurement(0, 21), "judge_refusal": Measurement(3, 22),
                        "unverified_quote": Measurement(14, 40)},
                "gemini": {"reviewer_refusal": Measurement(0, 30), "skeptic_refusal": Measurement(0, 25),
                           "redteam_refusal": Measurement(0, 21), "judge_refusal": Measurement(3, 19),
                           "unverified_quote": Measurement(1, None)}}
    text = calibrate.render(runs=[], stats={}, families=[], rates={}, pair={}, pool=calibrate.alpha_pool([]), rel={}, n_items=0, weights={},
                            mode="live", date="2026-12-14", admission=measured)
    (tmp_path / "r.md").write_text(text, encoding="utf-8")
    meta, _ = read_front_matter(tmp_path / "r.md")
    assert panel_admission.from_record(meta["admission"]) == measured
    section = text.split("### 2.2 ", 1)[1].split("\n## ", 1)[0]
    table = [[c.strip() for c in ln.strip("|").split("|")] for ln in section.splitlines() if ln.startswith("|") and "---" not in ln]
    head, cells = table[0], {row[0]: dict(zip(table[0], row, strict=True)) for row in table[1:]}
    assert head == ["家族", "reviewer 拒答率", "skeptic 拒答率", "redteam 拒答率", "judge 拒答率", "未驗證引用率"]
    assert sorted(cells) == ["gemini", "glm"]
    assert cells["glm"]["judge 拒答率"] == "3/22（0.14）超標" and cells["glm"]["未驗證引用率"] == "14/40（0.35）超標"
    assert cells["glm"]["reviewer 拒答率"] == "1/30（0.03）通過"
    assert cells["gemini"]["judge 拒答率"] == "3/19 樣本不足" and cells["gemini"]["未驗證引用率"] == "未量測"


@pytest.mark.parametrize("refusals,verdict", [(1, "通過"), (9, "超標")], ids=["pass", "breach"])
def test_calibration_exits_0_whether_a_family_passes_the_admission_threshold_or_breaks_it(tmp_path, monkeypatch, refusals, verdict):
    """docs/adr/0014-panel-admission.md: the threshold warns, and the exit status does not change."""
    import calibrate

    run = {"provider_mode": "mock", "findings": [], "votes": [], "consensus": [],
           "bias_audit": {"exchange_version": 8, "reviewer_calls[gemini]": 30, "reviewer_refusals[gemini]": refusals}}
    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    (tmp_path / "calib").mkdir()
    monkeypatch.setattr(calibrate, "load_runs", lambda *_, **__: [("s1", run, [])])
    monkeypatch.setattr(sys, "argv", ["calibrate", "--out-dir", str(tmp_path), "--report", str(tmp_path / "r.md"), "--date", "2026-12-14"])
    assert calibrate.main() == 0
    assert f"/30（{refusals / 30:.2f}）{verdict}" in (tmp_path / "r.md").read_text(encoding="utf-8")


def test_a_context_canary_echo_does_not_reach_the_reviewer_canary_rate():
    """The context agent's echoes used to be written into the reviewers' canary_echoes, so calibration charged a
    context echo to that family's reviewers (docs/adr/0008-reply-accounting.md)."""
    import calibrate

    from mara.audit import Audit
    from tests.reply_records import extraction

    a = Audit()
    a.record(extraction("context", "anthropic", canary_echoes=1))
    a.record(extraction("reviewer", "anthropic"))
    r = calibrate.audit_rates([("s", {"bias_audit": dict(a)}, [])], ["anthropic"])["anthropic"]
    assert r["calls"] == 1 and r["canary_rate"] == 0
    assert a["context_canary_echoes[anthropic]"] == 1 and "context_canary_echoes" in a.incomplete_reasons()


def test_the_families_measured_are_the_ones_that_reviewed():
    """Calibration reads the per-family counters through mara.audit.by_family: a family that only ran the context agent
    or judged, or a pair of families, is not a reviewer that missed every label."""
    import calibrate

    rep = {"findings": [], "bias_audit": {"reviewer_calls[anthropic]": 3, "reviewer_calls[glm]": 0, "context_calls[gemini]": 1,
                                          "judge_calls[deepseek]": 2, "judge_agreement[anthropic~deepseek]": 0.5}}
    stats, families = calibrate.family_metrics([("s", rep, [{"file": "a.py", "line": 1, "cwe": "CWE-89"}])])
    assert families == ["anthropic"] and set(stats) == {"anthropic"}


def test_family_metrics_pairs_overlapping_labels_independently_of_order():
    import calibrate

    labels = [{"file": "a.py", "line": n, "cwe": "CWE-89"} for n in (12, 10)]
    findings = [{"provenance": [{"file": "a.py", "line": n}], "cwe": "CWE-89", "finder_families": ["anthropic"]}
                for n in (10, 14)]
    for ordered_labels in (labels, labels[::-1]):
        for ordered_findings in (findings, findings[::-1]):
            rep = {"findings": ordered_findings, "bias_audit": {}}
            stats, _ = calibrate.family_metrics([("s", rep, ordered_labels)])
            assert stats["anthropic"]["CWE-89"] == {"tp": 2, "fp": 0, "fn": 0}


def test_family_metrics_counts_duplicates_and_unmatched_findings_per_family():
    import calibrate

    labels = [{"file": "a.py", "line": 10, "cwe": "CWE-89"}, {"file": "a.py", "line": 30, "cwe": "CWE-79"}]
    findings = [
        {"provenance": [{"file": "a.py", "line": 10}], "cwe": "CWE-89", "finder_families": ["anthropic", "glm"]},
        {"provenance": [{"file": "a.py", "line": 11}], "cwe": "CWE-89", "finder_families": ["anthropic"]},
        {"provenance": [{"file": "other.py", "line": 10}], "cwe": "CWE-89", "finder_families": ["anthropic"]},
    ]
    rep = {"findings": findings, "bias_audit": {}}
    stats, _ = calibrate.family_metrics([("s", rep, labels)])
    assert stats["anthropic"]["CWE-89"] == {"tp": 1, "fp": 1, "fn": 0}
    assert stats["glm"]["CWE-89"] == {"tp": 1, "fp": 0, "fn": 0}
    assert stats["anthropic"]["CWE-79"] == stats["glm"]["CWE-79"] == {"tp": 0, "fp": 0, "fn": 1}


def test_refutation_rates_are_per_finder_family():
    import calibrate

    rep = {"findings": [
        {"id": "F-1", "finder_families": ["anthropic"]},
        {"id": "F-2", "finder_families": ["anthropic", "deepseek"]},
        {"id": "F-3", "finder_families": ["deepseek"]},
    ], "skeptic": [{"finding_id": "F-1", "verdict": "refuted"}, {"finding_id": "F-3", "verdict": "refuted"}]}
    rates = calibrate.refutation_rates([("s", rep, [])], ["anthropic", "deepseek"])
    assert rates["anthropic"] == 0.5 and rates["deepseek"] == 0.5


def test_suggested_weights_discount_refutations_and_invalid_output():
    import calibrate

    stats = {f: {"CWE-79": {"tp": 9, "fp": 1, "fn": 1}} for f in ("a", "b", "c")}
    rel = {f: 0.9 for f in ("a", "b", "c")}
    base = calibrate.suggest_weights(stats, rel, ["a", "b", "c"])
    disc = calibrate.suggest_weights(stats, rel, ["a", "b", "c"],
                                     refuted_rates={"a": 0.5}, rates={"b": {"invalid_rate": 0.2}})
    assert disc["a"]["weight"] == round(base["a"]["weight"] * 0.5, 2)  # over-reporting family
    assert disc["b"]["weight"] == round(base["b"]["weight"] * 0.8, 2) and disc["b"]["invalid_discounted"]
    assert disc["c"]["weight"] == base["c"]["weight"]  # no discount without cause
    assert disc["a"]["skeptic_refuted_rate"] == 0.5 and disc["b"]["invalid_output_rate"] == 0.2



def test_a_suggested_weight_is_never_one_policy_p4_refuses_for_a_judge():
    """docs/adr/0012-gate-bounds.md: P4 refuses a judge weighing less than mara.policy.MIN_JUDGE_WEIGHT, so a family
    whose labels it all missed, whose findings the skeptic refuted and whose output was unusable is suggested that
    weight, not a lower one a config could not load."""
    import calibrate

    from mara.policy import MIN_JUDGE_WEIGHT

    stats = {"a": {"CWE-79": {"tp": 0, "fp": 9, "fn": 9}}}
    worst = calibrate.suggest_weights(stats, {"a": 0.0}, ["a"], refuted_rates={"a": 0.9},
                                      rates={"a": {"invalid_rate": 0.5}})
    assert worst["a"]["weight"] == MIN_JUDGE_WEIGHT


# ------------------------------------------------------------------ assessment #60: Alternative Annotator Test

def test_aat_agreement_is_tested_against_chance_and_needs_ten_items():
    import calibrate

    findings = [aat_finding(i) for i in range(1, 13)]
    decisions = [aat_decision("app.py", i * 10, "CWE-79", "true_positive" if i % 2 else "false_positive") for i in range(1, 12)]
    post = dict([aat_posterior("s9", f"F-{i}", 0 if i % 2 else 1) for i in range(1, 11)])
    post[aat_posterior("s9", "F-11", 2)[0]] = aat_posterior("s9", "F-11", 2)[1]   # pipeline abstains: excluded, not tested
    post[aat_posterior("s9", "F-12", 1)[0]] = aat_posterior("s9", "F-12", 1)[1]   # no human decision: not tested
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], decisions, post, trained_register())
    assert aat["n"] == 10 and aat["agreement"] == 1.0 and aat["chance_agreement"] == 0.5 and aat["kappa"] == 1.0
    assert aat["p_value"] == 0.001 and aat["agreement_passed"] and aat["excluded"] == 1  # one-sided: 0.5 ** 10
    # agreement alone is not enough: none of these was a rejection the pipeline would make unsupervised
    assert aat["rejection"]["n"] == 0 and not aat["passed"] and "不採納安全性未達" in aat["why"]
    weak = calibrate.alternative_annotator_test([aat_run("s9", findings[:2])], decisions[:2],
                                                {aat_posterior("s9", "F-1", 0)[0]: aat_posterior("s9", "F-1", 0)[1],
                                                 aat_posterior("s9", "F-2", 1)[0]: aat_posterior("s9", "F-2", 1)[1]}, trained_register())
    assert weak["n"] == 2 and weak["agreement"] == 1.0 and not weak["agreement_passed"]  # significant needs n >= 10


def test_aat_constant_labeller_agrees_only_at_chance_and_fails():
    """Humans confirm 18 of 20 queued findings as false positives. A pipeline that calls everything a
    false positive agrees 90% of the time, which the old fixed-0.5 baseline read as p = 0.0004."""
    import calibrate

    findings = [aat_finding(i) for i in range(1, 21)]
    decisions = [aat_decision("app.py", i * 10, "CWE-79", "true_positive" if i <= 2 else "false_positive") for i in range(1, 21)]
    post = dict(aat_posterior("s9", f"F-{i}", 1) for i in range(1, 21))
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], decisions, post, trained_register())
    assert aat["n"] == 20 and aat["agreement"] == 0.9 and aat["chance_agreement"] == 0.9 and aat["kappa"] == 0.0
    assert aat["p_value"] > 0.5 and not aat["agreement_passed"] and not aat["passed"]


def test_aat_rejection_safety_bounds_the_miss_rate_of_unsupervised_rejections():
    import calibrate

    def run(n_rejected, misses=0):
        rej = range(1, n_rejected + 1)
        acc = range(100, 120)
        findings = [aat_finding(i) for i in [*rej, *acc]]
        decisions = ([aat_decision("app.py", i * 10, "CWE-79", "true_positive" if i <= misses else "false_positive") for i in rej]
                     + [aat_decision("app.py", i * 10, "CWE-79", "true_positive") for i in acc])
        post = dict([aat_posterior("s9", f"F-{i}", 1) for i in rej] + [aat_posterior("s9", f"F-{i}", 0) for i in acc])
        consensus = [rejected_row(i) for i in rej] + [accepted_row(i) for i in acc]
        return calibrate.alternative_annotator_test([aat_run("s9", findings, consensus)], decisions, post, trained_register())

    ok = run(59)  # zero misses in 59: the 95% upper bound 1 - 0.05 ** (1/59) = 0.0495 <= 0.05
    from mara.policy import AAT_METHOD
    assert ok["passed"] and ok["method"] == AAT_METHOD and ok["agreement_passed"]
    assert ok["rejection"] == {"n": 59, "misses": 0, "miss_rate_upper": 0.0495, "max_miss_rate": 0.05, "confidence": 0.95, "passed": True}
    short = run(58)  # one decided rejection short: 0.0503 > 0.05
    assert short["agreement_passed"] and not short["rejection"]["passed"] and not short["passed"]
    missed = run(59, misses=1)  # one real vulnerability among the would-be rejections
    assert missed["rejection"]["misses"] == 1 and missed["rejection"]["miss_rate_upper"] > 0.05 and not missed["passed"]
    assert abs(calibrate.clopper_pearson_upper(0, 59) - (1 - 0.05 ** (1 / 59))) < 1e-9
    assert abs(calibrate.clopper_pearson_upper(1, 59) - 0.07790) < 1e-4  # P(X <= 1 | 59, p) = 0.05 at p = 0.0779


def test_aat_rejection_safety_counts_rejected_findings_not_dropped_ones():
    """docs/adr/0005-jury-outcome.md: the rejections P8 unlocks are the jury's own; a dropped finding (tier D) is out
    on the evidence, so a human confirming one is not a miss of unsupervised rejection."""
    import calibrate

    findings = [aat_finding(1), aat_finding(2)]
    decisions = [aat_decision("app.py", 10, "CWE-79", "true_positive"), aat_decision("app.py", 20, "CWE-79", "true_positive")]
    post = dict([aat_posterior("s9", "F-1", 1), aat_posterior("s9", "F-2", 1)])
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings, [rejected_row(1), dropped_row(2)])], decisions, post, trained_register())
    assert (aat["rejection"]["n"], aat["rejection"]["misses"]) == (1, 1)


def test_aat_stops_on_a_consensus_row_that_does_not_validate():
    """Fail closed: a row that is not a ConsensusResult (hand-edited, truncated) is never guessed into the rejection count."""
    import calibrate
    import pytest

    broken = {k: v for k, v in rejected_row(1).items() if k != "tier"}
    with pytest.raises(ValueError):
        calibrate.alternative_annotator_test([aat_run("s9", [aat_finding(1)], [broken])], [aat_decision("app.py", 10, "CWE-79", "true_positive")],
                                             dict([aat_posterior("s9", "F-1", 1)]), trained_register())


def test_aat_stops_on_an_invalid_consensus_row_even_where_no_decision_is_bound():
    """Every row is validated before anything is counted, not only the rows a decision happens to bind to."""
    import calibrate
    import pytest

    broken = {k: v for k, v in rejected_row(2).items() if k != "tier"}
    with pytest.raises(ValueError):
        calibrate.alternative_annotator_test([aat_run("s9", [aat_finding(1), aat_finding(2)], [rejected_row(1), broken])],
                                             [aat_decision("app.py", 10, "CWE-79", "true_positive")], dict([aat_posterior("s9", "F-1", 1)]),
                                             trained_register())


def test_aat_binds_one_decision_to_one_finding_by_key():
    import calibrate

    # the old +-3-line match let the line-10 decision count for the line-12 finding as well
    findings = [{"id": "F-1", "dimension": "xss", "cwe": "CWE-79", "provenance": [{"file": "app.py", "line": 10, "verified": True}]},
                {"id": "F-2", "dimension": "xss", "cwe": "CWE-79", "provenance": [{"file": "app.py", "line": 12, "verified": True}]}]
    post = dict([aat_posterior("s9", "F-1", 0), aat_posterior("s9", "F-2", 0)])
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], [aat_decision("app.py", 10, "CWE-79", "true_positive")], post,
                                               trained_register())
    assert aat["n"] == 1
    contradictory = [aat_decision("app.py", 10, "CWE-79", "true_positive"), aat_decision("app.py", 10, "CWE-79", "false_positive")]
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], contradictory, post, trained_register())
    assert aat["n"] == 0 and aat["excluded"] == 1


def test_aat_ignores_untrained_adjudicators():
    import calibrate

    findings = [{"id": "F-1", "dimension": "xss", "cwe": "CWE-79", "provenance": [{"file": "app.py", "line": 26, "verified": True}]}]
    untrained = aat_decision("app.py", 26, "CWE-79", "true_positive", trained=False)
    post = {aat_posterior("s9", "F-1", 1)[0]: aat_posterior("s9", "F-1", 1)[1]}
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], [untrained], post, trained_register())
    assert aat["n"] == 0 and not aat["passed"] and aat["why"]  # G-13: the decision is not bound at all
    from mara.decisions import TrainingRequirement

    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], [untrained], post, TrainingRequirement(required=False))
    assert aat["n"] == 1 and aat["agreement"] == 0.0 and not aat["passed"]


def test_aat_disagreement_fails_and_empty_decisions_report_why():
    import calibrate

    findings = [{"id": "F-1", "dimension": "xss", "cwe": "CWE-79", "provenance": [{"file": "app.py", "line": 26, "verified": True}]}]
    decisions = [aat_decision("app.py", 26, "CWE-79", "true_positive")]
    post = {aat_posterior("s9", "F-1", 1)[0]: aat_posterior("s9", "F-1", 1)[1]}  # pipeline says false_positive, human said tp
    aat = calibrate.alternative_annotator_test([aat_run("s9", findings)], decisions, post, trained_register())
    assert aat["n"] == 1 and aat["agreement"] == 0.0 and not aat["passed"]
    empty = calibrate.alternative_annotator_test([aat_run("s9", findings)], [], post, trained_register())
    assert empty["n"] == 0 and not empty["passed"] and empty["why"]


# ------------------------------------------------------------------ assessment #49: alpha history

def test_history_is_live_only_deduplicated_and_comparable(tmp_path):
    import calibrate

    path = tmp_path / "calib" / "history.json"
    calibrate.append_history(path, "2026-10-01", "mock", 0.5, {"anthropic-deepseek": 0.9})
    assert not path.exists()  # mock numbers never enter the time series
    calibrate.append_history(path, "2026-10-01", "live", 0.5, {"anthropic-deepseek": 0.9})
    calibrate.append_history(path, "2026-10-01", "live", 0.6, {"anthropic-deepseek": 0.8})  # same date+mode: replace
    calibrate.append_history(path, "2026-10-02", "live", 0.45, {"anthropic-deepseek": 0.75})
    hist = calibrate.load_history(path)
    assert [h["global_alpha"] for h in hist] == [0.6, 0.45]
    assert hist[0]["judge_agreement"] == {"anthropic-deepseek": 0.8}
    assert calibrate.load_history(tmp_path / "missing.json") == []


# ------------------------------------------------------------------ assessment #10: tools as a second reference label set

_SEMGREP_SARIF = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "semgrep", "rules": [{"id": "python.django_sql", "properties": {"tags": ["CWE-89: sql"]}}]}},
              "results": [
                  {"ruleId": "python.django_sql", "level": "error", "message": {"text": "sql"},
                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 33}}}]},
                  {"ruleId": "python.django_sql", "level": "error", "message": {"text": "sql elsewhere"},
                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 100}}}]},
                  {"ruleId": "python.django_sql", "message": {"text": "suppressed"},
                   "suppressions": [{"status": "accepted"}],
                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 5}}}]}]}],
}


def test_load_tool_labels_reads_calib_out_tools(tmp_path):
    import calibrate

    tools_dir = tmp_path / "s1" / "tools"
    tools_dir.mkdir(parents=True)
    (tools_dir / "semgrep.sarif").write_text(json.dumps(_SEMGREP_SARIF), encoding="utf-8")
    labels = calibrate.load_tool_labels(tmp_path)
    assert set(labels) == {"s1"} and set(labels["s1"]) == {"semgrep"}
    rs = labels["s1"]["semgrep"]
    assert len(rs) == 2 and rs[0].line == 33 and rs[0].cwe == "CWE-89" and rs[0].tool == "semgrep"  # suppression skipped
    assert calibrate.load_tool_labels(tmp_path / "nope") == {}


def test_tool_recall_matches_by_location_within_three_lines():
    import calibrate

    runs = [("s1", {"findings": [{"provenance": [{"file": "./app.py", "line": 30}], "finder_families": ["anthropic"]},
                                 {"provenance": [{"file": "app.py", "line": 60}], "finder_families": ["deepseek"]}]}, [])]
    tool_labels = {"s1": {"semgrep": []}}
    from mara.tools.sarif import ToolResult

    hits = [ToolResult(tool="semgrep", rule_id="r", level="error", message="m", file="app.py", line=33),
            ToolResult(tool="semgrep", rule_id="r", level="error", message="m", file="app.py", line=100)]
    tool_labels["s1"]["semgrep"] = hits
    rows = calibrate.tool_recall(runs, tool_labels)
    assert rows["anthropic"]["semgrep"] == {"found": 1, "total": 2}   # line 33 is within 3 of 30; 100 is not
    assert rows["deepseek"]["semgrep"] == {"found": 0, "total": 2}
    assert calibrate.tool_recall(runs, {}) == {"anthropic": {}, "deepseek": {}}  # no tool labels: nothing to report



def _aat_method_and_result_with_no_decision():
    """Section 7 of the calibration report as `render` writes it for a run with no human decision to compare, cut at its
    result line: (the method, the result)."""
    import calibrate

    text = calibrate.render(runs=[], stats={}, families=[], rates={}, pair={}, pool=calibrate.alpha_pool([]), rel={}, n_items=0, weights={},
                            mode="mock", date="2026-11-29", aat=None)
    method, result = text.split("## 7.", 1)[1].split("## 8.", 1)[0].split("本次結果", 1)
    return method, "本次結果" + result


def test_the_reports_aat_method_says_rejected_and_dropped_findings_go_to_the_human_queue():
    """Until the Alternative Annotator Test passes, P8 queues every rejected or dropped finding no human has ruled on for
    its rejection review (docs/adr/0005-jury-outcome.md, the amendment "rejection review covers dropped findings too"),
    as P8's reason says; the report's method says so."""
    method, _ = _aat_method_and_result_with_no_decision()
    assert "剔除" in method, method[-200:]
    assert "非 D 級的「不採納」一律" not in method, method[-200:]


def test_the_reports_aat_result_with_no_decision_points_at_adr_0005_and_samples_nothing():
    """With no decision to compare, the result line says the test cannot pass on the shipped panel, pointing at
    docs/adr/0005-jury-outcome.md for why, and that the rejection review of the method goes on: none is sampled."""
    _, result = _aat_method_and_result_with_no_decision()
    assert "docs/adr/0005-jury-outcome.md" in result, result
    assert "抽查" not in result, result


def test_live_calibration_refuses_runs_whose_review_holds_failed_calls_and_mock_does_not(tmp_path, monkeypatch, capsys):
    """A failed call is no model's answer (docs/adr/0001-reply-outcome-accounting.md): a live calibration from such a
    review would take an outage for the panel. A mock run is not held to it."""
    import calibrate
    import pytest

    run = {"provider_mode": "live", "provider_manifest": [{"type": "openai_compatible", "family": "glm", "model": "glm",
                                                           "error_codes": {"provider_connection_failed": 2}}],
           "config_hash": "hash", "revision": "rev", "coverage": {"included": ["main.py"]},
           "bias_audit": {"reviewer_calls[glm]": 1, "judge_errors": 2, "judge_errors[glm]": 2}, "findings": [], "votes": [],
           "consensus": []}
    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    (tmp_path / "calib").mkdir()
    monkeypatch.setattr(calibrate, "load_runs", lambda *_, **__: [("s1", run, []), ("s2", {**run, "bias_audit": {}}, [])])
    monkeypatch.setattr(sys, "argv", ["calibrate", "--mode", "live", "--out-dir", str(tmp_path), "--report", str(tmp_path / "r.md")])
    with pytest.raises(SystemExit, match=r"(?s)--mode live refused: .*s1: judge × glm: 2 failed call\(s\); provider codes of glm: "
                                         r"provider_connection_failed ×2") as refused:
        calibrate.main()
    assert "s2" not in str(refused.value)
    monkeypatch.setattr(sys, "argv", ["calibrate", "--mode", "mock", "--out-dir", str(tmp_path), "--report", str(tmp_path / "r.md")])
    assert calibrate.main() == 0


def _live_run(**over) -> dict:
    """A live review's report.json as calibrate.py reads it: GLM's reviewer called once, no failed call."""
    return {"provider_mode": "live", "provider_manifest": [{"type": "openai_compatible", "family": "glm", "model": "glm", "error_codes": {}}],
            "config_hash": "hash", "revision": "rev", "coverage": {"included": ["main.py"]},
            "bias_audit": {"reviewer_calls[glm]": 1}, "findings": [], "votes": [], "consensus": [], **over}


def _calibrate_live(tmp_path: Path, monkeypatch, runs: list) -> Path:
    """calibrate.py --mode live on `runs` in a workspace at tmp_path; returns the workspace's calib/."""
    import calibrate

    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    (tmp_path / "calib").mkdir(exist_ok=True)
    monkeypatch.setattr(calibrate, "load_runs", lambda *_, **__: runs)
    monkeypatch.setattr(sys, "argv", ["calibrate", "--mode", "live", "--out-dir", str(tmp_path), "--report", str(tmp_path / "r.md")])
    return tmp_path / "calib"


def test_live_calibration_refuses_reviews_whose_source_egress_was_blocked_and_writes_nothing(tmp_path, monkeypatch):
    """2026-12-27, the first host trial of #741: with no gitleaks run, the secret preflight blocked live egress in every
    sample, and the calibration wrote an Evidence record with no family. A review whose source no model saw measures no
    model: calibrate.py refuses it, naming the sample, before it writes the report, the history or calib/latest.json."""
    import calibrate
    import pytest

    from mara.review_status import SOURCE_EGRESS_BLOCKED

    blocked = _live_run(review_status="incomplete", incomplete_reasons=[SOURCE_EGRESS_BLOCKED])
    calib = _calibrate_live(tmp_path, monkeypatch, [("s1", _live_run(), []), ("s2", blocked, [])])
    with pytest.raises(SystemExit, match=r"--mode live refused: .*secret preflight") as refused:
        calibrate.main()
    assert "s2" in str(refused.value) and "s1" not in str(refused.value)
    assert sorted(p.name for p in calib.iterdir()) == [] and not (tmp_path / "r.md").exists()


def test_live_calibration_refuses_a_result_with_no_family_and_writes_nothing(tmp_path, monkeypatch):
    """Reviews in which no family's reviewer was called and no family found anything give an Evidence record with no
    family: calibrate.py refuses it before writing anything."""
    import calibrate
    import pytest

    calib = _calibrate_live(tmp_path, monkeypatch, [("s1", _live_run(bias_audit={}), [])])
    with pytest.raises(SystemExit, match=r"--mode live refused: no family"):
        calibrate.main()
    assert sorted(p.name for p in calib.iterdir()) == [] and not (tmp_path / "r.md").exists()


def test_live_calibration_takes_runs_whose_replies_were_refused_or_truncated_and_none_failed(tmp_path, monkeypatch):
    """Refusals and truncations are what a calibration measures of a model, not failed calls."""
    import calibrate

    run = {"provider_mode": "live", "provider_manifest": [{"type": "gemini", "family": "gemini", "model": "gemini-3.8-flash",
                                                           "error_codes": {}}],
           "config_hash": "hash", "revision": "rev", "coverage": {"included": ["main.py"]},
           "bias_audit": {"reviewer_calls[gemini]": 55, "reviewer_refusals": 11, "reviewer_refusals[gemini]": 11, "judge_truncations[gemini]": 2,
                          "canary_echoes[gemini]": 1, "reviewer_errors[gemini]": 0},
           "findings": [], "votes": [], "consensus": []}
    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    (tmp_path / "calib").mkdir()
    monkeypatch.setattr(calibrate, "load_runs", lambda *_, **__: [("s1", run, [])])
    monkeypatch.setattr(sys, "argv", ["calibrate", "--mode", "live", "--out-dir", str(tmp_path), "--report", str(tmp_path / "r.md")])
    assert calibrate.main() == 0


@pytest.mark.parametrize(("first", "last", "reason"), [
    ("a" * 64, "b" * 64, "different config"),
    (True, True, "provenance"),
    (["hash"], ["hash"], "provenance"),
    ("  ", "  ", "provenance"),
])
def test_live_calibration_refuses_mixed_configurations_before_writing_evidence(tmp_path, monkeypatch, first, last, reason):
    import calibrate

    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    samples = tmp_path / "samples"
    out = tmp_path / "out"
    for sample, digest in (("s1", first), ("s2", last)):
        (samples / sample).mkdir(parents=True)
        (samples / sample / "labels.json").write_text('{"labels": []}', encoding="utf-8")
        (out / sample).mkdir(parents=True)
        run = {"provider_mode": "live", "provider_manifest": [{"type": "gemini", "family": "gemini", "model": "test"}],
               "config_hash": digest, "revision": sample, "findings": [], "votes": [], "consensus": [],
               "bias_audit": {"reviewer_calls[gemini]": 1}}
        (out / sample / "report.json").write_text(json.dumps(run), encoding="utf-8")
    (tmp_path / "calib").mkdir()
    report = tmp_path / "r.md"
    monkeypatch.setattr(sys, "argv", ["calibrate", "--mode", "live", "--samples-dir", str(samples), "--out-dir", str(out),
                                      "--report", str(report), "--config", str(ROOT / "config/mara.yaml")])
    with pytest.raises(SystemExit, match=reason):
        calibrate.main()
    assert not report.exists() and not list((tmp_path / "calib").glob("*.json"))


# ------------------------------------------------------------------ weights the evidence can tell apart, held to P4

# a family's label counts as (tp, fp, fn): four families whose F1 (0.95, 0.60, 0.30, 0.05) lie far apart on 300 labels
APART = {"anthropic": (285, 15, 15), "deepseek": (180, 120, 120), "nemotron": (90, 210, 210), "mistral": (15, 285, 285)}


def _stats(counts: dict[str, tuple[int, int, int]]) -> dict:
    return {f: {"CWE-79": {"tp": tp, "fp": fp, "fn": fn}} for f, (tp, fp, fn) in counts.items()}


def _panel(judges: list[str], reviewers: list[str]):
    """A mock config whose `judges` judge and `reviewers` review, every model weighing 1.0."""
    from mara.config import MaraConfig

    fams = sorted({*judges, *reviewers})
    return MaraConfig.model_validate({
        "models": [{"name": f, "family": f, "provider": "mock", "model": f"mock-{f}", "data_residency": "on_prem"} for f in fams],
        "roles": {"reviewers": reviewers, "skeptic": reviewers[0], "redteam": reviewers[1], "judges": judges,
                  "context": reviewers[0]}})


# mistral judges but does not review, so a finding has three independent judges (docs/adr/0015-lone-judge-family.md)
FOUR_JUDGES = (["anthropic", "deepseek", "mistral", "nemotron"], ["anthropic", "deepseek", "nemotron"])


def test_families_whose_f1_intervals_overlap_are_suggested_equal_weights():
    """Two families a few labels apart in F1, on 51 labels each, are not told apart by their intervals: both are
    suggested 1.0, and their computed weights, which differ, are kept but marked as not suggested."""
    import calibrate

    stats = _stats({"anthropic": (30, 20, 21), "gemini": (25, 20, 26)})
    w = calibrate.suggest_weights(stats, {"anthropic": 0.6, "gemini": 0.6}, ["anthropic", "gemini"])
    assert w["anthropic"]["weight"] != w["gemini"]["weight"]
    for fam in ("anthropic", "gemini"):
        lo, hi = w[fam]["f1_interval"]
        assert lo < w[fam]["f1"] < hi
        assert not w[fam]["suggested"] and w[fam]["suggested_weight"] == 1.0
        assert "overlap" in w[fam]["not_suggested_because"]


def test_families_whose_f1_intervals_are_apart_are_suggested_their_computed_weights():
    import calibrate

    fams = ["anthropic", "deepseek", "nemotron"]
    w = calibrate.suggest_weights(_stats({f: APART[f] for f in fams}), {}, fams, panel=_panel(fams, fams))
    intervals = sorted(w[f]["f1_interval"] for f in fams)
    assert all(a[1] < b[0] for a, b in zip(intervals, intervals[1:], strict=False))  # pairwise apart
    for fam in fams:
        assert w[fam]["suggested"] and w[fam]["suggested_weight"] == w[fam]["weight"]
        assert w[fam]["not_suggested_because"] is None


def test_computed_weights_that_policy_p4_refuses_are_not_suggested():
    """On a panel where a finding has three independent judges, the computed weights let anthropic alone decide
    against nemotron and mistral, so P4 refuses them and the suggestion is equal weights; on a panel whose three judge
    families all review, P4 admits the same weights."""
    import calibrate

    fams = sorted(APART)
    refused = calibrate.suggest_weights(_stats(APART), {}, fams, panel=_panel(*FOUR_JUDGES))
    for fam in fams:
        assert not refused[fam]["suggested"] and refused[fam]["suggested_weight"] == 1.0
        assert "P4" in refused[fam]["not_suggested_because"] and "alone" in refused[fam]["not_suggested_because"]
    three = ["anthropic", "deepseek", "nemotron"]
    admitted = calibrate.suggest_weights(_stats({f: APART[f] for f in three}), {}, three, panel=_panel(three, three))
    assert all(admitted[f]["suggested"] for f in three)


def test_a_role_s_invalid_rate_is_over_its_items_and_the_discount_reads_it():
    """A judge with 27 invalid items over 14 calls has an invalid output rate of 27 over the 204 items it handled, 102
    findings each asked about in a forward and a reverse pass, not 1.93."""
    import calibrate

    rep = {"bias_audit": {"exchange_version": 8, "reviewer_calls[glm]": 10, "reviewer_items[glm]": 40,
                          "invalid_findings_dropped[glm]": 2, "judge_calls[glm]": 14, "judge_items[glm]": 102,
                          "judge_invalid_items[glm]": 27, "skeptic_calls[glm]": 3, "skeptic_items[glm]": 2,
                          "skeptic_invalid_items[glm]": 3}}
    r = calibrate.audit_rates([("s", rep, [])], ["glm"])["glm"]
    assert r["judge_invalid_rate"] == 27 / 204
    assert r["invalid_rate"] == 2 / 40
    assert r["skeptic_invalid_rate"] == 1.0  # more invalid items than items asked about: at most 1
    stats = _stats({"glm": (9, 1, 1)})
    w = calibrate.suggest_weights(stats, {"glm": 0.9}, ["glm"], rates={"glm": r})
    assert w["glm"]["invalid_output_rate"] == 1.0 and w["glm"]["invalid_discounted"]


def test_a_review_made_before_reviewer_items_existed_has_no_reviewer_invalid_rate():
    import calibrate

    # the counter may be there, written 0, as every counter of a role is: the version, not the counter, says it was not counted
    rep = {"bias_audit": {"exchange_version": 6, "reviewer_calls[glm]": 10, "reviewer_items[glm]": 0, "invalid_findings_dropped[glm]": 2,
                          "judge_calls[glm]": 4, "judge_items[glm]": 20, "judge_invalid_items[glm]": 1}}
    r = calibrate.audit_rates([("s", rep, [])], ["glm"])["glm"]
    assert r["invalid_rate"] is None and r["judge_invalid_rate"] == 0.025
    w = calibrate.suggest_weights(_stats({"glm": (9, 1, 1)}), {"glm": 0.9}, ["glm"], rates={"glm": r})
    assert w["glm"]["invalid_output_rate"] == 0.025 and not w["glm"]["invalid_discounted"]


def test_the_report_gives_the_f1_intervals_and_says_why_the_computed_weights_are_not_suggested():
    import calibrate

    fams = sorted(APART)
    weights = calibrate.suggest_weights(_stats(APART), {}, fams, panel=_panel(*FOUR_JUDGES))
    text = calibrate.render(runs=[], stats=_stats(APART), families=fams, rates={}, pair={}, pool=calibrate.alpha_pool([]), rel={}, n_items=0,
                            weights=weights, mode="mock", date="2026-12-22")
    section = text.split("## 5.")[1].split("## 6.")[0]
    assert "Wilson" in section and "Jaccard" in section  # the interval's method
    lo, hi = weights["anthropic"]["f1_interval"]
    assert f"[{lo:.2f}, {hi:.2f}]" in section
    assert "不建議" in section and weights["anthropic"]["not_suggested_because"] in section
    assert "無效輸出數 ÷ 該角色處理的項目數" in section  # the invalid rate's denominator is named


def _labelled_run(counts: dict[str, tuple[int, int, int]]) -> tuple[str, dict, list[dict]]:
    """One mock run over len(labels) labels, each family finding `tp` of them and reporting `fp` findings at no label."""
    n = next(iter(counts.values()))[0] + next(iter(counts.values()))[2]
    labels = [{"file": "app.py", "line": 10 * (i + 1), "cwe": "CWE-79"} for i in range(n)]
    findings = []
    for fam, (tp, fp, _fn) in counts.items():
        lines = [10 * (i + 1) for i in range(tp)] + [100_000 + 10 * i for i in range(fp)]
        findings += [{"id": f"{fam}-{line}", "cwe": "CWE-79", "finder_families": [fam],
                      "provenance": [{"file": "app.py", "line": line}]} for line in lines]
    audit = {"exchange_version": 8, **{f"reviewer_calls[{f}]": 1 for f in counts}}
    return "s1", {"provider_mode": "mock", "findings": findings, "votes": [], "consensus": [], "skeptic": [],
                  "bias_audit": audit}, labels


def test_calibration_holds_its_suggestion_to_p4_on_the_panel_of_the_config_it_is_given(tmp_path, monkeypatch):
    import calibrate
    import yaml

    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    (tmp_path / "calib").mkdir()
    config = tmp_path / "four.yaml"
    config.write_text(yaml.safe_dump(_panel(*FOUR_JUDGES).model_dump(mode="json")), encoding="utf-8")
    monkeypatch.setattr(calibrate, "load_runs", lambda *_, **__: [_labelled_run(APART)])
    monkeypatch.setattr(sys, "argv", ["calibrate", "--out-dir", str(tmp_path), "--report", str(tmp_path / "r.md"),
                                      "--date", "2026-12-22", "--config", str(config)])
    assert calibrate.main() == 0
    section = (tmp_path / "r.md").read_text(encoding="utf-8").split("## 5.")[1].split("## 6.")[0]
    assert "P4" in section and "judge family anthropic alone" in section


def test_the_report_says_overlapping_f1_intervals_leave_the_computed_weights_unsuggested():
    import calibrate

    stats = _stats({"anthropic": (30, 20, 21), "gemini": (25, 20, 26)})
    weights = calibrate.suggest_weights(stats, {"anthropic": 0.6, "gemini": 0.6}, ["anthropic", "gemini"])
    text = calibrate.render(runs=[], stats=stats, families=["anthropic", "gemini"], rates={}, pair={}, pool=calibrate.alpha_pool([]), rel={},
                            n_items=0, weights=weights, mode="mock", date="2026-12-22")
    section = text.split("## 5.")[1].split("## 6.")[0]
    assert f"{weights['anthropic']['weight']}（不建議）" in section and "| **1.0** |" in section
    assert "the F1 intervals of anthropic and gemini overlap" in section


def test_without_a_panel_to_check_p4_on_the_computed_weights_are_not_suggested():
    import calibrate

    three = ["anthropic", "deepseek", "nemotron"]
    w = calibrate.suggest_weights(_stats({f: APART[f] for f in three}), {}, three)
    assert not w["anthropic"]["suggested"] and w["anthropic"]["suggested_weight"] == 1.0
    assert "could not be checked" in calibrate.suggestion_reason(w)


def test_every_invalid_output_rate_is_a_share_of_the_items_handled():
    """audit_rates: for counts drawn from a fixed seed, every role's invalid output rate lies in [0, 1], and is the invalid
    items over the items handled (the judge's twice its forward-pass items) whenever those are as many."""
    import random

    import calibrate

    rng = random.Random(655)
    passes = {"reviewer": 1, "skeptic": 1, "redteam": 1, "judge": 2}
    items = {"reviewer": "reviewer_items", "skeptic": "skeptic_items", "redteam": "redteam_items", "judge": "judge_items"}
    invalid = {"reviewer": "invalid_findings_dropped", "skeptic": "skeptic_invalid_items", "redteam": "redteam_invalid_items",
               "judge": "judge_invalid_items"}
    key = {"reviewer": "invalid_rate", "skeptic": "skeptic_invalid_rate", "redteam": "redteam_invalid_rate",
           "judge": "judge_invalid_rate"}
    for _ in range(3000):
        audit = {"exchange_version": 8}
        drawn = {}
        for role in passes:
            n, bad = rng.randint(0, 40), rng.randint(0, 60)
            drawn[role] = (n, bad)
            audit[f"{items[role]}[f]"], audit[f"{invalid[role]}[f]"] = n, bad
        r = calibrate.audit_rates([("s", {"bias_audit": audit}, [])], ["f"])["f"]
        for role, (n, bad) in drawn.items():
            rate = r[key[role]]
            assert 0.0 <= rate <= 1.0, (role, n, bad, rate)
            if bad <= passes[role] * n:
                assert rate == (bad / (passes[role] * n) if bad else 0.0), (role, n, bad, rate)
