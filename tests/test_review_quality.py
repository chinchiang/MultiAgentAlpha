"""Quality evidence stays bound to the reviewed content, labels and jury that generated it."""

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from mara import decisions
from mara import review_quality as quality
from mara.context.repo_map import build_context
from mara.human_queue import finding_key
from mara.reviewed_content import ReviewedContent
from mara.schemas import ReviewReport
from tests.scored_rows import CONFIRMED, finding, score, votes


def _case(name="one"):
    return quality.Case(sample=name, project=name, split="blind", target_id=name, revision="rev", content_hash="digest-" + name)


def _report(case, passed=True):
    return ReviewReport(target=case.sample, target_id=case.target_id, revision=case.revision, coverage={"content_hash": case.content_hash},
                        generated_at="now", provider_mode="mock", families_used=[], findings=[], skeptic=[], redteam=[], votes=[],
                        consensus=[], dimensions=[], overall_score=100, review_status="complete", config_hash="cfg",
                        gate_passed=passed, gate_reasons=[] if passed else ["dimension_below_minimum"], bias_audit={"exchange_version": 9})


def _write(root, cases):
    path = root / "calib/partitions.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps([case.model_dump() for case in cases]))
    return path


def _measure(pairs, records=(), required=False):
    return quality.measure({label.sample: _case(label.sample) for label, _ in pairs}, "blind", pairs,
                           decisions.Loaded(list(records), []), decisions.TrainingRequirement(required=required))


@pytest.mark.parametrize("field", ["project", "target_id", "content_hash"])
def test_partition_alias(tmp_path, field):
    a = _case()
    b = _case("two").model_copy(update={"split": "calibration", field: getattr(a, field).upper()})
    with pytest.raises(ValueError, match="overlaps"):
        quality.read_partitions(_write(tmp_path, [a, b]))


def test_calibration_guards(tmp_path):
    sample = tmp_path / "one"
    sample.mkdir()
    (sample / "app.py").write_text("print(1)")
    snapshot = ReviewedContent.of_bundle(build_context(sample))
    a = _case().model_copy(update=vars(snapshot))
    for split in ["calibration", "blind"]:
        _write(tmp_path, [a.model_copy(update={"split": split})])
        if split == "calibration":
            quality.check_calibration(tmp_path, [sample])
            quality.check_reports(tmp_path, [(a.sample, _report(a).model_dump(), [])])
            (sample / "app.py").write_text("print(2)")
            with pytest.raises(ValueError, match="snapshot"):
                quality.check_calibration(tmp_path, [sample])
            (sample / "app.py").write_text("print(1)")
        else:
            with pytest.raises(ValueError, match="snapshot"):
                quality.check_calibration(tmp_path, [sample])
            with pytest.raises(ValueError, match="report"):
                quality.check_reports(tmp_path, [(a.sample, _report(a).model_dump(), [])])


def test_rates():
    assert quality.rate(5, 10)["wilson95"] == pytest.approx([0.23659309, 0.76340691])
    assert quality.rate(0, 0)["value"] is None
    assert quality.rate(0, 0)["wilson95"] is None


def test_gate_matrix():
    pairs = []
    for index, expected in enumerate(["pass", "pass", "critical", "block", "critical"]):
        case = _case(str(index))
        report = _report(case, passed=index in (0, 2))
        pairs.append((quality.Label(sample=case.sample, expected=expected, latency_seconds=index), report))
    report.review_status = "incomplete"
    report.incomplete_reasons = ["judge_refusals"]
    report.gate_reasons = ["review_incomplete"]
    report.bias_audit.update(judge_calls=2, judge_refusals=1)
    result = _measure(pairs)
    gates = result["completed_gates"]
    assert gates["counts"] == dict(tp=1, tn=1, fp=1, fn=1)
    assert gates["precision"]["value"] == gates["recall"]["value"] == gates["false_block"]["value"] == gates["f1"] == 0.5
    assert gates["critical_miss"]["value"] == 1
    assert result["incomplete"]["value"] == 0.2
    assert result["critical_incomplete"] == 1
    assert result["roles"]["judge"]["refusals"]["value"] == 0.5
    assert result["p95_seconds"] == 4
    report.review_status = "complete"
    report.incomplete_reasons = []
    with pytest.raises(ValueError, match="incomplete signals"):
        _measure(pairs)


def test_mixed_or_missing_reports():
    a, b = _case(), _case("two")
    pairs = [(quality.Label(sample=c.sample, expected="pass"), _report(c)) for c in (a, b)]
    pairs[1][1].config_hash = "other"
    with pytest.raises(ValueError, match="mixed"):
        _measure(pairs)
    with pytest.raises(ValueError, match="duplicate"):
        _measure([pairs[0], pairs[0]])
    with pytest.raises(ValueError, match="missing"):
        quality.measure({a.sample: a}, "blind", [], decisions.Loaded([], []), decisions.TrainingRequirement())
    pairs[0][1].revision = "old"
    pairs[1][1].config_hash = "cfg"
    with pytest.raises(ValueError, match="snapshot"):
        _measure(pairs)


def test_feedback():
    a = _case()
    report = _report(a)
    f = finding()
    report.findings = [f]
    report.votes = votes(f.id, CONFIRMED)
    report.consensus = score([f], report.votes).rows
    d = decisions.Decision(finding_key(f, a.content()), a.target_id, a.revision, a.content_hash, "app.py", 1, "CWE-89",
                           "false_positive", 1, "lee", "2026-01-01", dimension=f.dimension, quote_verified=True)
    pairs = [(quality.Label(sample=a.sample, expected="pass"), report)]
    assert _measure(pairs, [d, d])["override"]["value"] == 1
    assert _measure(pairs, [d], required=True)["feedback"]["untrained"] == 1
    assert _measure(pairs, [replace(d, revision="other")])["feedback"]["unanswered"] == 1
    assert _measure(pairs, [d, replace(d, decision="true_positive")])["feedback"]["contradictory"] == 1
    f.provenance[0].verified = False
    with pytest.raises(ValueError, match="unverified"):
        _measure(pairs)


def test_quality_command(tmp_path, monkeypatch):
    case = _case()
    _write(tmp_path, [case])
    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    folder = tmp_path / case.sample
    folder.mkdir()
    (folder / "report.json").write_text(_report(case).model_dump_json())
    labels = tmp_path / "labels.json"
    labels.write_text('[{"sample":"one","expected":"pass"}]')
    script = Path(__file__).resolve().parents[1] / "scripts/review_quality.py"
    cmd = [sys.executable, str(script), "--runs", str(tmp_path), "--labels", str(labels), "--split"]
    assert json.loads(subprocess.check_output([*cmd, "blind"]))["completed_gates"]["counts"]["tn"] == 1
    assert subprocess.run([*cmd, "calibration"]).returncode != 0
    assert not (tmp_path / "calib/latest.json").exists()


def test_report_provenance():
    report = _report(_case())
    pairs = [(quality.Label(sample="one", expected="pass"), report)]
    report.coverage["included"] = ["answers/labels.json"]
    with pytest.raises(ValueError, match="answer key"):
        _measure(pairs)
    report.coverage.pop("included")
    report.provider_mode = "live"
    with pytest.raises(ValueError, match="provider"):
        _measure(pairs)
    report.provider_manifest = [{"type": "bedrock"}]
    report.bias_audit["judge_refusals"] = "one"
    with pytest.raises(ValueError, match="audit count"):
        _measure(pairs)


def test_markdown_trace():
    from mara.report.markdown_out import render_markdown

    report = _report(_case())
    f = finding()
    report.findings = [f]
    report.votes = votes(f.id, CONFIRMED)
    report.votes[0].judge_model = "different"
    report.consensus = score([f], report.votes).rows
    text = render_markdown(report)
    assert "jury needs_human" in text and "invalid deepseek" in text and "independent judges 1/2" in text


def test_live_requires_manifest(tmp_path):
    with pytest.raises(FileNotFoundError):
        quality.check_calibration(tmp_path, [], live=True)
    with pytest.raises(FileNotFoundError):
        quality.check_reports(tmp_path, [], live=True)
    _write(tmp_path, [_case().model_copy(update={"split": "calibration"})])
    with pytest.raises(ValueError, match="incomplete"):
        quality.check_reports(tmp_path, [], live=True)


def test_paired_regression():
    cases = {str(i): _case(str(i)) for i in range(12)}
    old = [(quality.Label(sample=name, expected="critical"), _report(case, False)) for name, case in cases.items()]
    new = [(label, _report(cases[label.sample])) for label, _ in old]
    delta = quality.compare(cases, new, old)
    assert delta["status"] == "regression" and delta["bootstrap95"] == [-1, -1]
    assert delta["critical_regressions"] == 12
    assert quality.compare(cases, old, new)["status"] == "improvement"
    assert quality.compare(cases, new[:4], old[:4])["status"] == "insufficient_projects"
    with pytest.raises(ValueError, match="unpaired"):
        quality.compare(cases, new[:4], old)


def test_family_refusal_measurement():
    a = _case()
    report = _report(a, False)
    report.review_status = "incomplete"
    report.gate_reasons = ["review_incomplete"]
    report.provider_manifest = [{"family": "glm", "model": "x", "served_models": ["before", "after"]}]
    report.bias_audit.update({"reviewer_calls[glm]": 2, "reviewer_refusals[glm]": 1})
    result = _measure([(quality.Label(sample=a.sample, expected="pass"), report)])
    assert result["family_refusals"]["glm"]["reviewer"]["value"] == 0.5
    assert result["multiple_served_models"] == ["glm"]


def test_register_near_duplicates(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import register_reviews

    plan = []
    for name, split in [("first", "blind"), ("second", "calibration")]:
        folder = tmp_path / name
        folder.mkdir()
        (folder / f"{name}.py").write_text("\n".join(f"value_{i} = {i}" for i in range(25)) + f"\nprint('{name}')")
        plan.append(register_reviews.Source(sample=name, project=name, split=split))
    with pytest.raises(ValueError, match="similar content"):
        register_reviews.register(tmp_path, plan)
    (tmp_path / "first/first.py").write_text("print('a')")
    assert len(register_reviews.register(tmp_path, plan)) == 2


def test_live_seat_drift(tmp_path):
    cases = [_case(name).model_copy(update={"split": "calibration"}) for name in ("one", "two")]
    _write(tmp_path, cases)
    reports = []
    for case in cases:
        report = _report(case).model_dump()
        report["provider_mode"] = "live"
        report["provider_manifest"] = [dict(family="glm", model="alias", type="openai_compatible", served_models=[case.sample])]
        reports.append((case.sample, report, []))
    with pytest.raises(ValueError, match="conflicting model identities"):
        quality.check_reports(tmp_path, reports, live=True)
    reports[1][1]["provider_manifest"][0]["served_models"] = ["one"]
    quality.check_reports(tmp_path, reports, live=True)
