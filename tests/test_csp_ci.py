"""scripts/csp_ci.py's triage of MARA's own csp-evaluator scan (#680): each entry carries an expiry, may only cover the
test literals under tests/ or the seeded fixture the --expect scan pins, accepts nothing after its date, and is warned
of ahead of it. The scan itself, the driver and the SARIF are tests/test_tools_csp.py's."""

import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import csp_ci  # noqa: E402
from csp_ci import apply_triage, load_triage  # noqa: E402

ENTRY = "  - rule: SRC_HTTP\n    paths: [{paths}]\n    reason: fine\n"


def _triage(tmp_path, *entries: str) -> Path:
    t = tmp_path / "csp-triage.yaml"
    t.write_text("accepted:\n" + "".join(entries), encoding="utf-8")
    return t


@pytest.mark.parametrize("entry, refused", [
    (ENTRY.format(paths="'tests/*.py'"), "expired_at"),
    (ENTRY.format(paths="'tests/*.py'") + "    expired_at: '2027-06-23'\n", "expired_at"),
    (ENTRY.format(paths="'tests/*.py'") + "    expired_at: 2027-06-23 10:00:00\n", "expired_at"),
    (ENTRY.format(paths="'docs/*.html'") + "    expired_at: 2027-06-23\n", "a glob outside"),
    (ENTRY.format(paths="'tests/*.py', 'docs/x.html'") + "    expired_at: 2027-06-23\n", "a glob outside"),
    (ENTRY.format(paths="'fixtures/*'") + "    expired_at: 2027-06-23\n", "a glob outside"),
    ("  - rule: SRC_HTTP\n    paths: tests/x.py\n    reason: fine\n    expired_at: 2027-06-23\n", "a list of paths"),
], ids=["no-expiry", "quoted", "with-a-time", "a-page", "partly-outside", "fixtures-at-large", "paths-a-string"])
def test_load_triage_refuses_an_entry_with_no_expiry_or_a_glob_outside_tests_and_the_fixture(tmp_path, entry, refused):
    with pytest.raises(SystemExit, match=f"entry 1 .*{refused}"):
        load_triage(_triage(tmp_path, entry))


def test_load_triage_takes_an_entry_over_tests_and_one_over_the_seeded_fixture(tmp_path):
    entries = load_triage(_triage(tmp_path, ENTRY.format(paths="'tests/*.py'") + "    expired_at: 2027-06-23\n",
                                  ENTRY.format(paths="'fixtures/vuln-sample/*'") + "    expired_at: 2027-06-23\n"))
    assert [e["paths"] for e in entries] == [["tests/*.py"], ["fixtures/vuln-sample/*"]]
    assert [e["expired_at"] for e in entries] == [dt.date(2027, 6, 23)] * 2


def _doc(*results: tuple[str, str, int]) -> dict:
    return {"runs": [{"results": [{"ruleId": rule, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]} for rule, uri, line in results]}]}


def test_an_entry_accepts_through_its_expiry_date_and_nothing_after_it():
    entry = {"rule": "SRC_HTTP", "paths": ["tests/*.py"], "reason": "fine", "expired_at": dt.date(2027, 6, 23)}
    doc = _doc(("SRC_HTTP", "tests/x.py", 3))
    assert apply_triage(doc, [entry], dt.date(2027, 6, 23)) == (["SRC_HTTP  tests/x.py:3"], [], [])
    assert "suppressions" in doc["runs"][0]["results"][0]
    doc = _doc(("SRC_HTTP", "tests/x.py", 3))
    accepted, untriaged, stale = apply_triage(doc, [entry], dt.date(2027, 6, 24))
    assert accepted == [] and untriaged == ["SRC_HTTP  tests/x.py:3"] and "suppressions" not in doc["runs"][0]["results"][0]
    assert stale == [], "an expired entry is reported as expired, not as stale"


def _scan(tmp_path, monkeypatch, triage: Path, *results: tuple[str, str, int]) -> int:
    """csp_ci.main on --triage with the pins check and the evaluator replaced: the stand-in writes a complete SARIF
    holding `results` where --report says."""
    report = tmp_path / "csp.sarif"

    def evaluate(target, sarif_path, **kwargs):
        doc = _doc(*results)
        doc["runs"][0]["invocations"] = [{"executionSuccessful": True, "properties": {"policies": len(results)}}]
        sarif_path.write_text(json.dumps(doc), encoding="utf-8")
        return subprocess.CompletedProcess([], 0, "", "")

    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    monkeypatch.setattr(csp_ci, "check_pins", lambda workspace: ("1", "node"))
    monkeypatch.setattr(csp_ci, "run_csp_eval", evaluate)
    monkeypatch.setattr(sys, "argv", ["csp_ci", "--target", str(tmp_path), "--report", str(report), "--triage", str(triage)])
    return csp_ci.main()


def test_a_scan_warns_of_an_entry_near_or_past_its_expiry_and_fails_on_the_expired_one_s_results(tmp_path, monkeypatch, capsys):
    """An expired entry's results are untriaged (exit 2); an entry within ignore_expiry.WARN_DAYS of its expiry, or past
    it, is a GitHub warning naming the triage file."""
    today = dt.date.today()
    triage = _triage(tmp_path, ENTRY.format(paths="tests/soon.py") + f"    expired_at: {today + dt.timedelta(days=10)}\n",
                     ENTRY.format(paths="tests/gone.py") + f"    expired_at: {today - dt.timedelta(days=1)}\n")
    code = _scan(tmp_path, monkeypatch, triage, ("SRC_HTTP", "tests/soon.py", 3), ("SRC_HTTP", "tests/gone.py", 4))
    out = capsys.readouterr().out
    assert code == 2 and "UNTRIAGED: 1 finding(s)" in out and "  SRC_HTTP  tests/gone.py:4" in out.splitlines(), out
    warnings = [line for line in out.splitlines() if line.startswith("::warning")]
    assert len(warnings) == 2 and all(w.startswith(f"::warning file={triage.as_posix()}::SRC_HTTP ") for w in warnings), out
    assert "(10 days)" in warnings[0] and f"expired on {today - dt.timedelta(days=1)}" in warnings[1], out


def test_the_shipped_triage_file_loads_and_every_entry_has_an_expiry():
    entries = load_triage(ROOT / "tools" / "csp-triage.yaml")
    assert entries and all(type(e["expired_at"]) is dt.date for e in entries)
    assert all(len(" ".join(str(e["reason"]).split())) > 40 for e in entries), "every accepted rule carries a real reason"
