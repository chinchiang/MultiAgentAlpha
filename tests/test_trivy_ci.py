"""trivy scan wiring: the CI script and the runner only ever run trivy offline against the recorded database,
never download during a scan, and read packages out of trivy's SARIF messages. Fake trivy, no network."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "trivy_ci.py"
sys.path.insert(0, str(ROOT / "scripts"))

from trivy_ci import summarize  # noqa: E402

from mara.tools import runner  # noqa: E402
from mara.tools import trivy_db as tdb  # noqa: E402
from tests import tool_installs  # noqa: E402
from tests.test_trivy_db import _fake_trivy, _now_iso  # noqa: E402

VULN = "Package: requests Installed Version: 2.19.0 Vulnerability CVE-2018-18074 Severity: HIGH Fixed Version: 2.20.0 Link: [CVE-2018-18074](https://x)"
MISCONF = "Artifact: Dockerfile Type: dockerfile Vulnerability DS-0001 Severity: MEDIUM Message: Specify a tag in the 'FROM' statement"


def _res(rule: str, text: str, uri: str, line: int = 1) -> dict:
    return {"ruleId": rule, "level": "error", "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]}


def _sarif(*results: dict) -> str:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy", "version": "0.74.0"}}, "results": list(results)}]})


def _setup(tmp_path: Path, sarif: str, hours_old: float = 2, said: tuple[str, ...] = (), exit_code: int = 0) -> tuple[Path, Path]:
    """A fake trivy and a recorded, fresh database below `tmp_path`; the download runs there too, so a cache that a
    mutant puts below the working directory is not written into the repository."""
    tools = tmp_path / "tools"
    _fake_trivy(tools, _now_iso(hours_old), said=said, exit_code=exit_code)
    (tools / "canned.sarif").write_text(sarif)
    tool_installs.record_installed(tools, "trivy")
    cache = tmp_path / "cache"
    env = {**os.environ, "MARA_TOOLS_DIR": str(tools), "MARA_TRIVY_CACHE_DIR": str(cache)}
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "trivy_db.py"), "download", "--repository", "example.invalid/x/db:2",
                        "--allow-unknown-provenance"],
                       capture_output=True, text=True, env=env, cwd=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    (tools / "argv.txt").unlink()
    return tools, cache


def _run(tools: Path, cache: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "MARA_TOOLS_DIR": str(tools), "MARA_TRIVY_CACHE_DIR": str(cache)}
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env, cwd=ROOT)


def test_summarize_reads_packages_artifacts_and_severity():
    rows = summarize(json.loads(_sarif(_res("CVE-2018-18074", VULN, "requirements.txt", 2), _res("DS-0001", MISCONF, "Dockerfile"))))
    assert rows[0]["package"] == ("requests", "2.19.0") and rows[0]["severity"] == "HIGH" and rows[0]["artifact"] is None
    assert rows[1]["artifact"] == ("Dockerfile", "dockerfile") and rows[1]["package"] is None and rows[1]["severity"] == "MEDIUM"


def test_fixture_mode_requires_the_expected_package_and_scans_offline(tmp_path):
    tools, cache = _setup(tmp_path, _sarif(_res("CVE-2018-18074", VULN, "requirements.txt", 2)))
    r = _run(tools, cache, "--target", "fixtures/vuln-sample", "--report", str(tmp_path / "f.sarif"), "--expect-package", "requests")
    assert r.returncode == 0 and "expected package requests reported vulnerable in 1" in r.stdout, r.stdout + r.stderr
    argv = (tools / "argv.txt").read_text()
    for flag in tdb.OFFLINE_FLAGS:
        assert flag in argv, f"{flag} missing: the scan must never reach the network"
    assert f"--cache-dir {cache}" in argv and "fs" in argv and "--file-patterns" not in argv
    r = _run(tools, cache, "--target", "fixtures/vuln-sample", "--report", str(tmp_path / "g.sarif"), "--expect-package", "urllib3")
    assert r.returncode == 2 and "expected urllib3" in r.stderr


def test_repo_mode_fails_on_findings_and_passes_clean(tmp_path):
    tools, cache = _setup(tmp_path, _sarif(_res("DS-0001", MISCONF, "Dockerfile")))
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "r.sarif"), "--ignorefile", "tools/trivyignore.yaml", "--skip-dirs", "fixtures,calib/samples")
    assert r.returncode == 2 and "FINDINGS: 1" in r.stdout and "DS-0001  MEDIUM  Dockerfile (dockerfile)" in r.stdout, r.stdout + r.stderr
    argv = (tools / "argv.txt").read_text()
    assert "--ignorefile" in argv and "--skip-dirs fixtures,calib/samples" in argv and "--file-patterns pip:.*-requirements\\.txt" in argv
    (tools / "canned.sarif").write_text(_sarif())
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "s.sarif"), "--ignorefile", "tools/trivyignore.yaml")
    assert r.returncode == 0 and "no findings" in r.stdout
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "t.sarif"), "--ignorefile", "tools/nonexistent.yaml")
    assert r.returncode == 2 and "not found" in r.stderr


def test_stale_or_missing_database_blocks_the_scan(tmp_path):
    tools, cache = _setup(tmp_path, _sarif())
    metadata = tdb.read_metadata(cache)
    record = tdb.read_record(cache)
    metadata["UpdatedAt"] = _now_iso(80)
    record["metadata"] = metadata
    tdb.metadata_path(cache).write_text(json.dumps(metadata))
    tdb.record_path(cache).write_text(json.dumps(record))
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "r.sarif"))
    assert r.returncode == 2 and "older than the 48 h limit" in r.stdout and "trivy Version" not in r.stdout, "no scan with a stale database"
    r = _run(tools, tmp_path / "nowhere", "--target", ".", "--report", str(tmp_path / "r.sarif"))
    assert r.returncode == 2 and "no database" in r.stdout


SAID = tuple(f"trivy said {n:02}" for n in range(1, 21))  # more lines than a scan that does not fail shows (its last 6)
# an error notification of the SARIF trivy writes, when a scan of a file fails
NOTE = {"level": "error", "message": {"text": "failed to analyze the lockfile"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "tools/dev-requirements.txt"}}}]}
WITH_NOTE = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy"}}, "results": [],
                                                      "invocations": [{"executionSuccessful": False, "toolExecutionNotifications": [NOTE]}]}]})


@pytest.mark.parametrize("sarif, exit_code, error", [
    (WITH_NOTE, 1, "trivy exited 1"),
    ("", 0, "wrote no SARIF"),
    (json.dumps({"runs": [1]}), 1, "trivy exited 1"),  # a SARIF not shaped as SARIF has no errors to read (#344)
], ids=["crash", "no-sarif", "crash-not-shaped"])
def test_a_failed_scan_prints_every_line_trivy_said_and_the_sarif_errors(tmp_path, sarif, exit_code, error):
    """The line that says why trivy failed is rarely among its last: a failure shows every line, then each error
    notification of the SARIF it wrote."""
    tools, cache = _setup(tmp_path, sarif, said=SAID, exit_code=exit_code)
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "r.sarif"))
    assert r.returncode == 1 and error in r.stderr, r.stdout + r.stderr
    shown = [line.strip() for line in r.stdout.splitlines()]
    assert [line for line in shown if line.startswith("trivy said")] == list(SAID)
    notes = [line for line in shown if line.startswith("trivy error:")]
    assert notes == (["trivy error: failed to analyze the lockfile (tools/dev-requirements.txt)"] if sarif == WITH_NOTE else [])


def test_a_crash_with_a_sarif_that_is_not_utf8_prints_every_line_and_says_trivy_exited(tmp_path):
    """Whether trivy wrote a SARIF is read without decoding it, so a crash that left bytes of another encoding is still
    the crash it reports."""
    tools, cache = _setup(tmp_path, "", said=SAID, exit_code=1)
    (tools / "canned.sarif").write_bytes(b"\xff\xfe not UTF-8\n")
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "r.sarif"))
    assert r.returncode == 1 and "trivy exited 1" in r.stderr, r.stdout + r.stderr
    assert [line.strip() for line in r.stdout.splitlines() if line.strip().startswith("trivy said")] == list(SAID)


def test_a_scan_that_does_not_fail_still_shows_only_the_last_six_lines(tmp_path):
    tools, cache = _setup(tmp_path, _sarif(_res("DS-0001", MISCONF, "Dockerfile")), said=SAID)
    r = _run(tools, cache, "--target", ".", "--report", str(tmp_path / "r.sarif"))
    assert r.returncode == 2 and "FINDINGS: 1" in r.stdout, r.stdout + r.stderr
    assert [line.strip() for line in r.stdout.splitlines() if line.strip().startswith("trivy said")] == list(SAID[-6:])


def test_runner_scans_offline_with_the_recorded_database_and_skips_without_it(tmp_path, monkeypatch):
    tools, cache = _setup(tmp_path, _sarif(_res("CVE-2018-18074", VULN, "requirements.txt", 2)))
    target = tmp_path / "target"
    target.mkdir()
    (run,) = runner.run_all(target, tmp_path / "out", enabled=["trivy"], workspace=tool_installs.workspace(tools, trivy_cache=cache))
    assert run.ran and run.results[0].rule_id == "CVE-2018-18074" and "db 20" in run.note, run.note
    argv = (tools / "argv.txt").read_text()
    assert all(flag in argv for flag in tdb.OFFLINE_FLAGS) and "download-db-only" not in argv, "a review never downloads the database"
    monkeypatch.setenv("MARA_TRIVY_CACHE_DIR", str(cache))   # the environment's cache holds the database; the workspace's does not
    no_db_workspace = tool_installs.workspace(tools, trivy_cache=tmp_path / "empty")
    (run,) = runner.run_all(target, tmp_path / "out2", enabled=["trivy"], workspace=no_db_workspace)
    assert not run.ran and "no offline database" in run.note and "trivy_db.py download" in run.note
