"""tests of the order the jobs of the mara-review workflow run in (#624). The test jobs read nothing the L0 job
writes, so they run beside it, and an L0 failure (a new advisory, a gitleaks finding) leaves the pull request its
test results. Two jobs still wait for another: code-scanning uploads the SARIF the L0 job writes, and human-queue,
which reads nothing of the tests', files its issues only once the tests have passed.

Pure, apart from reading the workflow file."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEST_JOBS = ("tests-and-mock-review", "tests-py312", "tests-py313")


def _jobs() -> dict:
    return yaml.safe_load((ROOT / ".github/workflows/mara-review.yml").read_text(encoding="utf-8"))["jobs"]


def _needs(job: dict) -> set[str]:
    needs = job.get("needs", [])
    return {needs} if isinstance(needs, str) else set(needs)


def test_the_test_jobs_wait_for_no_other_job_and_download_no_artifact():
    jobs = _jobs()
    for name in TEST_JOBS:
        assert _needs(jobs[name]) == set(), f"{name} waits for {_needs(jobs[name])}"
        uses = [s.get("uses", "") for s in jobs[name]["steps"]]
        assert not any(u.startswith("actions/download-artifact@") for u in uses), f"{name} reads another job's artifact"


def test_a_job_that_reads_another_job_s_output_still_waits_for_it():
    assert _needs(_jobs()["code-scanning"]) == {"deterministic-tools"}, "code-scanning downloads the L0 job's SARIF"


def test_the_human_queue_still_waits_for_the_tests_to_pass():
    assert _needs(_jobs()["human-queue"]) == {"tests-and-mock-review"}, "human-queue files issues only after the tests pass"
