"""Wait for a pull request's checks, then print in one place what step 6 of docs/agents/pr-flow.md reads.

  .venv/bin/python scripts/pr_checks.py 327    # the checks of pull request 327, once none is pending

It reads everything through gh: the pull request's head (gh pr view), its checks (gh pr checks), the log of each check
that is a job (gh run view --job <id> --log), and for semgrep the runs of main (gh run list, gh run view <run> --json
jobs, the log of a job), the merge base of the pull request's head with main (gh api's compare of the two) and the
l0-sarif artifact of the Change run and of its Reference run (gh run download). While a check is pending, or none is
reported yet (right after a push), it waits, saying so on stderr and printing nothing on stdout, and reads the checks
again every 30 seconds. After each read of the checks it reads the head again, and if the head moved it stops (exit 1):
the checks it read are no longer the pull request's. Interrupted (Ctrl-C) it stops with exit 130, as gh pr checks
--watch does.

Once none is pending it prints the head it read, then one line per check: its bucket (pass, fail, skipping, cancel),
its name and how long it ran. A job whose log cannot be read is named on a LOG line, and the rest is still printed.

Then the result line of each tool step 6 reads (RESULTS): the last line printed by the step that runs that tool's
script, the step found by its command; a step on the seeded fixture is not one on the change, and is left out. A job's
log is cut into steps at the lines GitHub begins each step with (steps), not by the step column gh writes beside each
line, which is UNKNOWN STEP on every line when the run's log archive holds no file per step of the job: it holds them
only for a while after the run ends, and in a rerun attempt only for the jobs that ran again. A script with no hit
prints its clean line last (RESULTS copies each); one with hits prints them, then a summary that is not clean. Each
result line is printed once with its job: ok when it is the clean line, NOT when it is another or the step printed
nothing (with the step to read), and MISS when the logs hold fewer of the tool's steps than CI runs (one each; four for
osv-scanner).

Under semgrep's result line, when it is ok, first the Change run (GLOSSARY.md), read from the link of the check whose
log holds that line, `Change run <run>` (the run whose l0-sarif docs/agents/pr-flow.md step 6 compares with the local
one), then each run of main read before the Reference run and passed over, newest first, `passed over main's run <run>
(<head>): <why>` (reference_run), then the Reference run (GLOSSARY.md): `Reference run <run> (<head>): <its result
line>`. When its head is not the merge base of the pull request's head with main (the branch is behind main, or the
merge base's push run has not completed or was passed over), the next line names both, `Reference run <run> is of
<head>, not of the merge base <base> of the pull request's head with main`, and says that the difference of the two
accepted counts and any + or - lines hold what main changed between them as well as the change's own. When its accepted
count is not the pull request's, it downloads the l0-sarif artifact of both runs into a temporary directory and compares
their semgrep.sarif (scripts/semgrep_diff.py's compare): each hit the pull request's holds and the Reference run's does
not, `+ <rule>  <file>:<line>`, then each the other way, `-`, or that no hit differs. When there is no Reference run, or
a gh call for it, for the merge base or a download fails, or a semgrep.sarif cannot be read, a line says so; the runs
passed over come before the line saying there is none, and are not printed when a gh call fails. These lines inform:
none of them changes the exit.

Then the skipped tests of each job that runs pytest: how many (pytest -rs folds one reason's skips into one line,
SKIPPED [n]), and in full every skip no missing tool explains. A reason holding "not installed" (TOOL_NOT_INSTALLED) is
a tool missing on the runner, except in a job that installs the tools (TOOLS_INSTALLED), where no skip is.

Last, each workflow of .github/workflows that a pull request triggers but that has no check on this one (docs-check,
for one, runs only when its paths change), with its jobs and what requires any of them: main's branch protection (gh api
.../branches/main/protection/required_status_checks, returning none when main is not protected) and the active rulesets
of the repository (gh api .../rulesets); a required check that did not run holds the merge.

Exit 0 when every check passed or was skipped, every result line is ok, every skip is a tool not installed, every
job's log was read and no workflow that did not run is required; 1 otherwise, or when the head moved; 2 when gh fails
or cannot be started, but for the calls of the Reference run and of the merge base (above); 130 when interrupted.

GLOSSARY.md terms: Change, Change run, Reference run, Required check, Result line. Not pure: it runs gh, reads the workflow files and
writes the artifacts it downloads into a temporary directory.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import semgrep_diff  # noqa: E402

PASSING = ("pass", "skipping")
NO_CHECK_YET = "no checks reported"  # what gh pr checks says before GitHub has reported any check of the pull request
BRANCH_NOT_PROTECTED = "Branch not protected"  # what gh api says (HTTP 404) when main has no branch protection


class Result(NamedTuple):
    """A tool whose last line step 6 reads: its step's command, how many steps CI runs, and its clean line, which
    `script` prints (`printed` is the part of that print that is the same every run)."""

    tool: str
    command: re.Pattern
    steps: int
    clean: re.Pattern
    script: str
    printed: str


RESULTS = (
    Result("line width", re.compile(r"python3 scripts/line_width\.py\b"), 1,
           re.compile(r"^no added line is wider than \d+ columns$"), "scripts/line_width.py", "no added line is wider than"),
    Result("control characters", re.compile(r"python3 scripts/control_chars\.py\b"), 1,
           re.compile(r"^no control character in what the change adds$"), "scripts/control_chars.py",
           "no control character in what the change adds"),
    Result("gitleaks", re.compile(r"python3 scripts/gitleaks_ci\.py\b"), 1, re.compile(r"^no leaks found$"),
           "scripts/gitleaks_ci.py", "no leaks found"),
    Result("semgrep", re.compile(r"python3 scripts/semgrep_ci\.py --target \. "), 1,
           re.compile(r"^clean: \d+ accepted finding\(s\), 0 untriaged(; \d+ timeout\(s\) \(.+\))?$"), "scripts/semgrep_ci.py",
           "accepted finding(s), 0 untriaged"),
    Result("osv-scanner", re.compile(r"python3 scripts/osv_ci\.py --lockfile "), 4,
           re.compile(r"^no un-ignored known vulnerabilities\b"), "scripts/osv_ci.py", "no un-ignored known vulnerabilities"),
)
SEMGREP = next(result for result in RESULTS if result.tool == "semgrep")  # the scan of this repository
TOOL_NOT_INSTALLED = (re.compile(r"\bnot installed\b"),)  # the skip reasons a tool not installed on the runner explains
TOOLS_INSTALLED = ("tests + mock review",)  # the jobs that install the tools their tests need: no skip there is one
SKIPPED = re.compile(r"^SKIPPED \[(\d+)\] (.+)$")
PYTEST = re.compile(r"\bpytest\b")  # the command of a step that runs the tests
ANSI = re.compile(r"\x1b\[[0-9;]*m")
REFERENCE_RUNS = 10  # how many of main's completed push runs, newest first, are read for the Reference run
SEMGREP_COUNT = re.compile(r"^clean: (\d+) accepted finding\(s\)")  # the accepted count of semgrep's result line
SEMGREP_TIMEOUT = re.compile(r"; \d+ timeout\(s\) ")  # in a result line whose scan dropped the hits of a timeout
JOB_LINK = re.compile(r"/actions/runs/(\d+)/job/(\d+)$")  # a check's link that is a job's: its run and its job
INDENT = "     "  # the lines that belong to the line above them
STEP_RUN = "##[group]Run "  # the first line GitHub writes of each step that runs a command or an action
POST_JOB = ("Post job cleanup.", "Cleaning up orphan processes")  # the first line of each post step, and of the job's end
UNKNOWN_STEP = "UNKNOWN STEP"  # gh's step column on every line of a job whose steps the run's log archive does not name

Step = tuple[str, str, list[str]]  # (job, step, its lines)


def gh_text(gh: str, *args: str) -> str:
    """What gh prints for `args`; CalledProcessError when gh fails, or cannot be started (its error as stderr)."""
    try:
        return subprocess.run([gh, *args], capture_output=True, encoding="utf-8", errors="replace", check=True).stdout
    except OSError as e:
        raise subprocess.CalledProcessError(127, [gh, *args], stderr=str(e)) from e


def gh_json(gh: str, *args: str) -> object:
    """What gh prints for `args`, parsed as JSON; CalledProcessError as gh_text raises it."""
    return json.loads(gh_text(gh, *args))


def steps(log: str) -> list[Step]:
    """(job, step, its lines) of a job's log as gh run view --log writes it, one line per `job<TAB>step<TAB>time text`,
    the time and terminal colours taken off. The steps are cut by the text, whatever the step column says: a step
    begins at each `##[group]Run ` line (STEP_RUN), and at each of the lines GitHub begins a post step or the job's end
    with (POST_JOB), so that neither is read as part of the step before it; the lines before the first such line, and
    those of another job, begin a step too. A step is named by the step column of its first line; a step whose first
    line is a `##[group]Run ` line under UNKNOWN STEP is named by that line's `Run <command>` instead, as gh names a
    step that has no name of its own, and the others under UNKNOWN STEP keep that name."""
    out: list[Step] = []
    for row in log.splitlines():
        job, _, rest = row.partition("\t")
        step, _, text = rest.partition("\t")
        text = ANSI.sub("", text.partition(" ")[2])
        if not out or out[-1][0] != job or text.startswith(STEP_RUN) or text in POST_JOB:
            from_command = step == UNKNOWN_STEP and text.startswith(STEP_RUN)
            out.append((job, text.removeprefix("##[group]") if from_command else step, []))
        out[-1][2].append(text)
    return out


def duration(check: dict) -> str:
    """How long a check ran, as 9s or 2m25s; empty when it has not finished."""
    try:
        start, end = (dt.datetime.fromisoformat(check[k].replace("Z", "+00:00")) for k in ("startedAt", "completedAt"))
    except (KeyError, ValueError, AttributeError):
        return ""
    minutes, seconds = divmod(max(0, int((end - start).total_seconds())), 60)
    return f"{minutes}m{seconds}s" if minutes else f"{seconds}s"


def head_of(gh: str, pr: str) -> str:
    """The SHA of the pull request's head commit."""
    return gh_json(gh, "pr", "view", pr, "--json", "headRefOid")["headRefOid"]


def wait_for_checks(gh: str, pr: str, interval: float) -> tuple[str, list[dict]] | str:
    """(the head, its checks) once none is pending and the head is the one read first; the reason it stopped instead,
    when the head moved. CalledProcessError when gh fails, KeyboardInterrupt when interrupted."""
    head = head_of(gh, pr)
    while True:
        try:
            checks = gh_json(gh, "pr", "checks", pr, "--json", "name,bucket,state,link,workflow,startedAt,completedAt")
            pending = sum(check["bucket"] == "pending" for check in checks)
            waiting = f"{pending} of {len(checks)} checks pending"
        except subprocess.CalledProcessError as e:
            if NO_CHECK_YET not in (e.stderr or ""):
                raise
            pending, waiting = 1, "no check reported yet"
        now = head_of(gh, pr)
        if now != head:
            return f"the head moved from {head} to {now}; run it again for the new head"
        if not pending:
            return head, checks
        print(f"waiting: {waiting}", file=sys.stderr, flush=True)
        time.sleep(interval)


def runs(lines: list[str], command: re.Pattern) -> bool:
    """Whether a step, by its lines, runs a command `command` matches."""
    return bool(lines) and lines[0].startswith(STEP_RUN) and bool(command.search(lines[0]))


def last_line(lines: list[str]) -> str:
    """The last line a step printed, past the lines GitHub adds (##[...]) and blank ones; empty when it printed none."""
    return next((t for t in reversed(lines) if t.strip() and not t.startswith("##[")), "")


def result_lines(logs: list[list[Step]]) -> tuple[list[str], int]:
    """(the lines to print, how many are not ok) of each tool's result lines in the jobs' logs (RESULTS)."""
    out, bad = [], 0
    for result in RESULTS:
        found = [(job, step, last_line(lines)) for log in logs for job, step, lines in log if runs(lines, result.command)]
        for job, step, line in found:
            ok = bool(line) and bool(result.clean.search(line))
            out.append(f"{'ok' if ok else 'NOT':4} {result.tool}  [{job}]  {line or '(the step printed nothing)'}")
            if not ok:
                out.append(f"     read the step: {step}")
                bad += 1
        if len(found) < result.steps:
            out.append(f"MISS {result.tool}  " + (f"{len(found)} of {result.steps} result lines found" if found else
                                                  "no result line in any job log"))
            bad += 1
    return out, bad


def semgrep_lines(log: list[Step]) -> list[str]:
    """The result line of each semgrep step of this repository's scan in a job's log (RESULTS)."""
    return [last_line(lines) for _, _, lines in log if runs(lines, SEMGREP.command)]


def semgrep_clean(line: str) -> re.Match | None:
    """The accepted count of a semgrep result line that is clean (RESULTS), as SEMGREP_COUNT matches it; else None."""
    return SEMGREP_COUNT.match(line) if SEMGREP.clean.search(line) else None


def passed_over(lines: list[str], job: str) -> str | None:
    """Why a job named `job` of a run of main, which printed the semgrep result lines `lines`, does not make the run the
    Reference run (none of them, more than one, one that is not clean, or one naming a timeout); None when it does."""
    if not lines:
        return f"no semgrep result line in its job {job}"
    if len(lines) > 1:
        return f"{len(lines)} semgrep result lines in its job {job}"
    if not semgrep_clean(lines[0]):
        return f"its semgrep result line is not clean: {lines[0]}"
    if SEMGREP_TIMEOUT.search(lines[0]):
        return f"its semgrep result line names a timeout: {lines[0]}"
    return None


def reference_run(gh: str, workflow: str, job: str) -> tuple[list[tuple[dict, str]], tuple[dict, str] | str]:
    """The Reference run (GLOSSARY.md) of a pull request whose semgrep line is in its job named `job` of `workflow`:
    (each run of main read before it and passed over, newest first, with why: passed_over's for its last job named
    `job`, or that it has none; then the run, as gh run list gives it, and its semgrep result line, or the reason there
    is none). CalledProcessError when gh fails."""
    listed = gh_json(gh, "run", "list", "--workflow", workflow, "--branch", "main", "--event", "push", "--status", "completed",
                     "--limit", str(REFERENCE_RUNS), "--json", "databaseId,headSha")
    passed_over_runs = []
    for run in listed:
        jobs = gh_json(gh, "run", "view", str(run["databaseId"]), "--json", "jobs")["jobs"]
        why = f"no job named {job}"
        for found in (j for j in jobs if j["name"] == job):
            lines = semgrep_lines(steps(gh_text(gh, "run", "view", "--job", str(found["databaseId"]), "--log")))
            if (reason := passed_over(lines, job)) is None:
                return passed_over_runs, (run, lines[0])
            why = reason
        passed_over_runs.append((run, why))
    return passed_over_runs, (f"none of main's last {REFERENCE_RUNS} completed push runs of {workflow} has a semgrep result "
                              "line that is clean with no timeout")


def merge_base(gh: str, head: str) -> str:
    """The SHA of the merge base of `head` with main, as GitHub's compare of the two gives it; CalledProcessError when
    gh fails."""
    return gh_text(gh, "api", f"repos/{{owner}}/{{repo}}/compare/main...{head}", "--jq", ".merge_base_commit.sha").strip()


def reference_lines(gh: str, jobs: list[tuple[dict, list[Step]]], head: str) -> list[str]:
    """The lines under semgrep's result line the module's docstring describes, for `jobs` (each check that is a job,
    with its log) of the pull request whose head is `head`; none when the logs hold no semgrep result line, more than
    one, or one that is not clean."""
    found = [(check, line) for check, log in jobs for line in semgrep_lines(log)]
    if len(found) != 1 or not (count := semgrep_clean(found[0][1])):
        return []
    check, _ = found[0]
    change_run = JOB_LINK.search(check["link"])[1]  # the Change run: printed first, and its l0-sarif downloaded below
    change_line = [f"{INDENT}Change run {change_run}"]
    try:
        passed_over_runs, ref = reference_run(gh, check.get("workflow", ""), check["name"])
    except subprocess.CalledProcessError as e:
        return change_line + [f"{INDENT}Reference run: gh {' '.join(e.cmd[1:3])} failed: {(e.stderr or '').strip()}"]
    before_reference = change_line + [f"{INDENT}passed over main's run {r['databaseId']} ({r['headSha'][:12]}): {why}"
                                      for r, why in passed_over_runs]
    if isinstance(ref, str):
        return before_reference + [f"{INDENT}Reference run: {ref}"]
    run, line = ref
    ref_run, ref_head = str(run["databaseId"]), run["headSha"]
    out = before_reference + [f"{INDENT}Reference run {ref_run} ({ref_head[:12]}): {line}"]
    try:
        base = merge_base(gh, head)
    except subprocess.CalledProcessError as e:
        out.append(f"{INDENT}Reference run {ref_run}: the merge base of the pull request's head with main is not known: "
                   f"gh {e.cmd[1]} failed: {(e.stderr or '').strip()}")
    else:
        if base != ref_head:
            out.append(f"{INDENT}Reference run {ref_run} is of {ref_head[:12]}, not of the merge base {base[:12]} of the "
                       "pull request's head with main: the difference of the two accepted counts and any + or - lines hold "
                       "what main changed between them as well as the change's own")
    if count[1] == SEMGREP_COUNT.match(line)[1]:
        return out
    with tempfile.TemporaryDirectory() as tmp:
        sarifs = []
        for name, run_id in (("change", change_run), ("reference", ref_run)):
            try:
                gh_text(gh, "run", "download", run_id, "-n", "l0-sarif", "-D", str(Path(tmp) / name))
            except subprocess.CalledProcessError as e:
                return out + [f"{INDENT}Reference run {ref_run}: gh run download {run_id} failed: {(e.stderr or '').strip()}"]
            sarifs.append(Path(tmp) / name / "semgrep.sarif")
        try:
            c = semgrep_diff.compare(sarifs[1], sarifs[0])
        except ValueError as e:
            return out + [f"{INDENT}Reference run {ref_run}: {str(e).replace(tmp, '<download>')}"]
    diff = [f"{INDENT}+ {rule}  {uri}:{n}" for rule, uri, n in c.only_b] + [f"{INDENT}- {rule}  {uri}:{n}" for rule, uri, n in c.only_a]
    return out + (diff or [INDENT + semgrep_diff.NO_DIFFERENCE])


def skip_lines(log: list[Step]) -> tuple[list[str], int]:
    """(the lines to print, how many skips no missing tool explains) of one job's skipped tests; no line for a job that
    runs no pytest and skips nothing."""
    job = log[0][0]
    skips = [m for _, _, lines in log for line in lines if (m := SKIPPED.match(line))]
    if not skips:
        return ([f"skips  [{job}]  0"] if any(runs(lines, PYTEST) for _, _, lines in log) else []), 0
    tools_missing = job not in TOOLS_INSTALLED
    other = [m[0] for m in skips if not (tools_missing and any(p.search(m[2]) for p in TOOL_NOT_INSTALLED))]
    prefix = f"skips  [{job}]  {sum(int(m[1]) for m in skips)}, "
    if not other:
        return [prefix + "each a tool not installed"], 0
    return [prefix + f"{len(other)} no missing tool explains:", *(f"  {line}" for line in other)], len(other)


def pull_request_workflows(directory: Path) -> list[tuple[str, list[str]]]:
    """(name, the names of its jobs) of each workflow in `directory` a pull request triggers."""
    out = []
    for path in sorted(directory.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        on = data.get("on", data.get(True))  # YAML 1.1 reads a bare `on:` key as True
        triggers = [on] if isinstance(on, str) else list(on or [])
        if {"pull_request", "pull_request_target"} & set(triggers):
            job_names = [job.get("name") or key for key, job in (data.get("jobs") or {}).items()]
            out.append((data.get("name") or path.stem, job_names))
    return out


def required_checks(gh: str) -> list[tuple[str, set[str]]]:
    """(source, the checks it requires) of main's branch protection (none when main is not protected) and of each active
    ruleset of the repository (one disabled, or only evaluated, holds no merge)."""
    out: list[tuple[str, set[str]]] = []
    try:
        protection = gh_json(gh, "api", "repos/{owner}/{repo}/branches/main/protection/required_status_checks")
    except subprocess.CalledProcessError as e:
        if BRANCH_NOT_PROTECTED not in (e.stderr or ""):
            raise
    else:
        contexts = set(protection.get("contexts") or [])
        contexts |= {c["context"] for c in (protection.get("checks") or []) if isinstance(c, dict) and "context" in c}
        out.append(("branch protection (main)", contexts))
    for ruleset in gh_json(gh, "api", "repos/{owner}/{repo}/rulesets"):
        if ruleset.get("enforcement") != "active":
            continue
        rules = gh_json(gh, "api", f"repos/{{owner}}/{{repo}}/rulesets/{ruleset['id']}").get("rules", [])
        out.append((ruleset["name"], {c["context"] for r in rules if r.get("type") == "required_status_checks"
                                      for c in r.get("parameters", {}).get("required_status_checks", [])}))
    return out


def not_run_lines(not_run: list[tuple[str, list[str]]], sources: list[tuple[str, set[str]]]) -> tuple[list[str], int]:
    """(the lines to print, how many are required) of the workflows that did not run."""
    out, bad = [], 0
    for name, job_names in not_run:
        requiring = [source for source, required in sources if required & set(job_names)]
        status = f"required by {', '.join(requiring)}" if requiring else "not required"
        out.append(f"not run  {name} ({', '.join(job_names)})  {status}")
        bad += bool(requiring)
    return out, bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("pr", help="the pull request's number")
    ap.add_argument("--gh", default="gh", help=argparse.SUPPRESS)  # a stand-in gh (tests)
    ap.add_argument("--interval", type=float, default=30, help=argparse.SUPPRESS)  # seconds between polls
    ap.add_argument("--workflows", type=Path, default=ROOT / ".github" / "workflows", help=argparse.SUPPRESS)  # (tests)
    args = ap.parse_args(argv)
    try:
        waited = wait_for_checks(args.gh, args.pr, args.interval)
        if isinstance(waited, str):
            print(f"ERROR: {waited}", file=sys.stderr)
            return 1
        head, checks = waited
        jobs, unread = [], []
        for check in checks:
            if m := JOB_LINK.search(check.get("link", "")):
                try:
                    jobs.append((check, steps(gh_text(args.gh, "run", "view", "--job", m[2], "--log"))))
                except subprocess.CalledProcessError as e:
                    unread.append(f"LOG  {check['name']}  log unavailable: {(e.stderr or '').strip()}")
        logs = [log for _, log in jobs]
        ran = {check.get("workflow") for check in checks}
        not_run = [(name, job_names) for name, job_names in pull_request_workflows(args.workflows) if name not in ran]
        rulesets = required_checks(args.gh) if not_run else []
        results, results_bad = result_lines(logs)
        semgrep_at = next((i + 1 for i, line in enumerate(results) if line.startswith("ok   semgrep  ")), len(results))
        results[semgrep_at:semgrep_at] = reference_lines(args.gh, jobs, head)
    except subprocess.CalledProcessError as e:
        print(f"ERROR: gh {' '.join(e.cmd[1:3])} failed: {(e.stderr or '').strip()}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted while waiting", file=sys.stderr)
        return 130
    print(f"head {head}")
    for check in checks:
        print(f"{check['bucket']:8} {check['name']}  {duration(check)}")
    bad = sum(check["bucket"] not in PASSING for check in checks) + len(unread)
    sections = [(unread, 0), (results, results_bad), *(skip_lines(log) for log in logs if log), not_run_lines(not_run, rulesets)]
    for lines, n in sections:
        for line in lines:
            print(line)
        bad += n
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
