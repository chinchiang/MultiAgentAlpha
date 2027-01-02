"""Seven of the checks CI runs on a pull request and one it does not, before a push, or on request its osv scans or the worktree group, run here.

  .venv/bin/python scripts/check_local.py                     # ruff, line width, control characters, counts, mypy, semgrep, the suite, gitleaks
  .venv/bin/python scripts/check_local.py --only ruff mypy    # some of them
  .venv/bin/python scripts/check_local.py --only osv          # the four osv-scanner scans (the network)
  .venv/bin/python scripts/check_local.py --only worktree     # before a commit, in about two minutes: the working tree
  .venv/bin/python scripts/check_local.py --base origin/main  # the base of the branch's change (default origin/main)

Run it with the dev environment's interpreter: ruff and pytest come from it. Each check writes its whole output to
out/check-local/<UTC time>/<check>.log and the summary names the log of every check that failed, so a failure is
always there to read afterwards; for a failed suite it also names the tests the log's FAILURES and ERRORS sections
head (the short summary of -rs lists skips only). Every check's process runs with this checkout's src/ first on its
PYTHONPATH (what was there follows), so from a git worktree it imports this checkout's mara, not the editable install of
another. Run in a linked worktree that has no .mara-tools, it first links the main checkout's into it and says so
(share_tools), so the tests that need the locked tools run there as in the main checkout. The checks, as
.github/workflows/mara-review.yml runs them, and counts, which it does not:
  ruff      ruff check src tests scripts
  lines     scripts/line_width.py: the lines the commits since the merge base with --base add to Python files and to
            the Markdown files it lists are within 150 columns (CI runs it on a pull request)
  chars     scripts/control_chars.py: what the commits since the merge base with --base add, their lines in every text
            file and their messages, holds no control character (CI runs it on a pull request)
  counts    scripts/commit_counts.py: each commit since the merge base with --base that touches a test file or a
            mutation list gives in its message the counts scripts/change_counts.py gives for it, and no other commit
            gives one (docs/agents/pr-flow.md step 3; scripts/hooks/commit-msg checks each commit so as it is made)
  mypy     python -m mypy from .venv-typecheck: CPython 3.12 with the hash-pinned closure CI installs (the 3.12 dev
            requirements, the build requirements, this package without its dependencies, the typecheck requirements),
            built on first use and again whenever one of those requirement files changes
  semgrep   scripts/semgrep_ci.py --target . --triage tools/semgrep-triage.yaml: L0's scan of the repository with the
            locked semgrep and rules, every finding triaged or the check fails (offline: metrics off, local rules),
            with --timeout SEMGREP_TIMEOUT, a time limit of 30 s on a rule for one file, as CI's step gives it: at
            semgrep's own 5 s it gives up on a rule for some files, and drops that rule's findings in them
  pytest    GITHUB_ACTIONS=true pytest -q -rs (CI colours CLI output), after clearing src/ and tests/ of compiled
            bytecode, which can keep a same-size edit made within a second from taking effect
  gitleaks  scripts/gitleaks_ci.py --event pull_request over the commits since the merge base with --base
Run only when named, as they send package names and versions to api.osv.dev (osv names the four), L0's scans of
the hash-locked closures, each with its own config:
  osv-runtime     scripts/osv_ci.py on the closures this repository installs, with tools/osv-scanner.toml
  osv-model-eval  scripts/osv_ci.py on tools/model-eval-requirements.txt, with tools/osv-model-eval.toml
  osv-cyberseceval  scripts/osv_ci.py on tools/cyberseceval-requirements.txt, with tools/osv-cyberseceval.toml
  osv-semgrep     scripts/osv_ci.py on tools/semgrep-requirements.txt, with tools/osv-semgrep.toml
Run only when named, before the first commit of a change (docs/agents/pr-flow.md step 3), in about two minutes, the group worktree:
  ruff            as above
  lines-worktree  scripts/line_width.py --worktree: the lines the working tree adds to Python files and to the Markdown
                  files it lists over the merge base with --base, committed or not and its untracked files included,
                  are within 150 columns
  chars-worktree  scripts/control_chars.py --worktree: the lines the working tree adds to any text file over the merge
                  base with --base hold no control character
  gitleaks-worktree  scripts/gitleaks_ci.py --worktree: the locked gitleaks has no hit in the lines the working tree adds
                  to any file over the merge base with --base, untracked files included (its scan_worktree says what it
                  reads and what a hit asks); the commit scan gitleaks still runs at step 4
  pytest-worktree tests/test_mutation_lists.py (its docstring says what it checks), tests/test_seams.py (every pointer
                  of tests/SEAMS.md names something that is there), tests/test_subprocess_encoding.py (a call that
                  reads a child process as text reads it as UTF-8) and tests/test_report_scripts.py (the single-file
                  report is what the parts build, its HTML edition what scripts/build_html.py builds from it, and
                  scripts/check_citations.py passes)
  pytest-worktree-311  the same files under CPython 3.11, as CI's 3.11 job runs them (3.11's tokenizer refuses what
                  3.12 accepts: an f-string reusing its quotes), with the interpreter of .venv-py311, built from the 3.11
                  one found (--python311, else python3.11 on PATH, else the one `uv python find 3.11` prints) with
                  tools/dev-requirements.txt, and again whenever that file changes; a `skip` line naming how to give one
                  when none is found, which fails nothing
  semgrep         as above, last as it takes longest (some 90 seconds here): it scans the files as they are, untracked ones
                  included, so a finding in a new file shows before the first commit
Not run here: the whole suite on CPython 3.12 and 3.13, the other repository scanners (trivy, zizmor, csp-evaluator, and
osv-scanner on the seeded fixture), the two mock reviews and the ML-BOM check of mara-review.yml, and docs-check.yml.
When a check that reads the branch's commits (lines, chars, counts, gitleaks) ran and the working tree has changes git
status lists, the summary warns that it did not see them. When the environment of the interpreter running it differs
from the dev requirements of its Python (DEV_REQUIREMENTS: tools/dev-requirements.txt for 3.11, -py312 and -py313 for
3.12 and 3.13), a pin at another version or not installed, the summary warns of each such pin and gives the command that
reinstalls them: ruff and the suite run with its packages, and CI's with the pinned ones. When the change since the
merge base with --base (committed or not, untracked files included) changes a script (a .py file directly under
scripts/), product code (a file under src/), a workflow (a file under .github/workflows/), a locked tool closure's lock
file (a *requirements*.txt directly under tools/) or a dated exception file (tools/osv-*.toml, tools/trivyignore.yaml),
and adds no row to docs/CHANGELOG.md (a row of a version the merge base's has not), the summary warns of each such file:
whether it takes a version is docs/CHANGELOG.md's 版本規則, which a person reads. Exit 0 when every check passed or was
skipped, 1 otherwise, 2 when refused (below); the warnings change neither. Each line of the summary is flushed as it is
printed: a check's result line when the check ends, the rest when the run ends. So a run redirected to a file can be
followed while it goes on. While it goes, a run holds its pid in the file pid of its logs directory, removed when it
ends, whatever its exit, KeyboardInterrupt included; a run killed (SIGTERM, SIGKILL) leaves it, and a pid whose process
has ended stops nothing. The checkout lock in out/check-local.lock covers every log path.
A run refuses with exit 2 if that lock is held. It also checks for a live pid from an older run in a directory beside
its own or the directory itself (under out/check-local/ by default). A live pid also stops it
with `ERROR: the run <dir> is still going (pid <pid>)` (busy); the pre-commit hook's run is refused so while a full run
goes. A run in another checkout, a linked worktree's, is not seen, and on Windows no pid's life is read. A stopped run
is waited for by that pid (docs/agents/pr-flow.md, "Rebuilding a branch").
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from importlib.metadata import distributions
from importlib.util import find_spec
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK_LOCK = ROOT / "out" / "check-local.lock"
TYPECHECK_VENV = ROOT / ".venv-typecheck"
# the 3.12 closure the CI type-check job installs, in its order (the package itself goes in after the first two)
TYPECHECK_REQUIREMENTS = ("tools/dev-requirements-py312.txt", "tools/build-requirements.txt", "tools/typecheck-requirements.txt")
RUFF_PATHS = ("src", "tests", "scripts")


def _pip(python: Path, *args: str) -> None:
    subprocess.run([str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *args], cwd=ROOT, check=True)


def _pinned_venv(venv: Path, requirements: tuple[str, ...], base: str, install: Callable[[Path], None]) -> Path:
    """The interpreter of `venv`, built from the interpreter `base` and `install`ed (given the venv's interpreter), or
    rebuilt so when a file of `requirements` (paths relative to ROOT, or absolute) changed: a stamp of their hash."""
    stamp = venv / "requirements.sha256"
    digest = hashlib.sha256(b"".join((ROOT / r).read_bytes() for r in requirements)).hexdigest()
    python = venv / "bin" / "python"
    if python.exists() and stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == digest:
        return python
    shutil.rmtree(venv, ignore_errors=True)
    subprocess.run([base, "-m", "venv", str(venv)], check=True)
    install(python)
    stamp.write_text(digest + "\n", encoding="utf-8")
    return python


def typecheck_python(python312: str) -> Path:
    """The interpreter of .venv-typecheck, built (or rebuilt, when a requirement file changed) from `python312`."""
    def install(python: Path) -> None:
        pinned = ("--require-hashes", "--only-binary=:all:")
        _pip(python, *pinned, "-r", TYPECHECK_REQUIREMENTS[0])
        _pip(python, *pinned, "-r", TYPECHECK_REQUIREMENTS[1])
        _pip(python, "--no-deps", "--no-build-isolation", "-e", ".")
        _pip(python, *pinned, "-r", TYPECHECK_REQUIREMENTS[2])

    return _pinned_venv(TYPECHECK_VENV, TYPECHECK_REQUIREMENTS, python312, install)


PY311_VENV = ROOT / ".venv-py311"
PY311_REQUIREMENTS = "tools/dev-requirements.txt"  # the dev closure CI's CPython 3.11 job installs


class Skipped(Exception):
    """Why a check cannot run here and is left out, not failed: an interpreter it needs is not on this machine."""




def find_python311() -> str | None:
    """A CPython 3.11 interpreter of this machine: python3.11 on PATH, else the one `uv python find 3.11` prints, uv run
    with HOME the account's home directory (the checks run with HOME empty, AGENTS.md, and uv finds the Pythons it
    manages under the real one); None when there is neither."""
    if found := shutil.which("python3.11"):
        return found
    uv = shutil.which("uv")
    if uv is None:
        return None
    env = dict(os.environ)
    if sys.platform != "win32":
        import pwd

        env["HOME"] = pwd.getpwuid(os.getuid()).pw_dir
    cp = subprocess.run([uv, "python", "find", "3.11"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                        env=env)
    return cp.stdout.strip() or None if cp.returncode == 0 else None


def py311_python(python311: str) -> Path:
    """The interpreter of .venv-py311, built (or rebuilt, when PY311_REQUIREMENTS changed) from `python311` with that
    hash-pinned closure."""
    return _pinned_venv(PY311_VENV, (PY311_REQUIREMENTS,), python311,
                        lambda python: _pip(python, "--require-hashes", "--only-binary=:all:", "-r", str(ROOT / PY311_REQUIREMENTS)))


def _worktree_tests_311(a: argparse.Namespace) -> tuple[list[str], dict[str, str], Callable[[], None] | None]:
    """pytest-worktree's test files under .venv-py311's interpreter; Skipped when no CPython 3.11 is found."""
    python311 = a.python311 or find_python311()
    if python311 is None:
        raise Skipped("no CPython 3.11: give --python311, or put python3.11 on PATH (`uv python find 3.11` prints one uv "
                      "manages)")
    return [str(py311_python(python311)), "-m", "pytest", "-q", *WORKTREE_TEST_FILES], {}, _clear_bytecode


def _clear_bytecode() -> None:
    for top in ("src", "tests"):
        for pyc in (ROOT / top).rglob("*.pyc"):
            pyc.unlink(missing_ok=True)


# each check: (argv, extra environment, what to do first)
Check = Callable[[argparse.Namespace], tuple[list[str], dict[str, str], Callable[[], None] | None]]
# L0's osv-scanner scans of the hash-locked closures, as .github/workflows/mara-review.yml runs them but --report
OSV_SCANS = {
    "osv-runtime": ("--lockfile", "tools/bootstrap-requirements.txt", "--lockfile", "tools/dev-requirements.txt",
                    "--lockfile", "tools/dev-requirements-py312.txt", "--lockfile", "tools/dev-requirements-py313.txt",
                    "--lockfile", "tools/typecheck-requirements.txt", "--lockfile", "tools/build-requirements.txt",
                    "--lockfile", "tools/desktop-requirements.txt", "--config", "tools/osv-scanner.toml"),
    "osv-model-eval": ("--lockfile", "tools/model-eval-requirements.txt", "--config", "tools/osv-model-eval.toml"),
    "osv-cyberseceval": ("--lockfile", "tools/cyberseceval-requirements.txt", "--config", "tools/osv-cyberseceval.toml"),
    "osv-semgrep": ("--lockfile", "tools/semgrep-requirements.txt", "--config", "tools/osv-semgrep.toml"),
}


def _osv(name: str) -> Check:
    return lambda a: ([sys.executable, str(ROOT / "scripts" / "osv_ci.py"), *OSV_SCANS[name], "--report", str(a.logs / f"{name}.sarif")],
                      {}, None)


# pytest-worktree's, under both interpreters
WORKTREE_TEST_FILES = ("tests/test_mutation_lists.py", "tests/test_seams.py", "tests/test_subprocess_encoding.py",
                       "tests/test_report_scripts.py")
SEMGREP_TIMEOUT = 30  # seconds the semgrep check below gives semgrep on a rule for one file (the docstring says why)
CHECKS: dict[str, Check] = {
    "ruff": lambda a: ([sys.executable, "-m", "ruff", "check", *RUFF_PATHS], {}, None),
    "lines": lambda a: ([sys.executable, str(ROOT / "scripts" / "line_width.py"), "--base", a.base], {}, None),
    "chars": lambda a: ([sys.executable, str(ROOT / "scripts" / "control_chars.py"), "--base", a.base], {}, None),
    "counts": lambda a: ([sys.executable, str(ROOT / "scripts" / "commit_counts.py"), "--base", a.base], {}, None),
    "mypy": lambda a: ([str(typecheck_python(a.python312)), "-m", "mypy"], {}, None),
    "pytest": lambda a: ([sys.executable, "-m", "pytest", "-q", "-rs"], {"GITHUB_ACTIONS": "true"},
                         _clear_bytecode),
    "semgrep": lambda a: ([sys.executable, str(ROOT / "scripts" / "semgrep_ci.py"), "--target", ".", "--report",
                           str(a.logs / "semgrep.sarif"), "--triage", "tools/semgrep-triage.yaml",
                           "--timeout", str(SEMGREP_TIMEOUT)], {}, None),
    "gitleaks-worktree": lambda a: ([sys.executable, str(ROOT / "scripts" / "gitleaks_ci.py"), "--worktree", "--base", a.base,
                                     "--source", str(ROOT)], {}, None),
    "lines-worktree": lambda a: ([sys.executable, str(ROOT / "scripts" / "line_width.py"), "--base", a.base, "--worktree"], {}, None),
    "chars-worktree": lambda a: ([sys.executable, str(ROOT / "scripts" / "control_chars.py"), "--base", a.base, "--worktree"], {}, None),
    "pytest-worktree": lambda a: ([sys.executable, "-m", "pytest", "-q", *WORKTREE_TEST_FILES], {}, _clear_bytecode),
    "pytest-worktree-311": _worktree_tests_311,
    "gitleaks": lambda a: ([sys.executable, str(ROOT / "scripts" / "gitleaks_ci.py"), "--base", a.base, "--head", "HEAD",
                            "--event", "pull_request", "--report", str(a.logs / "gitleaks.sarif")], {}, None),
    **{name: _osv(name) for name in OSV_SCANS},
}
DEFAULT_CHECKS = ("ruff", "lines", "chars", "counts", "mypy", "semgrep", "pytest", "gitleaks")  # the osv scans need the network: by name
OSV_CHECKS = tuple(OSV_SCANS)
# the working tree, before a commit: by name
WORKTREE_CHECKS = ("ruff", "lines-worktree", "chars-worktree", "gitleaks-worktree", "pytest-worktree", "pytest-worktree-311", "semgrep")
GROUPS = {"osv": OSV_CHECKS, "worktree": WORKTREE_CHECKS}


COMMIT_CHECKS = ("lines", "chars", "counts", "gitleaks")  # the checks that read the branch's commits, not the working tree


def uncommitted(root: Path) -> list[str]:
    """The changes `git status --porcelain` lists under `root`, tracked and untracked; why git could not tell, if so."""
    cp = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return cp.stdout.splitlines() if cp.returncode == 0 else [f"git status failed: {cp.stderr.strip()}"]


def share_tools(root: Path) -> str:
    """Link the main checkout's .mara-tools into `root` when `root` is a linked worktree of it that has none, as
    scripts/mutate.py --base links it into the worktree it makes, so that the tests that look for the locked tools at
    the checkout's own .mara-tools (tests/locked_tools.py) run there; the line saying so, empty when nothing is linked.
    The main checkout is the parent of the repository's common git directory, as scripts/hooks/pre-commit finds it; a
    `root` that has a .mara-tools (or a link of that name), that is the main checkout, or whose main checkout has none or
    git cannot name, is left as it is."""
    tools = root / ".mara-tools"
    if os.path.lexists(tools):
        return ""
    cp = subprocess.run(["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                        capture_output=True, text=True, encoding="utf-8", errors="replace")
    if cp.returncode != 0:
        return ""
    main = Path(cp.stdout.strip()).parent
    if not (main / ".mara-tools").is_dir():
        return ""
    tools.symlink_to(main / ".mara-tools")
    return f"linked {tools} to the main checkout's {main / '.mara-tools'}"


DEV_REQUIREMENTS = {(3, 11): "tools/dev-requirements.txt", (3, 12): "tools/dev-requirements-py312.txt",
                    (3, 13): "tools/dev-requirements-py313.txt"}  # the hash-locked dev requirements of each Python


def lock_drift(lock: Path, held: dict[str, str]) -> list[str]:
    """Each pin of the hash-locked `lock` that `held` ({canonical name: version} of an environment) does not hold at its
    version, as `<name> <version> (lock <pinned>)` or `<name> not installed (lock <pinned>)`, in the lock's order; what
    `held` holds beyond the pins (the editable mara, the build tools) is none."""
    from advisory_facts import read_lock  # imports packaging, as venv_drift does: see there

    drift = []
    for name, (pinned, _) in read_lock(lock).items():
        if held.get(name) != pinned:
            drift.append(f"{name} {held[name] if name in held else 'not installed'} (lock {pinned})")
    return drift


def venv_drift(version: tuple[int, int] | None = None, held: dict[str, str] | None = None) -> tuple[str | None, list[str]]:
    """(the dev requirements of DEV_REQUIREMENTS a Python of `version` is held to, their lock_drift against `held`): by
    default this interpreter's version and the distributions it finds on its path (importlib.metadata), one with no name
    left out. (None, []) for a Python with none."""
    # packaging is imported here, not at the top: scripts/osv_watch.py imports OSV_SCANS from this module in a job that
    # installs tools/bootstrap-requirements.txt alone (.github/workflows/osv-watch.yml), which holds no packaging
    # (tests/test_check_local.py::test_check_local_imports_at_its_top_only_what_the_osv_watch_job_installs)
    from packaging.utils import canonicalize_name

    lock = DEV_REQUIREMENTS.get(version or sys.version_info[:2])
    if lock is None:
        return None, []
    if held is None:
        held = {canonicalize_name(d.metadata["Name"]): d.version for d in distributions() if d.metadata["Name"]}
    return lock, lock_drift(ROOT / lock, held)


def reinstall(lock: str, pip: bool | None = None) -> str:
    """The command that installs the pins of `lock` (a path relative to ROOT, given absolute, so it runs from any
    directory) into this interpreter's environment: pip's, as README.md gives it, when the environment holds pip (`pip`
    None: whether it does), else uv's, for an environment uv built without pip."""
    if pip is None:
        pip = find_spec("pip") is not None
    if pip:
        return f"{sys.executable} -m pip install --require-hashes --only-binary=:all: -r {ROOT / lock}"
    return f"uv pip install --python {sys.executable} --require-hashes --only-binary=:all: -r {ROOT / lock}"


# A change of one may take a version (docs/CHANGELOG.md, 版本規則): a script, product code or a workflow; a locked tool
# closure's lock file or a dated exception file, the closure's .in not among them.
VERSIONED = re.compile(r"scripts/[^/]+\.py|src/.+|\.github/workflows/.+"
                       r"|tools/[^/]*requirements[^/]*\.txt|tools/osv-[^/]*\.toml|tools/trivyignore\.yaml")
CHANGELOG_VERSION = re.compile(r"^\| \d{4}-\d{2}-\d{2} \| (\S+) \|", re.MULTILINE)  # a row's version, docs/CHANGELOG.md


def unversioned(base: str, root: Path) -> list[str]:
    """The paths of the change since the merge base of `base` and HEAD in `root` (mutate.changed_paths: the commits, the
    working tree and untracked files) that are a script (a .py file directly under scripts/), product code (a file under
    src/), a workflow (a file under .github/workflows/), a locked tool closure's lock file (a *requirements*.txt directly
    under tools/) or a dated exception file (tools/osv-*.toml, tools/trivyignore.yaml), sorted, when docs/CHANGELOG.md
    in the working tree holds no row (`| <date> | <version> | ...`) of a version it does not hold at that merge base;
    empty when it holds one. A row whose text the change rewrites, its version left as it was, adds none. ValueError,
    naming the git command and what it said, when git fails."""
    from mutate import changed_paths  # mutate imports packaging at its top: see venv_drift

    cp = subprocess.run(["git", "-C", str(root), "merge-base", base, "HEAD"], capture_output=True, text=True,
                        encoding="utf-8", errors="replace")
    if cp.returncode != 0:
        raise ValueError(f"git merge-base {base} HEAD: {cp.stderr.strip()}")
    merge_base = cp.stdout.strip()
    paths = sorted(p for p in changed_paths(merge_base, root) if VERSIONED.fullmatch(p))
    if not paths:
        return []
    then = subprocess.run(["git", "-C", str(root), "show", f"{merge_base}:docs/CHANGELOG.md"], capture_output=True,
                          text=True, encoding="utf-8", errors="replace").stdout  # empty when the file was not there
    now_file = root / "docs" / "CHANGELOG.md"
    now = now_file.read_text(encoding="utf-8") if now_file.is_file() else ""
    added = set(CHANGELOG_VERSION.findall(now)) - set(CHANGELOG_VERSION.findall(then))
    return [] if added else paths


def check_env(extra: dict[str, str]) -> dict[str, str]:
    """The environment of a check's process: ours and `extra`, with this checkout's src/ first on PYTHONPATH and any PYTHONPATH
    of ours or `extra`'s after it. The dev environment's `mara` is an editable install of one checkout; run from another (a git
    worktree), a child would otherwise import that checkout's code."""
    env = {**os.environ, **extra}
    inherited = [env["PYTHONPATH"]] if env.get("PYTHONPATH") else []
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), *inherited])
    return env


def run_check(name: str, check: Check, a: argparse.Namespace) -> int | None:
    """Run one check with its whole output (stdout and stderr) in <logs>/<name>.log; its exit code, or None when the
    check raised Skipped (the why is the log's line)."""
    log = a.logs / f"{name}.log"
    with log.open("w", encoding="utf-8") as out:
        try:
            argv, env, first = check(a)
            if first is not None:
                first()
        except Skipped as e:
            out.write(f"{e}\n")
            return None
        except (OSError, subprocess.CalledProcessError) as e:
            out.write(f"could not set up {name}: {e}\n")
            return 1
        out.write("$ " + " ".join(argv) + "\n")
        out.flush()
        return subprocess.run(argv, cwd=ROOT, env=check_env(env), stdout=out, stderr=subprocess.STDOUT).returncode


SECTION = re.compile(r"^={3,} (.+?) ={3,}$")
TEST_HEADER = re.compile(r"^_{3,} (.+?) _{3,}$")  # not the `_ _ _` line between a traceback's frames


def failed_tests(log: str) -> tuple[list[str], list[str]]:
    """(the tests, the errors) a pytest log names in its FAILURES and ERRORS sections, by their section headers: with -rs
    the short summary lists skips only."""
    found: dict[str, list[str]] = {"FAILURES": [], "ERRORS": []}
    section = ""
    for line in log.splitlines():
        if m := SECTION.match(line):
            section = m[1]
        elif (m := TEST_HEADER.match(line)) and section in found:
            found[section].append(m[1])
    return found["FAILURES"], found["ERRORS"]


def _last_line(log: Path) -> str:
    lines = [line for line in log.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    return lines[-1].strip() if lines else ""


def _say(*parts: str) -> None:
    """print, flushed: stdout redirected to a file is block-buffered, so the lines of a run followed from outside could
    stay in the buffer until the run ends."""
    print(*parts, flush=True)


def _alive(pid: int) -> bool:
    """Whether a process `pid` runs (POSIX: on Windows os.kill(pid, 0) sends a Ctrl+C to it, so busy asks nothing
    there)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def busy(logs: Path) -> str:
    """Why a run writing to `logs` is refused: the run of a directory beside `logs`, `logs` itself included (the same
    parent, so the same checkout's out/check-local/ by default), whose pid file names a process still alive, `the run
    <dir> is still going (pid <pid>)`; empty when there is none, and on Windows, where no pid's life is read. A pid
    file whose process has ended stops nothing, nor one removed while it is read (its run ended meanwhile)."""
    if sys.platform == "win32":
        return ""
    for pid_file in sorted(logs.parent.glob("*/pid")):
        try:
            pid = pid_file.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            continue
        if pid.isdigit() and _alive(int(pid)):
            return f"the run {pid_file.parent} is still going (pid {pid})"
    return ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", action="extend", nargs="+", choices=[*CHECKS, *GROUPS], default=None,
                    help="the checks to run, the eight by default; osv: its four scans; worktree: the seven of the working tree; repeats")
    ap.add_argument("--base", default="origin/main",
                    help="lines, chars, counts, gitleaks: the commits since the merge base with this; lines-worktree, chars-worktree, "
                         "gitleaks-worktree: the working tree; the version warning: the change since the merge base with this")
    ap.add_argument("--python312", default=shutil.which("python3.12") or "python3.12", help="builds .venv-typecheck")
    ap.add_argument("--python311", default=None,
                    help="builds .venv-py311 for pytest-worktree-311 (default: python3.11 on PATH, else `uv python find 3.11`)")
    ap.add_argument("--logs", type=Path, default=None, help="default: out/check-local/<UTC time>")
    a = ap.parse_args(argv)
    a.only = list(dict.fromkeys(name for given in a.only or DEFAULT_CHECKS for name in GROUPS.get(given, (given,))))
    a.logs = a.logs or ROOT / "out" / "check-local" / dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    CHECK_LOCK.parent.mkdir(parents=True, exist_ok=True)
    # Hold one handle until even the pid has been removed. Never unlink the lock file:
    # another process could otherwise lock a different inode in the same checkout.
    with CHECK_LOCK.open("a+b") as lock:
        try:
            if sys.platform == "win32":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            print(f"ERROR: cannot lock {CHECK_LOCK} for this checkout: {exc}", file=sys.stderr)
            return 2
        return _locked_run(a)


def _locked_run(a: argparse.Namespace) -> int:
    if why := busy(a.logs):  # before the directory is made and any check runs
        print(f"ERROR: {why}", file=sys.stderr)
        return 2
    a.logs.mkdir(parents=True, exist_ok=True)
    pid_file = a.logs / "pid"
    pid_file.write_text(str(os.getpid()), encoding="utf-8")
    try:
        return _run(a)
    finally:
        pid_file.unlink(missing_ok=True)


def _run(a: argparse.Namespace) -> int:
    """The checks of `a.only`, in order, each logged under `a.logs`, then the summary and the warnings; 1 when one
    failed, else 0."""
    shared = share_tools(ROOT)  # before any check: a linked worktree's tests then find the locked tools
    if shared:
        _say(shared)
    failed = []
    width = max(8, *map(len, a.only))  # the names line up; the eight default ones are 8 wide at most
    for name in a.only:
        code = run_check(name, CHECKS[name], a)
        log = a.logs / f"{name}.log"
        status = "skip" if code is None else "ok  " if code == 0 else "FAIL"
        _say(f"{status} {name:{width}} {_last_line(log)}")
        if name == "pytest" and status == "FAIL":
            tests, errors = failed_tests(log.read_text(encoding="utf-8", errors="replace"))
            named = ([f"failed tests: {', '.join(tests)}"] if tests else []) + ([f"errors: {', '.join(errors)}"] if errors else [])
            if named:
                _say("  " + "; ".join(named))
        if status == "FAIL":
            failed.append(log)
    for log in failed:
        _say(f"failed: {log}")
    blind = [name for name in a.only if name in COMMIT_CHECKS]
    changes = uncommitted(ROOT) if blind else []
    if changes:
        reads = "it reads" if len(blind) == 1 else "they read"
        _say(f"WARNING: {len(changes)} uncommitted change(s), which {', '.join(blind)} did not see: {reads} the branch's "
             f"commits. Commit them and run --only {' '.join(blind)} to check them.")
    try:
        bare = unversioned(a.base, ROOT)
    except ValueError as e:
        _say(f"WARNING: whether the change since {a.base} takes a version is not known: {e}")
    else:
        if bare:
            _say(f"WARNING: the change since {a.base} changes {', '.join(bare)} and adds no row to docs/CHANGELOG.md: it "
                 f"may take a version (docs/CHANGELOG.md, 版本規則)")
    lock, drift = venv_drift()
    if drift:
        _say(f"WARNING: {sys.prefix} differs from {lock} in {len(drift)} package(s): {', '.join(drift)}. Reinstall them: "
             f"{reinstall(lock)}")
    _say(f"logs: {a.logs}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
