"""Check that each commit of a branch gives in its message the counts scripts/change_counts.py gives for it.

  .venv/bin/python scripts/commit_counts.py --base origin/main   # the commits since the merge base, up to HEAD

docs/agents/pr-flow.md step 3 has a commit that touches a test file or a mutation list give, each on a line of its own,
what scripts/change_counts.py prints for that commit's totals, its first letter capitalised:

  Tests: <n> added, <n> changed, <n> removed
  Mutations: <n> added, <n> changed, <n> removed

and a commit that touches neither give no such line. A commit's counts are change_counts.count over what the commit
adds over its first parent; a commit touches a file when that count names it, so a commit that edits only a
helper of a test file gives its zero lines. A line of the message that starts `Tests:` or `Mutations:` is that kind's
line, whatever follows. The commits read are those `git rev-list --no-merges` gives from the merge base with --base to
--head, oldest first: what a merge adds over its first parent holds the other side's commits too.

It prints a line for each commit whose message is not so, naming the commit and each line that is wrong or missing: with
the line change_counts' total makes where the commit touches a test file or a mutation list, and saying it touches
neither where it does not; or, for a commit with a file that is not YAML or not Python, why scripts/change_counts.py
cannot count it; then a last line of how many commits it read and how many are wrong. Exit 0 when none is, 1 when one
is, 2 when git cannot tell the commits (change_lines.git_error). --worktree is refused: a working tree has no message.
scripts/check_local.py runs it as its check `counts`.

  .venv/bin/python scripts/commit_counts.py --message <file> --git-pid <pid>   # scripts/hooks/commit-msg's run

checks the message in <file> of the commit being made instead (check_message): the same `problems`, for what the index
stages over the parent the commit will have, HEAD's first parent when the git <pid> is a `git commit --amend`
(amending). It prints each problem on stderr, `commit-msg: ` first, and exits 1 when there is one, 0 when there is none
or nothing to count against (a merge, a root commit), 2 when git or change_counts cannot count the commit or the
arguments of <pid> cannot be read.

GLOSSARY.md terms: Mutation list, Change. Not pure: main, read_commits, check_message and message_main run git in the
repository (through change_counts._git), message_main reads the message file, and amending reads /proc or runs ps;
problems and parent_of_commit are pure.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import change_counts
from change_lines import git_error, parse_args

WORDS = {"tests": "Tests", "mutations": "Mutations"}  # change_counts' total, to the word its line in a message starts with
COUNT_LINE = re.compile(r"^(Tests|Mutations):.*$", re.MULTILINE)
NONE_TOUCHED = "the commit touches no test file or mutation list"


def problems(message: str, touched: bool, totals: dict[str, str]) -> list[str]:
    """What is wrong with a commit's `message`, given whether the commit touches a test file or a mutation list and
    change_counts' `totals` for it: each kind's line that is not `<Kind>: <total>`, or is missing where the commit
    touches one; each such line where it touches neither. Empty when the message is so."""
    given: dict[str, list[str]] = {word: [] for word in WORDS.values()}
    for m in COUNT_LINE.finditer(message):
        given[m[1]].append(m[0].rstrip())
    found = []
    for kind, word in WORDS.items():
        said, line = " and ".join(f'"{line}"' for line in given[word]), f"{word}: {totals[kind]}"
        if not touched:
            if said:
                found.append(f"the message says {said}, but {NONE_TOUCHED}")
        elif not said:
            found.append(f'the message has no "{line}" line')
        elif given[word] != [line]:
            found.append(f'the message says {said}, not "{line}"')
    return found


def read_commits(a: argparse.Namespace) -> tuple[int, list[str]]:
    """(the number of commits read, a line for each whose message is not as `problems` asks, or whose counts
    change_counts.count cannot give, its short SHA first)."""
    git = change_counts._git
    base = git(a, "merge-base", a.base, a.head).strip()
    commits = git(a, "rev-list", "--no-merges", "--reverse", f"{base}..{a.head}").split()
    found = []
    for sha in commits:
        own = argparse.Namespace(**{**vars(a), "base": f"{sha}^1", "head": sha, "worktree": False})
        try:
            lines, totals = change_counts.count(own)
        except ValueError as e:
            found.append(f"{sha[:7]}: scripts/change_counts.py cannot count it: {e}")
            continue
        wrong = problems(git(a, "log", "-1", "--format=%B", sha), bool(lines), totals)
        if wrong:
            found.append(f"{sha[:7]}: {'; '.join(wrong)}")
    return len(commits), found


AMEND = {"--am", "--ame", "--amen", "--amend"}  # git commit takes an unambiguous prefix; --a is also a prefix of --all, --author and --allow-empty


def amending(pid: int) -> bool:
    """Whether the git process `pid`, the one running scripts/hooks/commit-msg, is a `git commit --amend`: an argument
    of its own that is `--amend` or a prefix git takes for it. Read from /proc/<pid>/cmdline, whose arguments are NUL
    apart, so a -m message is one argument, read as the option only when it is the whole of `--amend` or a prefix git
    takes for it; where there is no /proc, from `ps -o args=`, whose arguments are space apart, so a -m message holding
    the word `--amend` reads as an amend there. OSError when neither can be read."""
    try:
        args = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace").split("\0")
    except OSError:
        out = subprocess.run(["ps", "-o", "args=", "-p", str(pid)], capture_output=True, encoding="utf-8", errors="replace")
        if out.returncode != 0 or not out.stdout.strip():
            raise OSError(f"cannot read the arguments of process {pid} (no /proc, and ps gave none)") from None
        args = out.stdout.split()
    return any(arg in AMEND for arg in args)


def parent_of_commit(amend: bool) -> str:
    """The parent the commit being made will have: HEAD, or for an amend HEAD's first parent."""
    return "HEAD^1" if amend else "HEAD"


def check_message(message: str, repo: Path, amend: bool) -> list[str]:
    """What `problems` finds wrong with `message`, the message of the commit being made in `repo`, counted on what the
    index stages over `parent_of_commit`. Empty while a merge is being committed (MERGE_HEAD is there) and for an amend
    of a merge (HEAD has a second parent), as read_commits reads no merge either, and for a root commit or an amend of
    one, which has no such parent to count against."""
    a = argparse.Namespace(repo=repo, base=parent_of_commit(amend), head="HEAD", worktree=False, index=True)

    def verifies(ref: str) -> bool:
        try:
            change_counts._git(a, "rev-parse", "-q", "--verify", ref)
        except subprocess.CalledProcessError:
            return False
        return True

    if verifies("MERGE_HEAD") or (amend and verifies("HEAD^2")) or not verifies(f"{a.base}^{{commit}}"):
        return []
    lines, totals = change_counts.count(a)
    return problems(message, bool(lines), totals)


def message_main(argv: list[str]) -> int:
    """scripts/hooks/commit-msg's run: --message, the file git hands the hook, and --git-pid, the git that runs it,
    whose arguments say whether the commit is an amend (`amending`)."""
    ap = argparse.ArgumentParser(description="check the message of the commit being made")
    ap.add_argument("--message", type=Path, required=True)
    ap.add_argument("--git-pid", type=int, required=True)
    ap.add_argument("--repo", type=Path, default=Path("."), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        amend = amending(a.git_pid)
    except OSError as e:
        print(f"commit-msg: the commit is refused: {e}, so whether it is an amend cannot be told", file=sys.stderr)
        return 2
    a.base = parent_of_commit(amend)
    try:
        wrong = check_message(a.message.read_text(encoding="utf-8", errors="replace"), a.repo, amend)
    except subprocess.CalledProcessError as e:
        print(f"commit-msg: the commit is refused: git failed counting it over {a.base}: {e.stderr.strip()}", file=sys.stderr)
        return 2
    except ValueError as e:
        print(f"commit-msg: the commit is refused: scripts/change_counts.py cannot count it: {e}", file=sys.stderr)
        return 2
    for line in wrong:
        print(f"commit-msg: {line}", file=sys.stderr)
    if wrong:
        print(f"commit-msg: the commit is refused; give the lines of what it stages over {a.base} (docs/agents/pr-flow.md, "
              "step 3)", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if any(arg == "--message" or arg.startswith("--message=") for arg in argv):
        return message_main(argv)
    a = parse_args(__doc__.splitlines()[0], argv)
    if a.worktree:
        print("ERROR: --worktree: a working tree has no message to read", file=sys.stderr)
        return 2
    try:
        read, found = read_commits(a)
    except subprocess.CalledProcessError as e:
        return git_error(e, a)
    for line in found:
        print(line)
    if found:
        print(f"{len(found)} of {read} commits: the counts its message gives are not those scripts/change_counts.py gives")
        return 1
    print(f"{read} commits: each gives the counts scripts/change_counts.py gives, or none where it touches no test file "
          "or mutation list")
    return 0


if __name__ == "__main__":
    sys.exit(main())
