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

GLOSSARY.md terms: Mutation list, Change. Not pure: main and read_commits run git in the repository (through
change_counts._git); problems is pure.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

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


def main(argv: list[str] | None = None) -> int:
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
