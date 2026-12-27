"""Renumber the commit a rebase stopped on, when another PR took its version first (docs/CHANGELOG.md, "## 版本規則").

  git rebase origin/main            # stops on the CHANGELOG's first row (and the version and the demo)
  .venv/bin/python scripts/renumber.py            # takes the next version after main's
  .venv/bin/python scripts/renumber.py --to 0.13.40

It resolves the conflicts the version alone causes: the CHANGELOG keeps both sides' rows, the branch's on top with the
new version; src/mara/__init__.py is main's with the new version; the demo is main's, re-assembled by
scripts/build_workbench_demo.py, which reads mara from this working tree (run it here, not in another worktree). A
minor's version commit (x.y.0) also set the report's cover and rebuilt the report (scripts/version_files.py); for one,
the cover, the report and the HTML edition may conflict too: the cover becomes main's with the new version and the
branch commit's date (version_files.with_cover), and the report and its HTML edition are rebuilt from the parts
(version_files.rebuild_report). A minor is renumbered to a minor only, and a patch to a patch, so a minor needs --to:
the default, the next patch, is refused. Then it finishes the rebase and renumbers the commit message's subject: an
opening "v<old>:", as scripts/version_commit.py writes it, becomes "v<new>:", and the first ", v<old>" of its first line
that a period or the line's end follows becomes ", v<new>" (_subject); other mentions of the old version are left for a
human. git's output is read, and the message written back, as UTF-8 whatever the locale's encoding.

The version commit (GLOSSARY.md) is the branch's last (docs/agents/pr-flow.md, step 3): a rebase that stops on an
earlier one still has commits to apply, and is refused. What it computes about the version commit (the next version, a
row's version, __version__, the demo rebuild) is in scripts/version_files.py, which scripts/version_commit.py shares.

It refuses, changing nothing, a minor renumbered to a patch or a patch to a minor, a minor whose cover has no revision
line in the branch's version commit or in main's, outside a rebase (git leaves REBASE_HEAD behind when one ends, so the
rebase's state directory decides), with more commits still to apply, with a conflict in any other file, without a
CHANGELOG conflict, and when any other file would change otherwise than the branch's commit did (main already holding
part of it, say). Exit 0 once the rebase is finished, 2 when it refuses.

GLOSSARY.md terms: Version commit. Not pure: it writes the version commit's three files (six for a minor), runs the demo
builder, the report builders for a minor, and git, and finishes the rebase.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

from version_files import (
    CHANGELOG,
    COVER,
    DEMO,
    REPORT_FILES,
    ROW_RE,
    VERSION_FILE,
    cover_date,
    is_minor,
    next_version,
    rebuild_demo,
    rebuild_report,
    version_of,
    with_cover,
    with_row_version,
    with_version,
)

CONFLICT_RE = re.compile(r"^<<<<<<< [^\n]*\n(.*?)^=======\n(.*?)^>>>>>>> [^\n]*\n", re.M | re.S)


def _git(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    # core.quotepath=false: the report's file names are not ASCII, and git would quote them in what it lists
    return subprocess.run(["git", "-c", "core.quotepath=false", *args], capture_output=True, encoding="utf-8", check=check)


class Refusal(Exception):
    """A state renumber.py does not handle; nothing has been changed."""


def _version(text: str) -> str:
    if (version := version_of(text)) is None:
        raise Refusal(f"no __version__ in {VERSION_FILE}")
    return version


def _changelog(text: str, target: str) -> str:
    """The CHANGELOG with its one conflict resolved: the branch's row, renumbered, above main's rows."""
    blocks = list(CONFLICT_RE.finditer(text))
    if len(blocks) != 1:
        raise Refusal(f"{CHANGELOG}: expected one conflict at its first row, found {len(blocks)}")
    main_rows, branch_rows = blocks[0].group(1), blocks[0].group(2)
    if len(ROW_RE.findall(branch_rows)) != 1 or branch_rows.count("\n") != 1:
        raise Refusal(f"{CHANGELOG}: the branch's side of the conflict is not one row")
    branch_row = with_row_version(branch_rows, target)
    return text[:blocks[0].start()] + branch_row + main_rows + text[blocks[0].end():]


def _changed_lines(*diff_args: str) -> list[str]:
    out = _git("diff", "--no-color", "--no-ext-diff", *diff_args).stdout.splitlines()
    return sorted(line for line in out if line[:1] in "+-" and not line.startswith(("+++", "---")))


def _drifted(own: set[str]) -> list[str]:
    """The files, other than the version commit's own, whose changes after the rebase are not the branch commit's own."""
    names = (set(_git("diff", "--name-only", "REBASE_HEAD~1", "REBASE_HEAD").stdout.split())
             | set(_git("diff", "--name-only", "--cached", "HEAD").stdout.split())) - own
    return sorted(f for f in names
                  if _changed_lines("REBASE_HEAD~1", "REBASE_HEAD", "--", f) != _changed_lines("--cached", "HEAD", "--", f))


def _subject(message: str, old: str, new: str) -> str:
    """The commit message with its subject renumbered: an opening "v<old>:", as scripts/version_commit.py writes it,
    made "v<new>:", and the first ", v<old>" of its first line that a period or the line's end follows made ", v<new>";
    the rest of the message as it was."""
    first, sep, rest = message.partition("\n")
    first = re.sub(rf"^v{re.escape(old)}:", f"v{new}:", first, count=1)
    return re.sub(rf", v{re.escape(old)}(?=\.|$)", f", v{new}", first, count=1) + sep + rest


def _rebasing() -> bool:
    """Whether a rebase is in progress; REBASE_HEAD alone cannot tell, since git leaves it behind when a rebase ends."""
    return any(Path(_git("rev-parse", "--git-path", d).stdout.strip()).is_dir() for d in ("rebase-merge", "rebase-apply"))


def _commits_left() -> int:
    """How many commits the rebase still has to apply after the one it stopped on."""
    for state, done, total in (("rebase-merge", "msgnum", "end"), ("rebase-apply", "next", "last")):
        d = Path(_git("rev-parse", "--git-path", state).stdout.strip())
        if d.is_dir():
            return int((d / total).read_text()) - int((d / done).read_text())
    return 0


def renumber(target: str | None) -> None:
    root = Path(_git("rev-parse", "--show-toplevel").stdout.strip())
    os.chdir(root)
    if not _rebasing():
        raise Refusal("no rebase in progress: run it where `git rebase origin/main` stopped")
    if left := _commits_left():
        raise Refusal(
            f"the rebase has {left} more commit(s) to apply after the one it stopped on; renumber.py needs that one to be "
            "the branch's last: abort the rebase, move the version commit to the end, and rebase again")
    old = _version(_git("show", f"REBASE_HEAD:{VERSION_FILE}").stdout)
    minor = is_minor(old)  # its version commit also set the cover and rebuilt the report (scripts/version_files.py)
    if target and is_minor(target) != minor:
        raise Refusal(f"v{old} is a {'minor' if minor else 'patch'} and v{target} is not: a version commit is renumbered "
                      "to one of its own kind, as a patch's holds no cover and a minor's does")
    own = {CHANGELOG, VERSION_FILE, DEMO} | (set(REPORT_FILES) if minor else set())
    conflicted = set(_git("diff", "--name-only", "--diff-filter=U").stdout.splitlines())
    if others := sorted(conflicted - own):
        raise Refusal(f"conflicts outside the version's files, resolve them by hand first: {', '.join(others)}")
    if CHANGELOG not in conflicted:
        raise Refusal(f"{CHANGELOG} has no conflict: nothing to renumber")
    if drifted := _drifted(own):
        raise Refusal(f"these files change otherwise than the branch's commit did, check them by hand: {', '.join(drifted)}")
    main_version_file = _git("show", f"HEAD:{VERSION_FILE}").stdout
    target = target or next_version(_version(main_version_file))
    cover = None
    if minor:
        if not is_minor(target):  # the default, the next patch
            raise Refusal(f"v{old} is a minor, whose version commit sets the cover: give --to the minor to take "
                          f"(main is at v{_version(main_version_file)})")
        date = cover_date(_git("show", f"REBASE_HEAD:{COVER}").stdout)
        cover = with_cover(_git("show", f"HEAD:{COVER}").stdout, target, date) if date else None
        if cover is None:
            raise Refusal(f"{COVER}: no revision line in the branch's version commit or in main's, to renumber")

    (root / CHANGELOG).write_text(_changelog((root / CHANGELOG).read_text(encoding="utf-8"), target), encoding="utf-8")
    (root / VERSION_FILE).write_text(with_version(main_version_file, target), encoding="utf-8")
    if DEMO in conflicted:  # the builder re-assembles the page it reads: give it main's (in a rebase, "ours")
        _git("checkout", "--ours", DEMO)
    rebuild_demo(root)
    _git("add", CHANGELOG, VERSION_FILE, DEMO)
    if cover is not None:  # main's cover at the new version and the branch's date; the report rebuilt from the parts
        (root / COVER).write_text(cover, encoding="utf-8")
        rebuild_report(root)
        _git("add", *REPORT_FILES)

    message = _git("log", "-1", "--format=%B", "REBASE_HEAD").stdout
    env = {k: v for k, v in os.environ.items() if k != "GIT_EDITOR"}
    subprocess.run(["git", "-c", "core.editor=true", "rebase", "--continue"],
                   capture_output=True, encoding="utf-8", check=True, env=env)
    renamed = _subject(message, old, target)
    if renamed != message:
        subprocess.run(["git", "commit", "-q", "--amend", "-F", "-"], input=renamed, encoding="utf-8", check=True)
    print(f"renumber: v{old} -> v{target}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--to", help="the version to take (default: main's version plus one)")
    args = ap.parse_args(argv)
    try:
        renumber(args.to)
    except Refusal as e:
        print(f"renumber: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
