"""Search the files git tracks for each wording given, the search docs/agents/issue-tracker.md, "Every place a rule or
a concept is described", asks of triage, and print each place found under a group decided by its path.

  python3 scripts/wording_search.py [--words] [--] <wording>...

Every argument is a wording but `--words`, `-h`, `--help` and the first `--`, each of the three options spelled out in
full and wherever it stands before that `--`: a wording that starts with `-` (`--body-file`) is searched as given, and
so is `--wor`. Every argument after the first `--` is a wording, `--words` and a second `--` among them.

A wording is found whether it sits on one line or is split:
- in a Python file (a path ending `.py`), across adjacent string literals, which Python joins into one string, with
  nothing but spaces or one line break between them, a prefix (`r`, `f`, `b`, `u` and their pairs) allowed; the boundary
  joins without a space, so it may fall inside a word, and between two words a space or a line break is still needed
  beside it;
- by a line break with the next line's indent and the markers a wrapped line opens with (`>`, `#`, `//`, a block
  comment's `*`): between two words, and between two wide characters (Chinese, say), which a wrapped line breaks with no
  space; a line break inside an English word is not taken for a wrap.
Between the words of a wording (its parts between spaces) the text holds at least one space or line break, but where
both characters beside the space are wide: a Chinese wording's words are the parts the caller parts by spaces, and its
text may hold none. A match does not span a blank line: a gap holds one line break at most, but between words in a
Python file, one for each literal boundary. The match is case-sensitive. Lines are parted at `\n` alone. Each place
prints as `path:line:` and the line's text (cut at WIDTH characters), the line being the one the match starts on, a line
listed once however many matches start on it.

The groups print in this order, each with its count (GROUPS):
- living files: every file the others do not take, `tests/fixtures/` included;
- dated records (GLOSSARY.md, **Dated record**): a file below `docs/` whose name holds a `YYYY-MM-DD` date, and a
  version row of `docs/CHANGELOG.md` (a line opening `| YYYY-MM-DD | v`), the rest of that file, its "版本規則"
  included, being living;
- ADRs: `docs/adr/`;
- built files: the single-file report and its HTML edition (`docs/GSMD-RPT-*.md`, `.html`) and the workbench demo page
  (`docs/workbench/index.html`), each rebuilt from other files by a script of scripts/.
A path is taken by the first of ADRs, built files and dated records that holds it, so a built file whose name holds
digits like a date is a built file. A line's text decides nothing, but a CHANGELOG line's being a version row.

--words also lists, under a heading of its own, each joined unit that holds every word of the wording but not the
whole of it, at the unit's first line, a line listed once. A joined unit is a paragraph of a Markdown file (the lines
between blank lines); a string of a Python file (an f-string whole) with the literals adjacent to it, or a block of
comments on consecutive lines; a line of any other file.

The files are those `git ls-files` lists in the working directory's repository, read from its root and named by their
paths from it, wherever below the root it runs: text files alone, one holding a NUL byte or not UTF-8 left out, and one
git lists that the working tree no longer holds. Exit 0 when the search ran, whether it found anything or not; 2 on a
usage error, such as no wording (argparse), as with `--words` or `--` alone.

GLOSSARY.md terms: Dated record. It follows no ADR. Pure, except that main runs git, reads the files git lists and prints.
"""

from __future__ import annotations

import argparse
import functools
import io
import re
import subprocess
import sys
import tokenize
import unicodedata
from pathlib import Path, PurePosixPath

LIVING = "living files"
DATED = "dated records"
ADR = "ADRs"
BUILT = "built files"
GROUPS = (LIVING, DATED, ADR, BUILT)  # the order they print in
OPTIONS = ("--words", "-h", "--help")  # main's parser's options, no wording except after a `--`; the two change together
WIDTH = 160  # of a place's text as it prints
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_VERSION_ROW = re.compile(r"^\| \d{4}-\d{2}-\d{2} \| v\d")
# rebuilt from other files by a script: the single-file report and its HTML edition (scripts/build_report.py,
# scripts/build_html.py) and the workbench demo page (scripts/build_workbench_demo.py)
_BUILT = ("docs/GSMD-RPT-*.md", "docs/GSMD-RPT-*.html", "docs/workbench/index.html")

# a line break, the next line's indent, and the markers a wrapped line may open with: a quote (>), a comment (#, //) or a
# block comment's star (*)
_BREAK = r"[ \t]*\n[ \t]*(?:(?:>|#+|//|\*)[ \t]*)*"
# the end of a Python string literal and the start of the one adjacent to it, which Python joins into one string
_LITERAL = r"[\"'][ \t]*(?:\n[ \t]*)?[rRbBuUfF]{0,2}[\"']"
_FSTRING_START = getattr(tokenize, "FSTRING_START", None)  # Python 3.12 and later tokenize an f-string in parts
_FSTRING_END = getattr(tokenize, "FSTRING_END", None)


def _wide(ch: str) -> bool:
    """Whether `ch` is East Asian wide or fullwidth (Chinese, say)."""
    return unicodedata.east_asian_width(ch) in "WF"


@functools.cache
def _pattern(wording: str, python: bool) -> re.Pattern[str]:
    """`wording` as a pattern that also matches it split, as the module's docstring says: a literal boundary (in Python
    source, `python`) anywhere, joining without a space; a line break between two wide characters; and between words, at
    least one space or line break beside any literal boundaries, but none where both characters beside the space are
    wide. No match spans a blank line: a gap holds one line break at most, but between words in Python source, where
    each literal boundary may hold one."""
    literal = f"(?:{_LITERAL})" if python else "(?!)"
    within = f"(?:{literal})?"
    wide_gap = f"(?:{_BREAK}|{literal})?"
    space = f"(?:{literal})*(?:[ \\t]+|{_BREAK})(?:[ \\t]|{literal})*"
    out, prev, spaced = [], "", False
    for ch in wording:
        if ch.isspace():
            spaced = bool(prev)
            continue
        if prev:
            both_wide = _wide(prev) and _wide(ch)
            out.append((f"[ \\t]*{wide_gap}[ \\t]*" if both_wide else space) if spaced
                       else (wide_gap if both_wide else within))
        out.append(re.escape(ch))
        prev, spaced = ch, False
    return re.compile("".join(out))


def find(text: str, path: str, wording: str) -> list[int]:
    """The 1-based line of the start of each match of `wording` in `text`, the text of the file `path` (a Python file
    when it ends `.py`), lines parted at `\\n` alone."""
    return [text.count("\n", 0, m.start()) + 1 for m in _pattern(wording, path.endswith(".py")).finditer(text)]


def group_of(path: str, line: str | None = None) -> str:
    """The group of a place found at `path`, decided by the path alone, but for docs/CHANGELOG.md, whose version rows
    (`line`, the line found) are dated records and whose other lines are living."""
    pure = PurePosixPath(path)
    if path.startswith("docs/adr/"):
        return ADR
    if any(pure.match(glob) for glob in _BUILT):
        return BUILT
    if path == "docs/CHANGELOG.md":
        return DATED if line is not None and _VERSION_ROW.match(line) else LIVING
    if path.startswith("docs/") and _DATE.search(pure.name):
        return DATED
    return LIVING


def _python_units(text: str) -> list[tuple[int, str]]:
    """The joined units of Python source: each string (an f-string whole) with the literals adjacent to it, each block
    of comments on consecutive lines. Source that does not tokenize is read a line at a time."""
    starts = [0]
    for line in text.split("\n"):
        starts.append(starts[-1] + len(line) + 1)

    def offset(pos: tuple[int, int]) -> int:
        return starts[pos[0] - 1] + pos[1]

    units: list[tuple[int, str]] = []
    run: list[tuple[int, tuple[int, int], tuple[int, int]]] = []  # (token type, start, end) of a string or a comment
    depth, fstring_start = 0, (0, 0)

    def close() -> None:
        if run:
            units.append((run[0][1][0], "\n".join(text[offset(a):offset(b)] for _, a, b in run)))
            run.clear()

    def add(kind: int, start: tuple[int, int], end: tuple[int, int]) -> None:
        joins = run and run[-1][0] == kind and (kind == tokenize.STRING or start[0] == run[-1][2][0] + 1)
        if not joins:
            close()
        run.append((kind, start, end))

    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == _FSTRING_START:
                depth, fstring_start = depth + 1, tok.start if depth == 0 else fstring_start
            elif tok.type == _FSTRING_END:
                depth -= 1
                if depth == 0:
                    add(tokenize.STRING, fstring_start, tok.end)
            elif depth or tok.type in (tokenize.NL, tokenize.INDENT, tokenize.DEDENT):
                continue
            elif tok.type in (tokenize.STRING, tokenize.COMMENT):
                add(tok.type, tok.start, tok.end)
            else:
                close()
        close()
    except (tokenize.TokenError, SyntaxError):
        return _line_units(text)
    return units


def _paragraph_units(text: str) -> list[tuple[int, str]]:
    """The paragraphs of a Markdown file: the runs of lines between blank lines."""
    units, start, lines = [], 0, []
    for n, line in enumerate(text.split("\n"), 1):
        if line.strip():
            start = start or n
            lines.append(line)
        elif lines:
            units.append((start, "\n".join(lines)))
            start, lines = 0, []
    if lines:
        units.append((start, "\n".join(lines)))
    return units


def _line_units(text: str) -> list[tuple[int, str]]:
    """The lines of any other file, each a unit."""
    return list(enumerate(text.split("\n"), 1))


def units(text: str, path: str) -> list[tuple[int, str]]:
    """The joined units of the file `path`, each as its first line and its text: a Markdown file's paragraphs, a Python
    file's strings (each with the literals adjacent to it) and comment blocks, any other file's lines."""
    if path.endswith(".md"):
        return _paragraph_units(text)
    if path.endswith(".py"):
        return _python_units(text)
    return _line_units(text)


def apart(text: str, path: str, wording: str) -> list[int]:
    """The first line of each joined unit of `text`, the text of the file `path`, that holds every word of `wording`
    (its parts between spaces) and not the whole of it, in the order of the units."""
    python = path.endswith(".py")
    words = [_pattern(word, python) for word in wording.split()]
    whole = _pattern(wording, python)
    return [start for start, unit in units(text, path) if all(w.search(unit) for w in words) and not whole.search(unit)]


def tracked_texts() -> list[tuple[str, str]]:
    """Each file git tracks, as its path from the repository's root and its text, the repository being the working
    directory's: the text files alone. A file holding a NUL byte or not UTF-8 is left out, and so is one git lists that
    the working tree no longer holds (or holds as a directory)."""
    root = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, check=True, text=True,
                               encoding="utf-8", errors="replace").stdout.strip())
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    texts = []
    for path in sorted(p for p in listed.decode("utf-8").split("\0") if p):
        try:
            data = (root / path).read_bytes()
        except OSError:
            continue
        if b"\0" in data:
            continue
        try:
            texts.append((path, data.decode("utf-8")))
        except UnicodeDecodeError:
            continue
    return texts


def _place(path: str, n: int, lines: list[str]) -> str:
    """One place, as it prints: `path:line:` and the text of line `n` of `lines`, cut at WIDTH characters."""
    text = lines[n - 1].strip()
    return f"  {path}:{n}: {text if len(text) <= WIDTH else text[:WIDTH] + '…'}"


def _options_first(argv: list[str]) -> list[str]:
    """The arguments of `argv` for main's parser: those before `argv`'s first `--` that are OPTIONS, spelled out in full,
    then `--`, then the others before it and every argument after it, each group in its order, that first `--` left out.
    Argparse then reads every argument after the `--` it puts in as a wording, one that starts with `-` too."""
    end = argv.index("--") if "--" in argv else len(argv)
    options = [a for a in argv[:end] if a in OPTIONS]
    return [*options, "--", *(a for a in argv[:end] if a not in OPTIONS), *argv[end + 1:]]


def main(argv: list[str] | None = None) -> int:
    """Print the places of each wording, grouped, and with --words the units its words are apart in."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("wordings", nargs="+", metavar="wording")
    parser.add_argument("--words", action="store_true",
                        help="also list each joined unit that holds every word of a wording but not the whole of it")
    args = parser.parse_args(_options_first(sys.argv[1:] if argv is None else argv))
    texts = [(path, text, text.split("\n")) for path, text in tracked_texts()]
    for wording in args.wordings:
        found: dict[str, list[str]] = {g: [] for g in GROUPS}
        words_apart: list[str] = []
        for path, text, lines in texts:
            for n in sorted(set(find(text, path, wording))):
                found[group_of(path, lines[n - 1])].append(_place(path, n, lines))
            if args.words:
                words_apart += [_place(path, n, lines) for n in sorted(set(apart(text, path, wording)))]
        print(f"== {wording}")
        for g in GROUPS:
            print(f"{g} ({len(found[g])})")
            for place in found[g]:
                print(place)
        if args.words:
            print(f"words apart ({len(words_apart)})")
            for place in words_apart:
                print(place)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
