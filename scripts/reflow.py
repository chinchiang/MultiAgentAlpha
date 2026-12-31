"""Rewrap the one paragraph of a Markdown file or Python docstring that holds a phrase, greedily at a width, keeping its indent and its words.

  .venv/bin/python scripts/reflow.py <file.md|file.py> --containing <phrase> [--lines <a>-<b> | --from <a>] [--width 120]

For a paragraph an edit left ragged (docs/agents/pr-flow.md, step 3): the repository wraps by hand (CODING_STANDARDS.md,
"Lines are wrapped by hand"), and this rewraps one paragraph (or a slice of it), not a whole file.

The phrase must be on one line of the file, and that line not in a code fence, nor a table row (`|`), a heading (`#` to
`######` then a space or the line's end), a block quote (`>`), an HTML line (`<`), a thematic break (three or more of
`-`, `*` or `_`, spaces between them allowed) or a setext underline (a line of `=` or of `-`; one of `-` alone may be
either), nor, as GLOSSARY.md writes an entry, a line of its term alone (`**Mutant**:`, `**Reviewer round**:`) or one of
its fields (`_Avoid_:`, `_中文_:`, one word between underscores then a colon). A line that starts with `<` is an HTML line
where it starts an HTML block that CommonMark lets interrupt a paragraph (its kinds 1 to 6: `<pre`, `<script`, `<style`
or `<textarea`, then a space, a tab, `>` or the line's end; `<!--`; `<?`; `<!` and a letter; `<![CDATA[`, in capitals;
`<` or `</` and a block tag name, `div`, `p`, `base` and the others of HTML_INTERRUPT, then a space, a tab, `>`, `/>` or
the line's end; the tag names of kinds 1 and 6 in any case), or where no paragraph's line comes before it (it is the
first line, or one after a blank line, a code fence, a line of those above or a line that may be an indented code
block's, no list item, indented 4 or more after no paragraph's line); else it is a paragraph's line, as a placeholder
such as `<n>` is, and goes on the paragraph before it when it shares that paragraph's text indent. In these two places,
the indented code block's line here and the paragraph indented 4 or more below, an indent is counted as CommonMark
counts it, a tab up to the next multiple of 4 columns; everywhere else it is its spaces. Refused too: a paragraph
indented 4 or more whose first line is no list item, as it may be an indented code block; one whose first line is a list
item's marker alone; and one the line after it may underline as a setext heading's text. The paragraph is the run of
lines around that line that share its text's indent, bounded by a blank line, a code fence, one of those lines, a line
that starts a list item (`-`, `*`, `+`, `<n>.` or `<n>)`, then spaces or the line's end, after its indent) or a line of
another indent. A list item's first line opens a paragraph whose other lines take the item's text indent, where its
marker and the spaces after it end (a hanging indent, as pr-flow's steps have it); a nested list item bounds the
paragraph and is left as it is. A list item with no blank line in it is one paragraph, however its lines were broken:
without `--lines`, the whole of it is rewrapped.

With `--lines <a>-<b>` (file lines counted from 1, `a <= b`), only lines `a` to `b` of that paragraph are rewrapped; the
lines before `a` and after `b` stay byte for byte as they were. Line `a` keeps its own prefix (the item's marker when
`a` is the paragraph's first line, the paragraph's text indent otherwise) and every other line gets the text indent. The
range is refused if `a` or `b` leaves the paragraph, if it does not hold the phrase's line, or if it is malformed. The
whole-paragraph refusals (setext underline, lone marker, indented code block) still check the whole paragraph; hard line
breaks and East Asian joins are checked only within the lines being rewrapped.

With `--from <a>`, for an insertion into a long paragraph, the lines from `a` on are rewrapped until a new line ends
where an old line ended: from the later of the phrase's line and the first line the rewrap changes, the first old line
`b` whose last unit ends a new line, so that rewrapping `a` to `b` gives the lines the paragraph's whole rest would
begin with. Lines `a` to `b` are replaced and every line after `b` stays byte for byte; with no such line, the rewrap
runs to the paragraph's end. It is refused with `--lines`, and when `a` is below 1, leaves the paragraph or comes after
the phrase's line; the other checks are `--lines`'s, over lines `a` to `b`.

On a Python file (`.py`), the phrase must be on a line of a module, class or function docstring (as `ast.get_docstring`
finds them); code, comments and any other string are refused. Inside the docstring, the docstring's indent (the minimum
indent of its non-blank lines after the first, or the opening quotes' column for a one-line docstring) is stripped and
the same Markdown rules apply. Opening quotes (with any prefix) stay first on their line, closing quotes stay right
after the paragraph's last word when on its last line, and both count in the width; `--lines` and `--from` work there
too, and no line outside the docstring changes. A rewrap that would write the opening line is refused when that line's
indent, before its quotes, holds a tab (`line <n>'s indent holds a tab`), as the opening line is written with spaces.

The paragraph's (or range's) words, and their order, are kept, the lines joined by a space, then cut into units, words
no line break may part: greedily, as many units go on a line as fit in the width, counted in characters, as
scripts/line_width.py counts them, a unit wider than the width staying whole on a line of its own. A line's trailing
spaces go. A unit holds two words where a line break between them would change more than the lines: words parted by more
than one space (the spaces kept); a word that, first on a line, Markdown would read as the start of a block (a list
item's marker, `#` to `######`, a word starting `>`, `|`, `<`, a fence's three backticks or tildes, or a word of `-`,
`=`, `*` and `_` alone, or a glossary term or field's name, a term of several words, from the one opening `**` to the
one closing it with `**:`, held as one) and the word before it, so no line but the first starts a block; a word ending
in a backslash and the word after it, which would be a hard line break; two East Asian wide characters a space parts;
and, first in the paragraph, the words that would start a block and the first word after them that would not, so the
first line starts no block of its own. No line break the rewrap makes parts an inline code span, a run of backticks up
to the next run of as many, paired over the whole paragraph when a range is rewrapped (as CommonMark reads one: a
backtick after an odd number of backslashes opens none, nor does a run no such run follows), its spaces kept, so a
command in backticks can be copied from one line; one that crosses a line a range keeps stays parted there. A line
holding such a unit may run past the width. A paragraph, range or docstring this has rewrapped, rewrapped again at the
same width, is unchanged. It refuses a paragraph (or range) whose wrapping would change more than its line breaks and
spaces: one with a hard line break (a line, not its last, ending in two spaces or a backslash), one where a line ends
and the next begins with an East Asian wide character, which a space would part, one holding a line whose indent holds a
tab, which a rewrap would drop, and one whose words, joined on its first line, would make that line a glossary term's
line alone.

It writes the file in place and prints `<file>: lines <a>-<b> rewrapped`, the lines before they were rewrapped (the
paragraph's, the `--lines` range's, or lines `a` to `b` of `--from`), or `already wrapped` when nothing changed
(`line <a>` for one line). Exit 0 then; 2, with `ERROR: <file>: <why>` on stderr and the file left as it was, for a file
that is neither Markdown (`.md`) nor Python (`.py`), or not there, or a phrase, range or paragraph it refuses (`reflow`,
`reflow_python`).

GLOSSARY.md terms: none. Not pure: main reads and writes the file; reflow and reflow_python are pure.
"""

from __future__ import annotations

import argparse
import ast
import io
import re
import sys
import tokenize
import unicodedata
from pathlib import Path
from typing import NamedTuple

WIDTH = 120  # as the docs/agents files are wrapped
ITEM = re.compile(r"^( *)([-*+]|\d+[.)])( +|$)")  # a list item's first line: its indent, its marker, the spaces after it
CODE_FENCE = re.compile(r"^ *(```|~~~)")
HEADING = re.compile(r"^ *#{1,6}( |$)")
TABLE_ROW = re.compile(r"^ *\|")
QUOTE = re.compile(r"^ *>")
HTML = re.compile(r"^ *<")  # an HTML line after no paragraph's line, else only where HTML_INTERRUPT matches
BLOCK_TAGS = ("address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|div|dl"
              "|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link"
              "|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th"
              "|thead|title|tr|track|ul")  # CommonMark's HTML block of kind 6
# the start of an HTML block that may interrupt a paragraph, CommonMark's kinds 1 to 6, the tag names of kinds 1 and 6
# in any case and kind 5's CDATA in capitals
HTML_INTERRUPT = re.compile(rf"^ *(?:<(?:pre|script|style|textarea)(?:[ \t>]|$)|<!--|<\?|<![A-Za-z]|(?-i:<!\[CDATA\[)"
                            rf"|</?(?:{BLOCK_TAGS})(?:[ \t>]|/>|$))", re.IGNORECASE)
THEMATIC_BREAK = re.compile(r"^ *(?:(?:-[ -]*){3,}|(?:\*[ *]*){3,}|(?:_[ _]*){3,})$")
DASHES = re.compile(r"^ *-+ *$")  # a thematic break, three or more, or a setext underline
EQUALS = re.compile(r"^ *=+ *$")  # a setext underline
TERM = r"\*\*[^*]+\*\*:"  # GLOSSARY.md: an entry's term, `**Mutant**:`, `**Reviewer round**:`
FIELD = r"_[^_\s]+_:"  # and the name of one of its fields, one word: `_Avoid_:`, `_中文_:`
GLOSSARY_TERM = re.compile(rf"^{TERM}$")  # an entry's line of its term
GLOSSARY_FIELD = re.compile(rf"^{FIELD}( |$)")  # a line of one of its fields, `_Avoid_: ...`
NO_PARAGRAPH = ((HEADING, "a heading"), (TABLE_ROW, "a table row"), (QUOTE, "a block quote"), (HTML, "an HTML line"),
                (DASHES, "a thematic break or a setext underline"), (THEMATIC_BREAK, "a thematic break"),
                (EQUALS, "a setext underline"), (GLOSSARY_TERM, "a glossary term line"),
                (GLOSSARY_FIELD, "a glossary field line"))  # lines in no paragraph; why the phrase's line is refused
# a word that, first on a line, starts a block, or that is a glossary term or a field's name (_glossary_words)
BLOCK_WORD = re.compile(rf"(?:[-*+]|\d+[.)]|#{{1,6}})$|[>|<]|```|~~~|[-=*_]+$|{TERM}$|{FIELD}$")
HARD_BREAK = re.compile(r"(  |\\)$")
SPACES = re.compile(r"( +)")
BACKTICKS = re.compile(r"`+")
CODE_INDENT = 4  # the indent of an indented code block
LINE_RANGE = re.compile(r"^(\d+)-(\d+)$")
STRING_OPEN = re.compile(r'^([rRuUbBfF]{0,2}("""|\'\'\'|"|\'))')
DOCSTRING_PARENTS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


class Refused(ValueError):
    """Why a paragraph cannot be rewrapped safely, in words a person reads."""


class Reflowed(NamedTuple):
    text: str  # the whole text, the paragraph rewrapped
    first: int  # the paragraph's first line in the text given, counted from 1
    last: int  # its last line in the text given


def _text_indent(line: str) -> int:
    """Where a line's text starts: after its indent, and after its marker and the spaces after it for a list item's
    first line."""
    m = ITEM.match(line)
    return len(m[0]) if m else len(line) - len(line.lstrip(" "))


def _indent(line: str) -> str:
    """A line's indent: its leading spaces and tabs."""
    return line[:len(line) - len(line.lstrip(" \t"))]


def _indent_columns(line: str) -> int:
    """The columns a line's indent spans as CommonMark counts them: a space one, a tab up to the next multiple of 4."""
    col = 0
    for char in _indent(line):
        col = col + 1 if char == " " else (col // 4 + 1) * 4
    return col


def _in_code_fence(lines: list[str]) -> list[bool]:
    """Whether each line is in a code fence, the fence's own lines included."""
    inside, out = False, []
    for line in lines:
        if CODE_FENCE.match(line):
            out.append(True)
            inside = not inside
        else:
            out.append(inside)
    return out


def _no_paragraph_lines(lines: list[str], in_fence: list[bool]) -> list[str | None]:
    """For each line, why it belongs to no paragraph ("in a code fence", "blank", or the words of NO_PARAGRAPH), or None
    for a paragraph's line. A line that starts with `<` is an HTML line where it starts an HTML block of CommonMark's
    kinds 1 to 6 (HTML_INTERRUPT), or where the line before it is no paragraph's line, or there is none; else it is a
    paragraph's line, as no other HTML block interrupts a paragraph. Before such a line, a line that may be an indented
    code block's (indented 4 or more, no list item, and after no paragraph's line) is no paragraph's line, though it is
    None."""
    out: list[str | None] = []
    paragraph: list[bool] = []  # a paragraph's line, as a line after it that starts with `<` reads it
    for k, line in enumerate(lines):
        why = next((why for pattern, why in NO_PARAGRAPH if pattern.match(line)), None)
        after_paragraph = k > 0 and paragraph[k - 1]
        if why == "an HTML line" and after_paragraph and not HTML_INTERRUPT.match(line):
            why = None
        out.append("in a code fence" if in_fence[k] else "blank" if not line.strip() else why)
        code = not after_paragraph and not ITEM.match(line) and _indent_columns(line) >= CODE_INDENT
        paragraph.append(out[k] is None and not code)
    return out


def _span(lines: list[str], no_paragraph: list[str | None], at: int) -> tuple[int, int]:
    """The first and the last line of the paragraph that holds line `at`."""
    indent = _text_indent(lines[at])

    def continues(k: int, *, item: bool = False) -> bool:  # line k goes on this paragraph: its item, when `item`
        return (0 <= k < len(lines) and no_paragraph[k] is None
                and bool(ITEM.match(lines[k])) == item and _text_indent(lines[k]) == indent)

    start = at
    if not ITEM.match(lines[at]):
        while continues(start - 1):
            start -= 1
        if continues(start - 1, item=True):
            start -= 1  # the item whose continuation this is
    end = at
    while continues(end + 1):
        end += 1
    return start, end


def _wide(char: str) -> bool:
    return unicodedata.east_asian_width(char) in ("W", "F")


def _held(before: str, word: str, *, first_words: list[str] | None) -> bool:
    """Whether no line break may part `word` from the unit `before` it, `first_words` the words of that unit when it is
    the paragraph's first (the module's docstring)."""
    return (bool(BLOCK_WORD.match(word)) or before.endswith("\\") or (_wide(before[-1]) and _wide(word[0]))
            or (first_words is not None and all(BLOCK_WORD.match(w) for w in first_words)))


def _glossary_words(tokens: list[str]) -> list[str]:
    """`tokens` (word, spaces, word, ...) with each glossary term written over several words (`**Reviewer round**:`:
    a word opening `**`, the words up to the first holding `**`, which closes it with `**:`) joined into one word, the
    spaces between kept, so no line break parts it and BLOCK_WORD reads it."""
    out = [tokens[0]]
    i = 2
    while i < len(tokens) + 2:
        word = out[-1]
        if word.startswith("**") and "**" not in word[2:]:
            closes = next((j for j in range(i, len(tokens), 2) if "**" in tokens[j]), None)
            if closes is not None and re.fullmatch(TERM, "".join([word, *tokens[i - 1:closes + 1]])):
                out[-1] = "".join([word, *tokens[i - 1:closes + 1]])
                i = closes + 2
                continue
        if i >= len(tokens):
            break
        out += tokens[i - 1:i + 1]
        i += 2
    return out


def _code_spans(text: str) -> list[tuple[int, int]]:
    """Where `text`'s inline code spans lie, as CommonMark reads them: a run of backticks up to the next run of as many,
    both included. A run's first backtick after an odd number of backslashes is escaped and opens nothing, and a run no
    such run follows opens no span."""
    runs = [(m.start(), m.end()) for m in BACKTICKS.finditer(text)]
    spans, i = [], 0
    while i < len(runs):
        start, end = runs[i]
        start += (start - len(text[:start].rstrip("\\"))) % 2  # an escaped backtick is no part of the opening run
        close = next((j for j in range(i + 1, len(runs)) if runs[j][1] - runs[j][0] == end - start), None)
        if start == end or close is None:  # a lone escaped backtick, or a run nothing closes
            i += 1
            continue
        spans.append((start, runs[close][1]))
        i = close + 1
    return spans


def _units(text: str, spans: list[tuple[int, int]] | None = None) -> list[str]:
    """The units of `text`: its words (a glossary term of several words being one, _glossary_words),
    those no line break may part kept as one, with the spaces between them; no line break parts a code span, those
    of `spans` (where they lie in `text`, which may begin inside one) or else those `text` holds."""
    lead = len(text) - len(text.lstrip(" "))
    text = text.strip()
    tokens = _glossary_words(SPACES.split(text))  # word, spaces, word, ...
    spans = _code_spans(text) if spans is None else [(start - lead, end - lead) for start, end in spans]
    units, first_words = [tokens[0]], [tokens[0]]
    at = len(tokens[0])  # where the next gap starts in `text`
    for gap, word in zip(tokens[1::2], tokens[2::2], strict=True):
        in_span = any(start < at < end for start, end in spans)
        at += len(gap) + len(word)
        if len(gap) > 1 or in_span or _held(units[-1], word, first_words=first_words if len(units) == 1 else None):
            units[-1] += gap + word
            if len(units) == 1:
                first_words.append(word)
        else:
            units.append(word)
    return units


def _greedy(units: list[str], first_width: int, rest_width: int) -> list[list[str]]:
    """`units` as rows of units, as many on each as fit in its width (`first_width` for the first row), greedily."""
    rows: list[list[str]] = [[]]
    for unit in units:
        row = rows[-1]
        if row and len(" ".join([*row, unit])) > (first_width if len(rows) == 1 else rest_width):
            rows.append([unit])
        else:
            row.append(unit)
    return rows


def _fill(first_prefix: str, rest_prefix: str, text: str, width: int, closing: str = "",
          spans: list[tuple[int, int]] | None = None) -> list[str]:
    """The units of `text` as lines, greedily at `width`, the first after `first_prefix`, the others after
    `rest_prefix`, with `closing` attached to the last unit; `spans` as _units takes them."""
    units = _units(text, spans)
    if closing:
        units[-1] += closing
    rows = _greedy(units, width - len(first_prefix), width - len(rest_prefix))
    return [first_prefix + " ".join(rows[0])] + [rest_prefix + " ".join(row) for row in rows[1:]]


def _parse_lines(spec: str) -> tuple[int, int]:
    """Parse `--lines <a>-<b>` into `(a, b)`, 1-based inclusive, with `1 <= a <= b`."""
    m = LINE_RANGE.match(spec)
    if not m:
        raise Refused(f"invalid line range {spec!r}; expected <a>-<b>")
    a, b = int(m[1]), int(m[2])
    if a < 1 or a > b:
        raise Refused(f"invalid line range {spec!r}; expected <a>-<b> with 1 <= a <= b")
    return a, b


def _reflow_block(lines: list[str], at: int, width: int, line_range: tuple[int, int] | None = None, *,
                  base_line: int = 1, doc_indent: int = 0, open_prefix: str = "", close_suffix: str = "",
                  from_line: int | None = None) -> tuple[list[str], int, int]:
    """Rewrap the paragraph (or `line_range`, 1-based file lines, or from `from_line` until a new line ends where an
    old line ended) around 0-based `at` in `lines`."""
    no_paragraph = _no_paragraph_lines(lines, _in_code_fence(lines))
    if no_paragraph[at] not in (None, "blank"):  # a blank line is not refused: a phrase of spaces is left as it is
        raise Refused(f"line {at + base_line} is {no_paragraph[at]}")
    start, end = _span(lines, no_paragraph, at)
    if end + 1 < len(lines) and (DASHES.match(lines[end + 1]) or EQUALS.match(lines[end + 1])):
        raise Refused(f"line {end + base_line + 1} may underline the paragraph as a heading")
    indent, item = _text_indent(lines[start]), ITEM.match(lines[start])
    if item and not item[3]:
        raise Refused(f"line {start + base_line} is a list item's marker alone")
    columns = _indent_columns(lines[start])
    if columns >= CODE_INDENT and not item:
        raise Refused(f"line {start + base_line} is indented {columns}, as an indented code block may be")
    if from_line is not None and line_range is not None:
        raise Refused("--from and --lines do not go together")
    if from_line is not None:
        if from_line < 1:
            raise Refused(f"invalid line {from_line}; expected a line from 1")
        lo = from_line - base_line
        if not start <= lo <= end:
            raise Refused(f"line {from_line} leaves the paragraph (lines {start + base_line}-{end + base_line})")
        if lo > at:
            raise Refused(f"line {from_line} comes after the phrase's line (line {at + base_line})")
        hi = end
    elif line_range is None:
        lo, hi = start, end
    else:
        a, b = line_range
        if a < 1 or a > b:
            raise Refused(f"invalid line range {a}-{b}; expected <a>-<b> with 1 <= a <= b")
        lo, hi = a - base_line, b - base_line
        if lo < start or hi > end:
            raise Refused(f"lines {a}-{b} leave the paragraph (lines {start + base_line}-{end + base_line})")
        if not (lo <= at <= hi):
            raise Refused(f"lines {a}-{b} do not hold the phrase's line (line {at + base_line})")
    pad = " " * doc_indent
    first_prefix = (open_prefix if lo == 0 and open_prefix else pad) + lines[lo][:indent]
    rest_prefix = pad + " " * indent

    texts = [line[indent:].rstrip() for line in lines]

    def joined(upto: int) -> str:  # the text of lines lo to upto, as one line
        return " ".join(texts[lo:upto + 1])

    # the paragraph's code spans, paired over all of it (a range may begin inside one), where they lie in joined()
    before = len(" ".join(texts[start:lo])) + (lo > start)
    spans = [(s - before, e - before) for s, e in _code_spans(" ".join(texts[start:end + 1]))]

    def rewrap(upto: int) -> list[str]:  # lines lo to upto rewrapped
        return _fill(first_prefix, rest_prefix, joined(upto), width, close_suffix if upto == len(lines) - 1 else "",
                     spans)

    if from_line is not None:  # until a new line ends where an old line ended (the module's docstring says where)
        whole = rewrap(end)
        old = [(first_prefix if n == lo else rest_prefix) + lines[n][indent:].rstrip() for n in range(lo, end + 1)]
        old[-1] += close_suffix if end == len(lines) - 1 else ""  # the old lines as rewrap writes a line
        first_change = lo + next((n for n, (new, was) in enumerate(zip(whole, old, strict=False)) if new != was),
                                 min(len(whole), len(old)))
        hi = next(h for h in range(max(at, min(first_change, end)), end + 1)
                  if (part := rewrap(h)) == whole[:len(part)])
    for n in range(lo, hi + 1):  # a tab a rewrap would drop, its indent being spaces
        if "\t" in _indent(lines[n]):
            raise Refused(f"line {n + base_line}'s indent holds a tab")
    for n in range(lo, hi):
        if HARD_BREAK.search(lines[n]):
            raise Refused(f"line {n + base_line} ends in a hard line break")
        if lines[n].rstrip() and _wide(lines[n].rstrip()[-1]) and _wide(lines[n + 1][indent:].lstrip()[:1] or " "):
            raise Refused(f"lines {n + base_line} and {n + base_line + 1} join East Asian text, which a space would part")
    if GLOSSARY_TERM.match(lines[lo][:indent] + joined(hi).strip()):  # the line as NO_PARAGRAPH reads it
        raise Refused(f"lines {lo + base_line}-{hi + base_line} would join into a glossary term line")
    return rewrap(hi), lo, hi


def _find_line(src: list[str], phrase: str) -> int:
    """The 0-based index of the one line in `src` that holds `phrase`."""
    hits = [n for n, line in enumerate(src) if phrase in line]
    if not hits:
        raise Refused(f"no line holds {phrase!r}")
    if len(hits) > 1:
        raise Refused(f"lines {', '.join(str(n + 1) for n in hits)} hold {phrase!r}")
    return hits[0]


def reflow(text: str, phrase: str, width: int = WIDTH, *, lines: tuple[int, int] | None = None,
           from_line: int | None = None) -> Reflowed:
    """`text` with the paragraph (or `lines` range, or the lines from `from_line` on as --from rewraps them) that holds
    `phrase` rewrapped at `width`, as the module's docstring says, with the rewrapped slice's first and last line in
    `text`; Refused for anything the docstring says it refuses."""
    src = text.split("\n")
    filled, lo, hi = _reflow_block(src, _find_line(src, phrase), width, lines, from_line=from_line)
    return Reflowed("\n".join(src[:lo] + filled + src[hi + 1:]), lo + 1, hi + 1)


def _docstring_spans(text: str) -> list[tuple[int, int, int, int, str, str]]:
    """`(start_line, start_col, end_line, end_col, open_q, close_q)` (1-based lines, 0-based cols) for every module,
    class or function docstring in Python `text` (matching `ast.get_docstring`)."""
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        raise Refused(f"cannot parse Python: {e.msg} (line {e.lineno})") from None
    positions: set[tuple[int, int, int, int]] = set()
    for node in ast.walk(tree):
        if (isinstance(node, DOCSTRING_PARENTS) and node.body and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)):
            expr = node.body[0].value
            if expr.end_lineno is not None and expr.end_col_offset is not None:
                positions.add((expr.lineno, expr.col_offset, expr.end_lineno, expr.end_col_offset))
    spans = []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.STRING and (*tok.start, *tok.end) in positions:
            m = STRING_OPEN.match(tok.string)
            if m:
                spans.append((*tok.start, *tok.end, m[1], m[2]))
    return spans


def reflow_python(text: str, phrase: str, width: int = WIDTH, *, lines: tuple[int, int] | None = None,
                  from_line: int | None = None) -> Reflowed:
    """`text` (Python source) with the docstring paragraph (or `lines` range, or the lines from `from_line` on)
    holding `phrase` rewrapped at `width`."""
    src = text.split("\n")
    at = _find_line(src, phrase)
    span = next((s for s in _docstring_spans(text) if s[0] <= at + 1 <= s[2]), None)
    if span is None:
        raise Refused(f"line {at + 1} is not in a docstring")
    ds_start, ds_col, ds_end, ds_end_col, open_q, close_q = span
    d0, d1 = ds_start - 1, ds_end - 1
    after_close = src[d1][ds_end_col:]
    if src[d0][:ds_col].strip() or after_close.strip():
        raise Refused(f"line {at + 1} is in a docstring sharing a line with code or a comment")
    raw_body = list(src[d0:d1 + 1])
    if d0 == d1:
        raw_body[0] = raw_body[0][ds_col + len(open_q):ds_end_col - len(close_q)]
    else:
        raw_body[0] = raw_body[0][ds_col + len(open_q):]
        raw_body[-1] = raw_body[-1][:ds_end_col - len(close_q)]
    after_first = [line for line in raw_body[1:] if line.strip()]
    doc_indent = min((len(line) - len(line.lstrip(" ")) for line in after_first), default=ds_col)
    doc_indent = min(ds_col, doc_indent)
    vlines = [raw_body[0]] + [line[doc_indent:] if line.strip() else "" for line in raw_body[1:]]
    if not vlines[at - d0].strip() or phrase not in vlines[at - d0]:
        raise Refused(f"line {at + 1} has {phrase!r} outside the docstring text")
    open_prefix = (" " * ds_col + open_q) if vlines[0].strip() else ""
    close_suffix = close_q if vlines[-1].strip() else ""
    filled, lo, hi = _reflow_block(vlines, at - d0, width, lines, base_line=ds_start, doc_indent=doc_indent,
                                   open_prefix=open_prefix, close_suffix=close_suffix, from_line=from_line)
    if lo == 0 and "\t" in src[d0][:ds_col]:  # open_prefix writes the opening line's indent as spaces
        raise Refused(f"line {ds_start}'s indent holds a tab")
    return Reflowed("\n".join(src[:d0 + lo] + filled + src[d0 + hi + 1:]), d0 + lo + 1, d0 + hi + 1)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("file", type=Path, help="a Markdown (.md) or Python (.py) file")
    p.add_argument("--containing", required=True, help="a phrase on one line of the paragraph to rewrap")
    p.add_argument("--lines", default=None, help="rewrap only file lines <a>-<b> of the paragraph (1-based)")
    p.add_argument("--from", dest="from_line", type=int, default=None,
                   help="rewrap from file line <a> until a new line ends where an old line ended (1-based)")
    p.add_argument("--width", type=int, default=WIDTH, help=f"the width to wrap at, in characters (default {WIDTH})")
    a = p.parse_args(argv)
    if a.file.suffix not in (".md", ".py"):
        print(f"ERROR: {a.file}: not a Markdown or Python file", file=sys.stderr)
        return 2
    if not a.file.is_file():
        print(f"ERROR: {a.file}: no such file", file=sys.stderr)
        return 2
    text = a.file.read_text(encoding="utf-8")
    try:
        line_range = _parse_lines(a.lines) if a.lines is not None else None
        fn = reflow_python if a.file.suffix == ".py" else reflow
        new, start, end = fn(text, a.containing, a.width, lines=line_range, from_line=a.from_line)
    except Refused as e:
        print(f"ERROR: {a.file}: {e}", file=sys.stderr)
        return 2
    if new != text:
        a.file.write_text(new, encoding="utf-8")
    span = f"line {start}" if start == end else f"lines {start}-{end}"
    print(f"{a.file}: {span} {'rewrapped' if new != text else 'already wrapped'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
