"""Render untrusted content in Markdown: as literal, single-line text, and as text GitHub finds no mention, no web or
e-mail autolink and no issue, pull request or commit reference in.

literal() is for running text; code() is for code spans. They are not interchangeable: Markdown
decodes character references in running text but not inside code spans, so literal()'s `&#40;`
shows up verbatim between backticks (`cursor.execute&#40;&quot;SELECT &#42;...`).

unlinked() is for text GitHub renders (a ticket's body and title): GitHub reads mentions, autolinks
and references after it decodes character references, so literal() alone leaves `@user`,
`https://...`, `#1` and a commit's SHA live (GLOSSARY.md: repository data, derived data).
decoded() is for text GitHub may decode but that is not Markdown (an issue title), before unlinked().

Pure.
"""
from __future__ import annotations

import html
import re


def literal(value) -> str:
    text = " ".join(str(value).split())
    # Encode each source character once; later replacements must not re-encode the
    # '#' in an entity emitted for an earlier backtick or bracket.
    return "".join(f"&#{ord(char)};" if char in "\\`*_[]()#|~!+-" else html.escape(char, quote=True) for char in text)


def code(value) -> str:
    """Untrusted content as a single-line code span, shown verbatim.

    Nothing inside a code span is interpreted except its closing fence, so the text needs no
    escaping, only a fence it cannot contain: a backtick run one longer than the longest run in the
    text, padded with a space when the text starts or ends with a backtick (CommonMark strips one
    space from each side). The content can therefore never close the span early."""
    text = " ".join(str(value).split())
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if not text or text[0] == "`" or text[-1] == "`" else ""
    return f"{fence}{pad}{text}{pad}{fence}"


WORD_JOINER = "\u2060"  # zero-width and not a space: the text reads the same, and GitHub no longer finds the pattern
# where GitHub's renderer starts a mention or an e-mail autolink (any `@`: an e-mail's domain may begin with `-`, `_`
# or `.`) or a web autolink (an `http(s)://`, caught by any scheme's `://`, and a `www.` in any case), checked against
# `gh api markdown` on 2026-12-22
_LIVE = re.compile(r"(@)|(?=://)|(?<=[Ww]{3})(?=\.)")
# where GitHub's renderer starts an issue or pull request reference, checked against `gh api markdown` on 2026-12-24: a
# `#`, or literal()'s `&#35;`, that a digit follows (`#1`, another repository's `owner/repo#1`; the `#` of a character
# reference such as `&#45;` is not one), and the `H` of a `GH-1` in any case, its `-` perhaps literal()'s `&#45;`
_REFERENCE = re.compile(r"(?<!&)#(?=[0-9])|&#35;(?=[0-9])|(?<=[Gg])(?=[Hh](?:-|&#45;)[0-9])")
# where GitHub's renderer finds a commit reference, checked against `gh api markdown` on 2026-12-24: 7 to 40 lowercase
# hexadecimal characters with no letter, digit or `_` either side, linked when they begin a commit's SHA. A word joiner
# between each 6 characters of each run leaves no run of 7: one alone may leave a run that still begins one
_COMMIT = re.compile(r"(?<![0-9A-Za-z_])[0-9a-f]{7,40}(?![0-9A-Za-z_])")


def unlinked(text: str) -> str:
    """`text` with a word joiner after each `@`, before each `://`, after each `www` (in any case) that a `.` follows,
    after each `#` or `&#35;` that a digit follows (not the `#` of a character reference), between the `G` and `H` of
    each `GH-` or `GH&#45;` (in any case) that a digit follows, and between each 6 characters of each run of 7 to 40
    lowercase hexadecimal characters with no letter, digit or `_` either side. So GitHub renders no mention, no
    `http(s)://`, `www.` or e-mail autolink, and no `#1`, `owner/repo#1`, `GH-1` or commit reference of it, when `text`
    holds no character reference GitHub would decode into one (GitHub decodes `&#64;` to `@` before it reads mentions):
    literal()'s output, whose `&` it encodes, or text with no character reference left (decoded()). No word joiner goes
    inside a character reference of literal()'s output, and decoded() text holds none, so GitHub shows the text as it
    shows `text`. With every word joiner removed, it is `text` with every word joiner removed. Code spans need none:
    GitHub reads no mention, autolink or reference inside them."""
    text = _REFERENCE.sub(lambda m: m.group(0) + WORD_JOINER, text)
    text = _COMMIT.sub(lambda m: WORD_JOINER.join(m.group(0)[i:i + 6] for i in range(0, len(m.group(0)), 6)), text)
    return _LIVE.sub(lambda m: (m.group(1) or "") + WORD_JOINER, text)


def decoded(text: str) -> str:
    """`text` with its character references decoded until none is left (`&amp;#64;` too), for text that is not Markdown
    but that GitHub may still decode, such as an issue title, before unlinked()."""
    while (once := html.unescape(text)) != text:
        text = once
    return text
