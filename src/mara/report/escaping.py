"""Render untrusted content in Markdown: as literal, single-line text, and as text GitHub finds no mention and no web or
e-mail autolink in.

literal() is for running text; code() is for code spans. They are not interchangeable: Markdown
decodes character references in running text but not inside code spans, so literal()'s `&#40;`
shows up verbatim between backticks (`cursor.execute&#40;&quot;SELECT &#42;...`).

unlinked() is for text GitHub renders (a ticket's body and title): GitHub reads mentions and
autolinks after it decodes character references, so literal() alone leaves `@user` and
`https://...` live (GLOSSARY.md: repository data, derived data). It leaves issue and commit
references (`#1`, `owner/repo#1`, a full SHA) as they are. decoded() is for text GitHub may decode
but that is not Markdown (an issue title), before unlinked().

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


def unlinked(text: str) -> str:
    """`text` with a word joiner after each `@`, before each `://` and after each `www` (in any case) that a `.`
    follows, so GitHub renders no mention and no `http(s)://`, `www.` or e-mail autolink of it when `text` holds no
    character reference GitHub would decode into one (GitHub decodes `&#64;` to `@` before it reads mentions):
    literal()'s output, whose `&` it encodes, or text with no character reference left (decoded()). With every word
    joiner removed, it is `text` with every word joiner removed. Code spans need none: GitHub reads neither mentions nor
    autolinks inside them."""
    return _LIVE.sub(lambda m: (m.group(1) or "") + WORD_JOINER, text)


def decoded(text: str) -> str:
    """`text` with its character references decoded until none is left (`&amp;#64;` too), for text that is not Markdown
    but that GitHub may still decode, such as an issue title, before unlinked()."""
    while (once := html.unescape(text)) != text:
        text = once
    return text
