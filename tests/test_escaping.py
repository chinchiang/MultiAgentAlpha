"""mara.report.escaping.unlinked: text GitHub renders as it reads, with no mention and no autolink of its own."""

from __future__ import annotations

import html
import random
import re

from mara.report.escaping import decoded, literal, unlinked

WORD_JOINER = "\u2060"

# what GitHub's renderer takes for a mention or an autolink (checked against `gh api markdown` on 2026-12-22), in the text as
# it reads it, its character references decoded: an `@` (a user, an org/team, an e-mail, whose domain may begin with `-`, `_`
# or `.`), an `http(s)://`, caught here by any scheme's `://`, and `www.`
LIVE = re.compile("@(?!\u2060)|[A-Za-z0-9+.-]://|(?i:www)\\.")
PIECES = ["&amp;#64;", "@", "@alice", "@org/team", "a@b.example", "a@-b.example", "a@_b", "https://", "http://evil.example/x",
          "www.", "WWW.", "wWw.", "ftp://", "mailto:", ":", "/", ".", "w", " ", "-", "_", "&#64;", "&#x40;", "&amp;", "&", "#64;",
          "`", "x", "1", "é", "\u2060"]


def test_unlinked_text_keeps_its_characters_and_holds_no_mention_or_autolink():
    """For text drawn from a fixed seed: unlinked() only inserts word joiners, and GitHub, decoding the character references
    of what it is given, finds no mention or autolink in literal()'s output or in text decoded() left no reference in."""
    rng = random.Random(657)
    for _ in range(3000):
        text = "".join(rng.choice(PIECES) for _ in range(rng.randint(0, 12)))
        out = unlinked(text)
        assert out.replace(WORD_JOINER, "") == text.replace(WORD_JOINER, ""), text
        for given in (literal(text), decoded(text)):
            seen = html.unescape(unlinked(given))
            assert not LIVE.search(seen), (text, given, seen)


def test_text_with_nothing_to_unlink_is_unchanged():
    for text in ("", "plain words", "user at example", "a: b / c . d", "&#45;"):
        assert unlinked(text) == text
