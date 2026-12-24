"""mara.report.escaping.unlinked: text GitHub renders as it reads, with no mention, autolink or reference of its own."""

from __future__ import annotations

import html
import random
import re

from mara.report.escaping import decoded, literal, unlinked

WORD_JOINER = "\u2060"

# what GitHub's renderer takes for a mention or an autolink (checked against `gh api markdown` on 2026-12-22), in the text as
# it reads it, its character references decoded: an `@` (a user, an org/team, an e-mail, whose domain may begin with `-`, `_`
# or `.`), an `http(s)://`, caught here by any scheme's `://`, and `www.`; and for an issue or pull request reference
# (checked on 2026-12-24): a `#` a digit follows, in `#1` and in another repository's `owner/repo#1`, and `GH-1` in any case
LIVE = re.compile("@(?!\u2060)|[A-Za-z0-9+.-]://|(?i:www)\\.|#[0-9]|(?i:gh)-[0-9]")
HEX = set("0123456789abcdef")


def live(text: str) -> list[str]:
    """What GitHub would take for a mention, an autolink or a reference in `text` as it reads it: LIVE's matches, and each
    word (a run of ASCII letters, digits and `_`, which a word joiner ends) of 7 to 40 characters that are all lowercase
    hexadecimal, which GitHub links when it begins a commit's SHA (checked on 2026-12-24; whether it does is not looked at
    here)."""
    return LIVE.findall(text) + [w for w in re.findall(r"[0-9A-Za-z_]+", text) if 7 <= len(w) <= 40 and set(w) <= HEX]
PIECES = ["&amp;#64;", "@", "@alice", "@org/team", "a@b.example", "a@-b.example", "a@_b", "https://", "http://evil.example/x",
          "www.", "WWW.", "wWw.", "ftp://", "mailto:", ":", "/", ".", "w", " ", "-", "_", "&#64;", "&#x40;", "&amp;", "&", "#64;",
          "`", "x", "1", "é", "\u2060", "#", "#1", "&#35;", "&#35;2", "octocat/Hello-World#3", "(#4)", "GH-5", "gh-", "G", "h",
          "d72f1f6", "abcdef", "0123", "a", "f"]


def test_unlinked_text_reads_the_same_and_holds_no_mention_autolink_or_reference():
    """For text drawn from a fixed seed: unlinked() only inserts word joiners, none inside a character reference, and GitHub,
    decoding the character references of what it is given, finds no mention, autolink or reference in literal()'s output or
    in text decoded() left no reference in."""
    rng = random.Random(657)
    for _ in range(3000):
        text = "".join(rng.choice(PIECES) for _ in range(rng.randint(0, 12)))
        out = unlinked(text)
        assert out.replace(WORD_JOINER, "") == text.replace(WORD_JOINER, ""), text
        for given in (literal(text), decoded(text)):
            seen = html.unescape(unlinked(given))
            assert not live(seen), (text, given, seen)
            # and it reads the same once GitHub decodes it: a word joiner inside a character reference would show it as text
            assert seen.replace(WORD_JOINER, "") == html.unescape(given).replace(WORD_JOINER, ""), (text, given, seen)


def test_text_with_nothing_to_unlink_is_unchanged():
    for text in ("", "plain words", "user at example", "a: b / c . d", "&#45;"):
        assert unlinked(text) == text
