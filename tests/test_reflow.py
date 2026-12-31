"""scripts/reflow.py: the one paragraph of a Markdown file that holds a phrase is rewrapped greedily at a width, its
indent, its words and their order kept, and what it cannot rewrap safely is refused. The tests of the paragraph call
reflow.reflow on text; those of the command line run main on a file in tmp_path."""

from __future__ import annotations

import collections
import random
import re
import sys
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import reflow  # noqa: E402


def test_a_ragged_paragraph_is_rewrapped_greedily_at_the_width_and_the_lines_around_it_are_left():
    text = "# Title\n\nbefore\n\none two\nthree four five six\nseven\n\nafter\n"
    assert reflow.reflow(text, "four", 15).text == "# Title\n\nbefore\n\none two three\nfour five six\nseven\n\nafter\n"


def test_an_indented_paragraph_keeps_its_indent():
    text = "   one two\n   three four five six seven\n"
    assert reflow.reflow(text, "one", 16).text == "   one two three\n   four five six\n   seven\n"


def test_a_list_item_s_paragraph_takes_a_hanging_indent_and_a_nested_item_after_it_is_left():
    text = ("3. **Make it** one\n   two three four five\n   six\n   - a nested item that is long enough to wrap\n"
            "4. next\n")
    assert reflow.reflow(text, "four", 22).text == (
        "3. **Make it** one two\n   three four five six\n   - a nested item that is long enough to wrap\n4. next\n")


def test_a_continuation_line_finds_its_item_above_it():
    text = "- first\n  second third fourth\n"
    assert reflow.reflow(text, "fourth", 30).text == "- first second third fourth\n"


def test_a_line_of_another_indent_bounds_the_paragraph():
    text = "one two\nthree four\n  an indented line\n"
    assert reflow.reflow(text, "two", 30).text == "one two three four\n  an indented line\n"


def test_a_line_holds_the_width_and_no_more():
    assert reflow.reflow("aaaa bbbb\n", "aaaa", 9).text == "aaaa bbbb\n", "nine characters in a width of nine"
    assert reflow.reflow("aaaa bbbbb\n", "aaaa", 9).text == "aaaa\nbbbbb\n", "ten would not fit"


@pytest.mark.parametrize("after", ["# A heading", "| a | table row |", "```", "> a quote"],
                         ids=["a heading", "a table row", "a fence", "a block quote"])
def test_a_block_right_after_the_paragraph_bounds_it(after):
    text = f"one two\nthree\n{after}\n"
    assert reflow.reflow(text, "two", 30).text == f"one two three\n{after}\n"


def test_a_line_that_starts_with_an_issue_number_is_no_heading():
    text = "see the issue\n#459 for more\n"
    assert reflow.reflow(text, "issue", 30).text == "see the issue #459 for more\n"


def test_an_item_whose_marker_is_followed_by_several_spaces_keeps_them_and_takes_its_continuation():
    text = "-   foo\n    bar\n"
    assert reflow.reflow(text, "foo", 30).text == "-   foo bar\n"


def test_no_line_starts_with_a_word_markdown_would_read_as_a_block():
    """`3.` first on a line would open a list item: the word before it stays with it, past the width if need be."""
    assert reflow.reflow("as in step 3. Then the next one\n", "step", 12).text == "as in\nstep 3. Then\nthe next one\n"
    assert reflow.reflow("aaaaaaaaaa - b\n", "a", 5).text == "aaaaaaaaaa -\nb\n", "past the width"


@pytest.mark.parametrize("text, width, expected", [
    ("aaaa - 3. b\n", 6, "aaaa - 3.\nb\n"),
    ("aaaa >=3 b\n", 5, "aaaa >=3\nb\n"),
    ("aaaa |a| b\n", 5, "aaaa |a|\nb\n"),
    ("foo bar --- bazzzzzzzzz\n", 8, "foo\nbar ---\nbazzzzzzzzz\n"),
    ("foo bar === baz\n", 8, "foo\nbar ===\nbaz\n"),
    ("see <https://x.y> now\n", 6, "see <https://x.y>\nnow\n"),
    ("one two ~~~ three\n", 8, "one\ntwo ~~~\nthree\n"),
    ("one two ```json three\n", 8, "one\ntwo ```json\nthree\n"),
    ("a b c - - - - d\n", 3, "a b\nc - - - -\nd\n"),
    ("start *** a b\n", 9, "start ***\na b\n"),
    ("aaaa bbbb _Avoid_: c\n", 5, "aaaa\nbbbb _Avoid_:\nc\n"),
    ("aaaa bbbb **Term**:\n", 5, "aaaa\nbbbb **Term**:\n"),
    ("aaaa bbbb **Reviewer round**: c\n", 5, "aaaa\nbbbb **Reviewer round**:\nc\n"),
], ids=["a chain of words that start a block", "a quote's mark", "a table's mark", "a thematic break",
        "a setext underline", "an HTML start", "a fence of tildes", "a fence of backticks", "a run of markers",
        "a break that would be left alone on a line", "a glossary field's name", "a glossary term",
        "a glossary term of two words"])
def test_a_word_that_would_start_a_block_stays_on_the_line_of_the_word_before_it(text, width, expected):
    assert reflow.reflow(text, text.split()[0], width).text == expected


def test_a_word_ending_in_a_backslash_keeps_the_next_word_on_its_line_so_a_second_run_changes_nothing():
    once = reflow.reflow("path C:\\ then more\n", "path", 8).text
    assert once == "path\nC:\\ then\nmore\n"
    assert reflow.reflow(once, "path", 8).text == once


def test_east_asian_words_a_space_parts_stay_on_one_line_so_a_second_run_changes_nothing():
    once = reflow.reflow("寫 中文 字 here\n", "寫", 4).text
    assert once == "寫 中文 字\nhere\n"
    assert reflow.reflow(once, "寫", 4).text == once


def test_words_first_in_the_paragraph_that_would_start_a_block_keep_the_next_word_that_would_not_on_their_line():
    assert reflow.reflow("- *** a b c\n", "a", 6).text == "- *** a\n  b c\n"
    assert reflow.reflow("- <b> a b c\n", "a", 6).text == "- <b> a\n  b c\n", "the next word only"
    assert reflow.reflow("- - - x y\n", "x", 5).text == "- - - x\n  y\n", "a run of them"
    assert reflow.reflow("_ _ _ x y\n", "x", 5).text == "_ _ _ x\ny\n", "a run of them, in no list item"


def test_a_run_of_spaces_is_no_place_to_break_so_a_second_run_changes_nothing():
    once = reflow.reflow("aaaa  b c\n", "aaaa", 6).text
    assert once == "aaaa  b\nc\n"
    assert reflow.reflow(once, "aaaa", 6).text == once


def test_a_continuation_line_of_another_indent_than_its_item_s_text_does_not_join_it():
    text = "- a\n   b c\n"
    assert reflow.reflow(text, "b c", 30).text == text


def test_a_glossary_entry_s_term_line_and_its_field_lines_bound_its_definition():
    """GLOSSARY.md gives each entry a line of its term (`**Mutant**:`), then its definition, then a line for each field
    (`_Avoid_:`, `_中文_:`), with no blank line between them; each keeps its own line."""
    text = ("**Mutant**:\nA file as\none mutation makes it.\n_Avoid_: variant, mutated copy\n_中文_: 突變體\n\n"
            "**Next**:\nmore\n")
    assert reflow.reflow(text, "one mutation", 40).text == (
        "**Mutant**:\nA file as one mutation makes it.\n_Avoid_: variant, mutated copy\n_中文_: 突變體\n\n**Next**:\nmore\n")
    assert reflow.reflow("**Reviewer round**: one two\n", "one", 4).text == "**Reviewer round**: one\ntwo\n", \
        "a paragraph that opens with a term keeps a word after it on its first line"


def test_each_definition_of_the_glossary_is_rewrapped_alone():
    """On GLOSSARY.md itself: rewrapping any entry's definition (the lines from the one after its term's up to a blank
    line, a line of its fields or the next entry's term, named by its first line) at 120 rewraps those lines alone, and
    leaves every other line, its term's and its fields' included, as it was."""
    text = (ROOT / "GLOSSARY.md").read_text(encoding="utf-8")
    lines = text.split("\n")
    terms = [n for n, line in enumerate(lines) if re.fullmatch(r"\*\*[^*]+\*\*:", line)]
    assert len(terms) >= 90, len(terms)
    for term in terms:
        first = last = term + 1
        while lines[last + 1] and not re.match(r"_[^_ ]+_:|\*\*[^*]+\*\*:$", lines[last + 1]):
            last += 1
        out = reflow.reflow(text, lines[first], 120)
        assert (out.first, out.last) == (first + 1, last + 1), lines[term]
        new = out.text.split("\n")
        after = len(lines) - last - 1
        assert new[:first] == lines[:first] and new[len(new) - after:] == lines[last + 1:], lines[term]
        assert " ".join(new[first:len(new) - after]).split() == " ".join(lines[first:last + 1]).split(), lines[term]


def test_an_html_line_a_thematic_break_and_a_setext_underline_bound_the_paragraph():
    text = "<!-- a note -->\nThe text\nmore here\n***\n"
    assert reflow.reflow(text, "The text", 30).text == "<!-- a note -->\nThe text more here\n***\n"
    text = "Title\n===\nThe text\nmore here\n"
    assert reflow.reflow(text, "The text", 30).text == "Title\n===\nThe text more here\n", "an underline above"


CONTINUED = "Run\nthe command `pr_checks.py\n<n>` and\nread the log.\n"


@pytest.mark.parametrize("phrase", ["Run", "<n>` and", "read the log"])
def test_a_line_inside_a_paragraph_that_starts_with_a_less_than_sign_goes_on_the_paragraph(phrase):
    assert reflow.reflow(CONTINUED, phrase, 60) == ("Run the command `pr_checks.py <n>` and read the log.\n", 1, 4)


# a line of each kind of HTML block CommonMark lets interrupt a paragraph, 1 to 6, the tag names in any case
INTERRUPTING = ["<pre>", "<SCRIPT src=x>", "<style", "<textarea>", "<!-- x -->", "<?x?>", "<!DOCTYPE x>",
                "<![CDATA[x]]>", "<div>", "</p>", "<Table class=x>", "<hr/>", "<base>", "  <li>"]


@pytest.mark.parametrize("line", INTERRUPTING)
def test_a_line_inside_a_paragraph_that_starts_an_html_block_that_interrupts_one_bounds_it_and_is_refused(line):
    text = f"The text\nmore\n{line} two\nend here\n"
    assert reflow.reflow(text, "The text", 60) == (f"The text more\n{line} two\nend here\n", 1, 2)
    with pytest.raises(reflow.Refused) as caught:
        reflow.reflow(text, "two", 60)
    assert str(caught.value) == "line 3 is an HTML line"


@pytest.mark.parametrize("line", ["<span>", "<a href=x>", "<pree>", "<divx>", "<scripts>", "<!-x>", "<!1>", "<bases>", "<![cdata[x]]>",
                                  "<n>"])
def test_a_line_inside_a_paragraph_that_starts_any_other_tag_goes_on_the_paragraph(line):
    assert reflow.reflow(f"The text\n{line} two\n", "two", 60) == (f"The text {line} two\n", 1, 2)


def test_a_line_of_a_docstring_that_starts_with_a_less_than_sign_goes_on_its_paragraph_as_in_markdown():
    src = 'def f():\n    """Run `pr_checks.py\n    <n>` and\n    read the log."""\n'
    assert reflow.reflow_python(src, "<n>", 60).text == 'def f():\n    """Run `pr_checks.py <n>` and read the log."""\n'
    src = 'def f():\n    """Run.\n\n    <div> two\n    """\n'
    with pytest.raises(reflow.Refused) as caught:
        reflow.reflow_python(src, "two", 60)
    assert str(caught.value) == "line 4 is an HTML line"


def test_a_line_that_starts_with_a_less_than_sign_after_an_indented_code_block_is_an_html_line():
    """A line of an indented code block is None to reflow, yet a line after it that starts with `<` is an HTML line; a
    paragraph's line indented 4 is no such line."""
    text = "para\n\n    code line\n<n>\nfoo bar\n"
    assert reflow.reflow(text, "foo", 60) == (text, 5, 5)
    with pytest.raises(reflow.Refused) as caught:
        reflow.reflow("    code\n<b> x\nmore\n", "x", 60)
    assert str(caught.value) == "line 2 is an HTML line"
    assert reflow.reflow("- a\n    b\n<n> c\n", "c", 60) == ("- a\n    b\n<n> c\n", 3, 3), "a paragraph's line indented 4"


@pytest.mark.parametrize("text, phrase, why", [
    ("para\n\n\tcode\nfoo\n", "foo", "line 3 is indented 4, as an indented code block may be"),
    ("\t\tcode two\n", "two", "line 1 is indented 8, as an indented code block may be"),
    ("  \tcode two\n", "two", "line 1 is indented 4, as an indented code block may be"),
    ("para\n\n\tcode\n<n> x\n", "x", "line 4 is an HTML line"),
    ("one two\n\tthree\n", "two", "line 2's indent holds a tab"),
], ids=["a tab-indented code line before a paragraph", "two tabs", "spaces then a tab", "before a < line",
        "a tab-indented continuation"])
def test_a_tab_in_a_line_s_indent_counts_to_the_next_multiple_of_4_and_is_never_rewrapped(text, phrase, why):
    with pytest.raises(reflow.Refused) as caught:
        reflow.reflow(text, phrase, 60)
    assert str(caught.value) == why


def test_a_docstring_takes_the_same_rules_for_a_tab_in_an_indent():
    for src, phrase, why in (('def f():\n    """Run one\n    \ttwo."""\n', "one", "line 3's indent holds a tab"),
                             ('def f():\n    """Run one.\n\n    \tcode\n    more\n    """\n', "more",
                              "line 4 is indented 4, as an indented code block may be")):
        with pytest.raises(reflow.Refused) as caught:
            reflow.reflow_python(src, phrase, 60)
        assert str(caught.value) == why, src


@pytest.mark.parametrize("indent", ["\t", "\t\t", "  \t"], ids=["a tab", "two tabs", "spaces then a tab"])
def test_a_docstring_whose_opening_line_s_indent_holds_a_tab_is_not_rewrapped_through_that_line(indent):
    src = f'def f():\n{indent}"""Run one two three four five."""\n'
    with pytest.raises(reflow.Refused) as caught:
        reflow.reflow_python(src, "Run", 20)
    assert str(caught.value) == "line 2's indent holds a tab"


def test_the_command_line_refuses_a_docstring_whose_opening_line_s_indent_holds_a_tab_and_leaves_the_file(tmp_path, capsys):
    path = tmp_path / "a.py"
    path.write_text('def f():\n\t"""Run one two three four five."""\n', encoding="utf-8")
    assert reflow.main([str(path), "--containing", "Run", "--width", "20"]) == 2
    assert capsys.readouterr().err == f"ERROR: {path}: line 2's indent holds a tab\n"
    assert path.read_text(encoding="utf-8") == 'def f():\n\t"""Run one two three four five."""\n'


@pytest.mark.parametrize("option", [{"lines": (3, 3)}, {"from_line": 3}])
def test_a_rewrap_that_leaves_a_tab_indented_opening_line_as_it_was_is_not_refused_for_it(option):
    src = 'def f():\n\t"""Run.\n    one two three four five\n    """\n'
    out = reflow.reflow_python(src, "one two", 12, **option).text
    assert out == 'def f():\n\t"""Run.\n    one two\n    three\n    four\n    five\n    """\n'


def test_a_code_line_of_four_spaces_before_a_paragraph_is_left_as_it_was():
    text = "para\n\n    code\nfoo\n"
    assert reflow.reflow(text, "foo", 60) == (text, 4, 4)


def test_a_range_that_leaves_a_tab_indented_line_out_is_not_refused_for_it():
    text = "one\ntwo\n\tthree\n"
    assert reflow.reflow(text, "one", 60, lines=(1, 2)).text == "one two\n\tthree\n"
    for option in ({"from_line": 1}, {"lines": (1, 3)}):
        with pytest.raises(reflow.Refused) as caught:
            reflow.reflow(text, "one", 60, **option)
        assert str(caught.value) == "line 3's indent holds a tab", option
    before = "one\n\ttwo\nthree four\n"  # the tab-indented line before the lines rewrapped
    for option in ({"lines": (3, 3)}, {"from_line": 3}):
        assert reflow.reflow(before, "three", 60, **option).text == before, option


def test_a_tab_inside_a_line_s_text_is_as_before():
    assert reflow.reflow("one\ttwo\nthree\n", "three", 60).text == "one\ttwo three\n"


def test_a_phrase_of_spaces_alone_on_a_blank_line_is_left_as_it_is():
    assert reflow.reflow("a\n \nb\n", " ", 20) == ("a\n \nb\n", 2, 2)


def test_a_line_that_starts_with_a_less_than_sign_after_a_blank_line_or_an_html_line_is_an_html_line():
    for text, why in (("one\n\n<n> two\n", "line 3 is an HTML line"), ("<n> two\n", "line 1 is an HTML line"),
                      ("<!-- x -->\n<n> two\n", "line 2 is an HTML line"), ("# Title\n<n> two\n", "line 2 is an HTML line"),
                      ("```\nx\n```\n<n> two\n", "line 4 is an HTML line")):
        with pytest.raises(reflow.Refused) as caught:
            reflow.reflow(text, "two", 60)
        assert str(caught.value) == why, text


def test_a_word_longer_than_the_width_stays_whole_on_its_own_line():
    text = "a `scripts/a_very_long_name_indeed.py` b\n"
    assert reflow.reflow(text, "long", 10).text == "a\n`scripts/a_very_long_name_indeed.py`\nb\n"


def test_a_run_of_spaces_between_two_words_on_one_line_is_kept():
    text = "the line `+ <rule>  <file>:<line>` and\nmore\n"
    assert reflow.reflow(text, "rule", 120).text == "the line `+ <rule>  <file>:<line>` and more\n"


def test_a_paragraph_already_wrapped_greedily_at_the_width_is_unchanged():
    text = "one two three\nfour five six\nseven\n"
    assert reflow.reflow(text, "five", 15).text == text


def test_a_code_span_is_no_place_to_break_so_a_command_in_backticks_stays_on_one_line():
    """A space inside an inline code span is no place for a line break, so a command in backticks can still be copied
    from one line."""
    text = "Run the check with `scripts/change_counts.py --base origin/main` before the commit, and read what it prints there.\n"
    assert reflow.reflow(text, "Run the check", 60).text == (
        "Run the check with\n`scripts/change_counts.py --base origin/main` before the\ncommit, and read what it prints there.\n")


def test_a_code_span_after_several_words_is_found_where_it_lies():
    """Where a space lies is read with every space and word before it, so a span after three words is still held."""
    assert reflow.reflow("a b c `d e` f g\n", "a", 4).text == "a b\nc\n`d e`\nf g\n"

def test_a_code_span_wider_than_the_width_stays_whole_on_its_own_line():
    assert reflow.reflow("a `b c d e f` g\n", "a", 5).text == "a\n`b c d e f`\ng\n"


def test_a_code_span_that_crosses_a_line_is_joined_onto_one():
    assert reflow.reflow("x `y\nz` w\n", "x", 4).text == "x\n`y z`\nw\n"


def test_a_backtick_with_no_match_opens_no_code_span_and_its_words_are_cut_as_any():
    assert reflow.reflow("a `b c\n", "a", 3).text == "a\n`b\nc\n"


def test_a_backtick_a_backslash_escapes_opens_no_code_span():
    """`\\`` is a backtick, not the start of a code span, so the backtick after it opens none either."""
    assert reflow.reflow("a \\`b c` d\n", "a", 3).text == "a\n\\`b\nc`\nd\n"


def test_a_backtick_after_an_escaped_backslash_opens_a_code_span():
    """`\\\\` is a backslash, so the backtick after it opens a code span, and the span is held."""
    assert reflow.reflow("a \\\\`b c` d\n", "a", 3).text == "a\n\\\\`b c`\nd\n"


@pytest.mark.parametrize("option", [{"from_line": 2}, {"lines": (2, 2)}], ids=["from", "lines"])
def test_a_range_that_begins_inside_a_code_span_pairs_the_paragraph_s_backticks(option):
    """A range that begins inside a code span crossing into it pairs the backticks of the whole paragraph, so the span
    after it is read as one and held."""
    text = "l1 `a b\nc` `e f` g h i j\n"
    assert reflow.reflow(text, "c`", 5, **option).text == "l1 `a b\nc`\n`e f`\ng h i\nj\n"

def test_a_code_span_of_two_backticks_holds_a_single_one_and_is_kept_whole():
    assert reflow.reflow("a ``b ` c`` d\n", "a", 4).text == "a\n``b ` c``\nd\n"


def test_a_code_span_in_a_docstring_is_no_place_to_break():
    src = 'def f():\n    """Run `mara review --out x` here."""\n'
    assert reflow.reflow_python(src, "Run", 20).text == 'def f():\n    """Run\n    `mara review --out x`\n    here."""\n'


# How Markdown reads the start of a line, written apart from reflow's patterns, which hold more words to the one
# before them (any word of `-`, `=`, `*` and `_` alone): a list item, a heading, a block quote, a table row, an HTML
# line (any `<`, as reflow puts no word that starts with one first on a line but the first), a fence, a thematic break
# (three or more of `-`, `*` or `_`) or a setext underline; and, as GLOSSARY.md writes an entry, a line of its term
# alone or of one of its fields
MARKDOWN_BLOCK = re.compile(r"(?:[-*+]|\d{1,9}[.)])(?: |$)|#{1,6}(?: |$)|[>|<]|```|~~~"
                            r"|- *- *-[- ]*$|\* *\* *\*[* ]*$|_ *_ *_[_ ]*$|=+ *$|-+ *$"
                            r"|\*\*[^*]+\*\*:$|_[^_ ]+_:(?: |$)")
# of GENERATED_WORDS that start with `<`, those that start an HTML block CommonMark lets interrupt a paragraph; the
# others go on the paragraph a line that starts with them is in
INTERRUPTS = re.compile(r"<div>|<!--")
# words of every kind the module's docstring names: plain, block-starting (`######` and `10.` among them), a fence's
# marks, `-`, `=`, `*`, `_` alone, a backslash at the end, East Asian, code spans (one holding a space, one of two
# backticks holding one), an escaped backtick, two words parted by two spaces, a word with a tab inside it, a glossary
# term or field's name of one word, and the words that open and close a term of two
GENERATED_WORDS = ["a", "bb", "ccc", "-", "*", "+", "1.", "10.", "2)", "#", "######", "###x", ">", ">=3", "|", "|a|",
                   "<b>", "<div>", "<!--x", "```", "~~~x", "---", "===", "_", "**", "__", "***", "x\\", "中", "文字", "`c`", "q  r",
                   "**T**:", "_Av_:", "**Re", "ro**:", "`d e`", "``f ` g``", "\\`h", "t\tu"]
GENERATED_MARKERS = ["", "   ", "- ", "10. ", "  - "]  # the paragraph's first line: plain, indented, a list item's

CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)  # CommonMark's: a run of backticks to the next as long


def _broken_code_spans(text: str) -> collections.Counter[str]:
    """The code spans of `text` (CODE_SPAN, after the backticks a backslash escapes are taken out) that a line break
    parts, each by its words."""
    text = re.sub(r"(?<!\\)((?:\\\\)*)\\`", lambda m: m[1] + "\0", text)  # an escaped backtick opens nothing
    return collections.Counter(" ".join(m.group(0).split()) for m in CODE_SPAN.finditer(text) if "\n" in m.group(2))


def _east_asian(char: str) -> bool:
    return unicodedata.east_asian_width(char) in ("W", "F")


def _generated_paragraph(rng: random.Random) -> tuple[str, int]:
    """A paragraph of 1 to 13 words, "zq" among them, broken into ragged lines at its marker's hanging indent, and the
    indent. A line breaks only where reflow neither refuses nor ends the paragraph: not before a word Markdown would
    read as a block after a paragraph's line (one that starts with `<` only where INTERRUPTS says so), nor after a
    backslash, nor between two East Asian words, nor before the first line holds a word of its own."""
    marker = rng.choice(GENERATED_MARKERS)
    words = [rng.choice(GENERATED_WORDS) for _ in range(rng.randint(0, 12))]
    words.insert(rng.randint(0, len(words)), "zq")
    if not marker.strip():
        words.insert(0, "a")  # a line of no marker opens no block: the paragraph's own first word is plain
    indent = len(marker)
    lines = [marker + words[0]]

    def block(text: str) -> bool:  # a line after a paragraph's line that starts so is in no paragraph
        return bool(MARKDOWN_BLOCK.match(text)) and (not text.startswith("<") or bool(INTERRUPTS.match(text)))

    for before, word in zip(words, words[1:], strict=False):
        free = not (block(word) or before.endswith("\\") or (_east_asian(before[-1]) and _east_asian(word[0])))
        if free and len(lines) == 1:  # nor before the first line holds a word of its own: `  - ---` is a thematic break
            free = any(not MARKDOWN_BLOCK.match(w) and not re.fullmatch(r"[-=*_]+", w) for w in lines[0][indent:].split())
        if free and rng.random() < 0.3:
            lines.append(" " * indent + word)
        else:
            lines[-1] += " " + word
    while blocks := [n for n in range(1, len(lines)) if block(lines[n][indent:])]:
        lines[blocks[0] - 1] += " " + lines.pop(blocks[0])[indent:]  # a whole line Markdown reads as a block (`** *`)
    return "\n".join(lines) + "\n", indent


def test_on_generated_paragraphs_the_words_are_kept_no_line_but_the_first_starts_a_block_nor_is_one_of_its_own_and_a_second_run_changes_nothing():
    """The properties the module's docstring states for every paragraph, on 3,000 ragged paragraphs drawn from a fixed
    seed, none of which reflow refuses: its words and their order kept, no line but the first starting a block as
    Markdown reads one, the first line no block of its own (a lone marker, a thematic break, a setext underline), no
    line break parting a code span, and a second run at the same width unchanged. That every call ends is shown by the
    test ending."""
    rng = random.Random(465)
    for _ in range(3000):
        text, indent = _generated_paragraph(rng)
        width = rng.randint(1, 25)
        out = reflow.reflow(text, "zq", width).text
        failure = f"{text!r} at width {width}: {out!r}"
        assert out.split() == text.split(), failure
        assert re.sub(r"[ \n]", "", out) == re.sub(r"[ \n]", "", text), failure  # a tab inside a word kept
        first, *rest = out.rstrip("\n").split("\n")
        assert not any(MARKDOWN_BLOCK.match(line[indent:]) for line in rest), failure
        assert not rest or not re.fullmatch(r"(?:[-*+]|\d{1,9}[.)]|#{1,6}|[-=*_ ]+)", first[indent:]), failure
        assert reflow.reflow(out, "zq", width).text == out, failure
        assert not _broken_code_spans(out), failure


REFUSED = [
    ("one\ntwo\n", "three", "no line holds 'three'"),
    ("one two\n\ntwo three\n", "two", "lines 1, 3 hold 'two'"),
    ("```\ncode two\n```\n", "two", "line 2 is in a code fence"),
    ("| a | two |\n", "two", "line 1 is a table row"),
    ("# two\n", "two", "line 1 is a heading"),
    ("> two\n", "two", "line 1 is a block quote"),
    ("one two  \nthree\n", "two", "line 1 ends in a hard line break"),
    ("版本\n規則\n", "版本", "lines 1 and 2 join East Asian text, which a space would part"),
    ("<!-- two -->\n", "two", "line 1 is an HTML line"),
    ("one\n\n***\n", "***", "line 3 is a thematic break"),
    ("one\n\n===\n", "===", "line 3 is a setext underline"),
    ("Title\n---\n", "---", "line 2 is a thematic break or a setext underline"),
    ("Title words\n===\n", "Title", "line 2 may underline the paragraph as a heading"),
    ("*\n foo bar\n", "foo", "line 1 is a list item's marker alone"),
    ("    two\n    three\n", "two", "line 1 is indented 4, as an indented code block may be"),
    ("para\n\n\tcode\nfoo\n", "foo", "line 3 is indented 4, as an indented code block may be"),
    ("**two**:\nthree\n", "two", "line 1 is a glossary term line"),
    ("one\n_Avoid_: two\n", "two", "line 2 is a glossary field line"),
    ("see\n\n**Reviewer\nround**:\n", "round", "lines 3-4 would join into a glossary term line"),
]
REFUSED_IDS = ["no line", "two lines", "a fence", "a table row", "a heading", "a block quote", "a hard break",
               "East Asian text", "an HTML line", "a thematic break", "a setext underline", "a line of dashes",
               "a setext heading", "a marker alone", "an indented code block", "a tab-indented code block", "a glossary term", "a glossary field",
               "a term written over lines"]


@pytest.mark.parametrize("text, phrase, why", REFUSED, ids=REFUSED_IDS)
def test_what_cannot_be_rewrapped_safely_is_refused(text, phrase, why):
    with pytest.raises(reflow.Refused) as caught:
        reflow.reflow(text, phrase, 120)
    assert str(caught.value) == why


def test_the_command_line_rewraps_the_file_in_place_and_says_which_lines(tmp_path, capsys):
    path = tmp_path / "doc.md"
    path.write_text("one two\nthree four\n", encoding="utf-8")
    assert reflow.main([str(path), "--containing", "four", "--width", "30"]) == 0
    assert path.read_text(encoding="utf-8") == "one two three four\n"
    assert capsys.readouterr().out == f"{path}: lines 1-2 rewrapped\n"


def test_the_command_line_says_so_when_nothing_changes(tmp_path, capsys):
    path = tmp_path / "doc.md"
    path.write_text("one two three four\n", encoding="utf-8")
    assert reflow.main([str(path), "--containing", "four"]) == 0
    assert capsys.readouterr().out == f"{path}: line 1 already wrapped\n"


@pytest.mark.parametrize("name, text, phrase, why", [
    ("doc.txt", "one two\n", "two", "not a Markdown or Python file"),
    ("COMMIT_EDITMSG", "one two\n", "two", "not a Markdown or Python file"),
    *(("doc.md", *case) for case in REFUSED),
], ids=["not markdown", "commit message", *REFUSED_IDS])
def test_the_command_line_refuses_with_exit_2_and_leaves_the_file(tmp_path, capsys, name, text, phrase, why):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    assert reflow.main([str(path), f"--containing={phrase}"]) == 2  # = for a phrase that looks like an option (---)
    assert path.read_text(encoding="utf-8") == text
    assert capsys.readouterr().err == f"ERROR: {path}: {why}\n"


def test_the_command_line_refuses_a_file_that_is_not_there(tmp_path, capsys):
    path = tmp_path / "gone.md"
    assert reflow.main([str(path), "--containing", "two"]) == 2
    assert capsys.readouterr().err == f"ERROR: {path}: no such file\n"


def test_lines_rewraps_only_the_named_lines_of_a_long_list_item(tmp_path, capsys):
    text = (
        "3. **Step three** keep this first line ragged\n"
        "   and keep line two as it is\n"
        "   three four\n"
        "   five six seven eight\n"
        "   nine\n"
        "   and keep the tail untouched too\n"
    )
    path = tmp_path / "doc.md"
    path.write_text(text, encoding="utf-8")
    assert reflow.main([str(path), "--containing", "five", "--lines", "3-5", "--width", "20"]) == 0
    expected = (
        "3. **Step three** keep this first line ragged\n"
        "   and keep line two as it is\n"
        "   three four five\n"
        "   six seven eight\n"
        "   nine\n"
        "   and keep the tail untouched too\n"
    )
    assert path.read_text(encoding="utf-8") == expected
    assert capsys.readouterr().out == f"{path}: lines 3-5 rewrapped\n"


def test_lines_are_the_file_s_lines_as_help_says_not_the_paragraph_s(tmp_path, capsys):
    with pytest.raises(SystemExit):
        reflow.main(["--help"])
    assert "rewrap only file lines <a>-<b> of the paragraph (1-based)" in " ".join(capsys.readouterr().out.split())
    text = "# Title\n\n3. **Step** one two\n   three\n   four five\n   six\n"
    path = tmp_path / "doc.md"
    path.write_text(text, encoding="utf-8")
    assert reflow.main([str(path), "--containing", "four", "--lines", "4-5", "--width", "30"]) == 0
    assert path.read_text(encoding="utf-8") == "# Title\n\n3. **Step** one two\n   three four five\n   six\n"


def test_from_rewraps_until_a_new_line_ends_where_an_old_one_did_and_leaves_the_rest():
    """At width 20 the rewrap from line 1 ends its second line on "eight", where line 2 ended: lines 3 to 5 stay as
    they were, the ragged ones too, which the whole paragraph's rewrap would have joined."""
    text = "one two three four five six\nseven eight\nnine ten eleven\ntwelve\nthirteen\n"
    out = reflow.reflow(text, "five", 20, from_line=1)
    assert out.text == "one two three four\nfive six seven eight\nnine ten eleven\ntwelve\nthirteen\n"
    assert (out.first, out.last) == (1, 2)


def test_from_runs_to_the_paragraph_s_end_when_no_new_line_ends_where_an_old_one_did():
    text = "one two three four five six\nseven\neight nine ten\neleven twelve\n\nafter\n"
    out = reflow.reflow(text, "five", 20, from_line=1)
    assert out.text == "one two three four\nfive six seven eight\nnine ten eleven\ntwelve\n\nafter\n"
    assert (out.first, out.last) == (1, 4)


def test_from_rewraps_on_past_an_old_line_end_met_before_the_phrase_s_line():
    """The rewrap's second line ends on "eight", where line 2 ended, but the phrase is on line 3: the rewrap goes on to
    its fourth line, which ends on "thirteen" where line 3 ended, and line 4 stays."""
    text = "one two three four five\nsix seven eight\nnine ten eleven twelve thirteen\nfourteen\n"
    out = reflow.reflow(text, "thirteen", 20, from_line=1)
    assert out.text == "one two three four\nfive six seven eight\nnine ten eleven\ntwelve thirteen\nfourteen\n"
    assert (out.first, out.last) == (1, 3)


def test_from_rewraps_a_ragged_line_after_the_phrase_s_line_when_the_phrase_s_line_is_wrapped_already():
    """Line 1 is as the rewrap would have it and ends where an old line ends; line 2, after it, is ragged: the rewrap
    goes on past line 1 to where it changes, then to the next old line end it meets."""
    text = "one two three four\nfive six\nseven eight nine ten\neleven\n"
    out = reflow.reflow(text, "two", 20, from_line=1)
    assert out.text == "one two three four\nfive six seven eight\nnine ten eleven\n"
    assert (out.first, out.last) == (1, 4)


def test_from_leaves_a_paragraph_the_rewrap_would_not_change():
    text = "one two three four\nfive six seven eight\nnine\n"
    assert reflow.reflow(text, "two", 20, from_line=1).text == text


def test_from_in_a_docstring_goes_on_past_a_line_the_rewrap_leaves_as_it_was():
    """The docstring's first line, its quotes and indent with it, is as the rewrap writes it; line 3 is ragged: the
    rewrap reads the old lines as it writes them, so it goes on past line 2 to the paragraph's end."""
    text = 'def f():\n    """one two three four\n    five six\n    seven eight nine ten\n    eleven"""\n'
    out = reflow.reflow_python(text, "two", 25, from_line=2)
    assert out.text == 'def f():\n    """one two three four\n    five six seven eight\n    nine ten eleven"""\n'
    assert (out.first, out.last) == (2, 5)


def test_from_and_lines_together_are_refused_by_the_function_too():
    with pytest.raises(reflow.Refused, match="--from and --lines do not go together"):
        reflow.reflow("one two\nthree four\n", "two", 20, lines=(1, 1), from_line=1)


def test_from_works_in_a_docstring_and_keeps_its_quotes():
    text = 'def f():\n    """one two three four five six\n    seven eight\n    nine ten eleven\n    twelve"""\n'
    out = reflow.reflow_python(text, "five", 25, from_line=2)
    assert out.text == ('def f():\n    """one two three four\n    five six seven eight\n    nine ten eleven\n'
                        '    twelve"""\n')
    assert (out.first, out.last) == (2, 3)


@pytest.mark.parametrize("argv, why", [
    (["--from", "3", "--lines", "3-4"], "--from and --lines do not go together"),
    (["--from", "1"], "line 1 leaves the paragraph (lines 2-4)"),
    (["--from", "4"], "line 4 comes after the phrase's line (line 3)"),
    (["--from", "0"], "invalid line 0; expected a line from 1"),
], ids=["with lines", "before start", "after phrase", "zero"])
def test_from_refusals_exit_2_with_exact_message_and_leave_the_file(tmp_path, capsys, argv, why):
    text = "\none two\nthree four\nfive six\n\nafter\n"
    path = tmp_path / "doc.md"
    path.write_text(text, encoding="utf-8")
    assert reflow.main([str(path), "--containing", "three", *argv]) == 2
    assert path.read_text(encoding="utf-8") == text
    assert capsys.readouterr().err == f"ERROR: {path}: {why}\n"


def test_from_on_the_command_line_says_which_lines_it_rewrapped(tmp_path, capsys):
    path = tmp_path / "doc.md"
    path.write_text("one two three four five six\nseven eight\nnine ten eleven\ntwelve thirteen\n", encoding="utf-8")
    assert reflow.main([str(path), "--containing", "five", "--from", "1", "--width", "20"]) == 0
    assert capsys.readouterr().out == f"{path}: lines 1-2 rewrapped\n"


@pytest.mark.parametrize("spec, why", [
    ("1-3", "lines 1-3 leave the paragraph (lines 2-4)"),
    ("3-5", "lines 3-5 leave the paragraph (lines 2-4)"),
    ("2-2", "lines 2-2 do not hold the phrase's line (line 3)"),
    ("4-2", "invalid line range '4-2'; expected <a>-<b> with 1 <= a <= b"),
    ("0-3", "invalid line range '0-3'; expected <a>-<b> with 1 <= a <= b"),
    ("bad", "invalid line range 'bad'; expected <a>-<b>"),
], ids=["before start", "after end", "misses phrase", "reversed", "zero", "malformed"])
def test_lines_refusals_exit_2_with_exact_message_and_leave_the_file(tmp_path, capsys, spec, why):
    text = "before\n\none two\nthree four\nfive six\n\nafter\n"
    # lines 1: before, 2: blank, 3: one two, 4: three four, 5: five six -> wait, let's put paragraph on lines 2-4
    text = "\none two\nthree four\nfive six\n\nafter\n"
    path = tmp_path / "doc.md"
    path.write_text(text, encoding="utf-8")
    assert reflow.main([str(path), "--containing", "three", "--lines", spec]) == 2
    assert path.read_text(encoding="utf-8") == text
    assert capsys.readouterr().err == f"ERROR: {path}: {why}\n"


def test_python_docstrings_rewrap_module_class_and_function_and_keep_quotes_and_code(tmp_path, capsys):
    src = (
        '"""Module first\n'
        'line continues here.\n'
        '\n'
        'Second paragraph.\n'
        '"""\n'
        '\n'
        'class Box:\n'
        '    """Class doc\n'
        '    wrapped here."""\n'
        '\n'
        '    def method(self):\n'
        '        """One two\n'
        '        three four five."""\n'
        '        return 1\n'
    )
    path = tmp_path / "mod.py"
    path.write_text(src, encoding="utf-8")
    assert reflow.main([str(path), "--containing", "Module", "--width", "120"]) == 0
    assert capsys.readouterr().out == f"{path}: lines 1-2 rewrapped\n"
    assert reflow.main([str(path), "--containing", "Class doc", "--width", "120"]) == 0
    assert capsys.readouterr().out == f"{path}: lines 7-8 rewrapped\n"
    assert reflow.main([str(path), "--containing", "three four", "--width", "24"]) == 0
    # line 10: '        """One two' (18), + ' three' = 24 fits; '        four five."""' (21 <= 24)
    out = path.read_text(encoding="utf-8")
    assert out == (
        '"""Module first line continues here.\n'
        '\n'
        'Second paragraph.\n'
        '"""\n'
        '\n'
        'class Box:\n'
        '    """Class doc wrapped here."""\n'
        '\n'
        '    def method(self):\n'
        '        """One two three\n'
        '        four five."""\n'
        '        return 1\n'
    )
    # closing quotes count in width: at width 20, '        three four' (18) fits alone, while 'five."""' (16) wraps
    wrapped = reflow.reflow_python(out, "four five", 20).text
    assert '        """One two\n        three four\n        five."""\n        return 1\n' in wrapped
    # and on a 2-word line where '        four five' (17 <= 19) fits but '        four five."""' (21 > 19) wraps:
    short = 'def f():\n    """four five."""\n'
    assert reflow.reflow_python(short, "four", 17).text == 'def f():\n    """four\n    five."""\n'


@pytest.mark.parametrize("src, phrase, why", [
    ('x = "in code"\n', "in code", "line 1 is not in a docstring"),
    ('# a comment\nx = 1\n', "comment", "line 1 is not in a docstring"),
    ('S = """not a docstring\nsecond line\n"""\n', "not a docstring", "line 1 is not in a docstring"),
    ('"""\n```\nfenced line\n```\n"""\n', "fenced", "line 3 is in a code fence"),
    ('"""\n| a | cell |\n"""\n', "cell", "line 2 is a table row"),
    ('"""\n    indented code\n    line two\n"""\n', "indented", "line 2 is indented 4, as an indented code block may be"),
    ('def f():\n    """Doc.\n\n    **Reviewer\n    round**:\n    """\n', "round",
     "lines 4-5 would join into a glossary term line"),
    ('def f():\n    """**Reviewer\n    round**:\n    """\n', "round", "lines 2-3 would join into a glossary term line"),
], ids=["code", "comment", "non-docstring string", "docstring fence", "docstring table", "docstring indented block",
        "a docstring's term written over lines", "a docstring opening with a term written over lines"])
def test_python_refusals_reject_code_comments_non_docstrings_and_markdown_blocks(tmp_path, capsys, src, phrase, why):
    path = tmp_path / "mod.py"
    path.write_text(src, encoding="utf-8")
    assert reflow.main([str(path), "--containing", phrase]) == 2
    assert path.read_text(encoding="utf-8") == src
    assert capsys.readouterr().err == f"ERROR: {path}: {why}\n"


def test_generated_lines_and_docstrings_keep_words_surrounding_lines_and_idempotence():
    """Property test (fixed seed): --lines slices, --from runs and Python docstrings keep words/order, leave lines
    outside the range or docstring untouched byte for byte, keep opening/closing quotes, and --lines and docstrings are
    unchanged on a second run; --from rewraps the lines it rewraps as the whole rest's rewrap begins; and --lines and
    --from part no code span the paragraph did not (one that crosses a line they keep may stay parted)."""
    rng = random.Random(477)
    for _ in range(500):
        para, indent = _generated_paragraph(rng)
        plines = para.rstrip("\n").split("\n")
        if len(plines) >= 2:
            # test --lines on a subrange holding "zq"
            zq_idx = next(i for i, ln in enumerate(plines) if "zq" in ln)
            lo = rng.randint(0, zq_idx)
            hi = rng.randint(zq_idx, len(plines) - 1)
            width = rng.randint(5, 30)
            res = reflow.reflow(para, "zq", width, lines=(lo + 1, hi + 1))
            out_lines = res.text.rstrip("\n").split("\n")
            assert out_lines[:lo] == plines[:lo]
            after_count = len(plines) - 1 - hi
            if after_count:
                assert out_lines[-after_count:] == plines[hi + 1:]
            assert res.text.split() == para.split() and re.sub(r"[ \n]", "", res.text) == re.sub(r"[ \n]", "", para)
            assert _broken_code_spans(res.text) <= _broken_code_spans(para)  # one the lines kept part may stay parted
            new_hi = len(out_lines) - after_count
            assert reflow.reflow(res.text, "zq", width, lines=(lo + 1, new_hi)).text == res.text
            # test --from from a line at or before "zq": the lines before it, and those after the line it stops at,
            # stay byte for byte; the lines it rewraps are how the rewrap of the whole rest begins; the words stay
            a = rng.randint(0, zq_idx)
            res = reflow.reflow(para, "zq", width, from_line=a + 1)
            out_lines = res.text.rstrip("\n").split("\n")
            assert out_lines[:a] == plines[:a] and res.text.split() == para.split()
            assert re.sub(r"[ \n]", "", res.text) == re.sub(r"[ \n]", "", para)
            assert _broken_code_spans(res.text) <= _broken_code_spans(para)
            after_count = len(plines) - res.last
            assert out_lines[len(out_lines) - after_count:] == plines[res.last:]
            rest = reflow.reflow(para, "zq", width, lines=(a + 1, len(plines))).text.rstrip("\n").split("\n")[a:]
            assert out_lines[a:len(out_lines) - after_count] == rest[:len(out_lines) - after_count - a]
        # test inside a Python function docstring (plain words so quotes don't clash with markdown markers)
        words = [rng.choice(["alpha", "beta", "gamma", "delta", "eps"]) for _ in range(rng.randint(2, 10))]
        words.insert(rng.randint(0, len(words)), "zq")
        raw = ["        " + " ".join(words[:2])]
        i = 2
        while i < len(words):
            step = rng.randint(1, 3)
            raw.append("        " + " ".join(words[i:i + step]))
            i += step
        raw[0] = '        """' + raw[0].lstrip()
        raw[-1] = raw[-1] + '"""'
        py = "def f():\n" + "\n".join(raw) + "\n        return 0\n"
        width = rng.randint(18, 40)
        once = reflow.reflow_python(py, "zq", width).text
        assert once.startswith('def f():\n        """') and once.endswith('"""\n        return 0\n')
        assert once.replace('"""', "").split() == py.replace('"""', "").split()
        assert reflow.reflow_python(once, "zq", width).text == once
