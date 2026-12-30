"""scripts/wording_search.py, the search of every place a wording is written (docs/agents/issue-tracker.md, "Every place
a rule or a concept is described"): `find` on a file's text, `group_of` on a path, `apart` on a file's text, and `main`
on this repository (tests/SEAMS.md, "The wording search")."""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import wording_search  # noqa: E402


def test_a_wording_split_across_adjacent_python_string_literals_is_found_at_the_line_it_starts_on():
    text = 'x = 1\nMSG = ("需要：`started_on`、影"\n       "子階段結束時的基線報告")\n'
    assert wording_search.find(text, "scripts/a.py", "影子階段") == [2]


def test_a_wording_wrapped_in_a_paragraph_a_comment_or_a_quote_is_found_and_its_words_keep_a_space_between_them():
    md = "Intro.\n\nThe Weekly governance\ncheck runs on the host.\n"
    assert wording_search.find(md, "README.md", "Weekly governance check") == [3]
    py = "x = 1\n    # a value the Weekly\n    # governance check reads\n"
    assert wording_search.find(py, "scripts/a.py", "Weekly governance check") == [2]
    quoted = "> the Weekly governance\n> check\n"
    assert wording_search.find(quoted, "docs/a.md", "Weekly governance check") == [1]
    assert wording_search.find("Weeklygovernancecheck", "a.txt", "Weekly governance check") == []
    assert wording_search.find("Weekly governance checks", "a.txt", "Weekly governance check") == [1]


def test_a_path_is_grouped_by_the_path_alone_and_the_changelog_by_whether_the_line_is_a_version_row():
    group = wording_search.group_of
    assert group("docs/calibration-2026-12-24.md") == wording_search.DATED
    assert group("docs/governance-check-2026-12-26.md") == wording_search.DATED
    assert group("docs/CHANGELOG.md", "| 2026-12-26 | v0.35.1 | 腳本 … |") == wording_search.DATED
    assert group("docs/CHANGELOG.md", "- 報告正文（第一到十部…）任何實質變更升 minor") == wording_search.LIVING
    assert group("docs/adr/0005-jury-outcome.md") == wording_search.ADR
    assert group("docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.md") == wording_search.BUILT
    assert group("docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.html") == wording_search.BUILT
    assert group("docs/workbench/index.html") == wording_search.BUILT
    assert group("tests/fixtures/pooled-alpha-2026-12-24.json") == wording_search.LIVING
    assert group("README.md") == wording_search.LIVING
    assert group("scripts/calibrate.py") == wording_search.LIVING


def test_words_apart_are_listed_by_the_unit_that_holds_every_word_and_not_where_the_whole_wording_is():
    md = ("The governance check runs weekly.\nIt is weekly.\n\n"
          "The Weekly governance\ncheck, whole.\n\n"
          "Only governance here.\n\n"
          "A check, each week\nweekly, of governance.\n")
    assert wording_search.apart(md, "README.md", "Weekly governance check") == []
    assert wording_search.apart(md, "README.md", "weekly governance check") == [1, 9]
    py = ('x = 1\n# the check of the\n# governance, weekly\ny = 2\nMSG = ("a weekly "\n       "governance check")\n'
          'z = "check governance weekly"\n')
    assert wording_search.apart(py, "scripts/a.py", "weekly governance check") == [2, 7]
    apart_comments = "# governance\n\n# check weekly\n"
    assert wording_search.apart(apart_comments, "scripts/a.py", "weekly governance check") == []
    other = "weekly\ngovernance check\n"
    assert wording_search.apart(other, "a.txt", "weekly governance check") == []


def test_main_lists_each_place_on_this_repository_under_its_group_the_living_files_first(capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    assert wording_search.main(["影子階段"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "== 影子階段"
    assert out[1].startswith(f"{wording_search.LIVING} (")
    living = out[1:out.index(next(line for line in out[1:] if not line.startswith(("  ", wording_search.LIVING))))]
    split_at = next(n for n, line in enumerate(
        (ROOT / "tests" / "test_governance_workspace.py").read_text(encoding="utf-8").splitlines(), 1) if line.endswith("、影'"))
    assert any(line.startswith(f"  tests/test_governance_workspace.py:{split_at}: ") for line in living), living


def test_main_exits_2_on_no_wording(capsys):
    try:
        wording_search.main([])
    except SystemExit as e:
        assert e.code == 2
    else:
        raise AssertionError("main took no wording")


def test_main_lists_a_line_once_however_many_times_the_wording_occurs_on_it(tmp_path, capsys, monkeypatch):
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a.md").write_text("check, check and check\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "a.md"], check=True)
    monkeypatch.chdir(tmp_path)
    assert wording_search.main(["check"]) == 0
    assert [line for line in capsys.readouterr().out.splitlines() if line.startswith("  ")] == [
        "  a.md:1: check, check and check"]


ENGLISH = ("panel", "admission", "threshold", "governance", "check", "weekly")
CHINESE = "影子階段面板准入門檻人工裁決"
MARKERS = ("", "> ", "> > ", "# ", "## ", "// ", "* ", "  ")
PREFIXES = ("", "r", "f", "b", "u", "R", "F", "rb", "Rb", "fr", "rf", "Br")


def _wrapped(rng, wording: str) -> str:
    """`wording` broken at random points as a hand-wrapped paragraph or comment breaks it: a line break, an indent and
    a marker, at a space of an English wording, between any two characters of a Chinese one."""
    cuts = [i for i, ch in enumerate(wording) if ch == " "] if " " in wording or wording.isascii() else list(range(1, len(wording)))
    out, last = [], 0
    for i in sorted(rng.sample(cuts, rng.randint(0, min(3, len(cuts))))):
        out.append(wording[last:i])
        last = i + (1 if wording[i] == " " else 0)
    out.append(wording[last:])
    return "".join(part if n == 0 else "\n" + " " * rng.randint(0, 6) + rng.choice(MARKERS) + part
                   for n, part in enumerate(out))


def _literals(rng, wording: str, quote: str) -> str:
    """`wording` split into two adjacent Python string literals at one random point, the second on the same line or
    the next, with a prefix, the first opened and the second closed by the caller with `quote`."""
    i = rng.randint(1, len(wording) - 1)
    gap = rng.choice((" ", "", "\n    ", "\n        "))
    return f"{wording[:i]}{quote}{gap}{rng.choice(PREFIXES)}{quote}{wording[i:]}"


def test_a_generated_wording_wrapped_or_split_is_found_at_the_line_it_starts_on():
    import random

    rng = random.Random(726)
    for case in range(2000):
        if rng.random() < 0.5:
            wording = " ".join(rng.sample(ENGLISH, rng.randint(1, 4)))
        else:
            wording = "".join(rng.sample(CHINESE, rng.randint(2, 6)))
        python = rng.random() < 0.4
        before = ["x = 0" if python else "1 2 3" for _ in range(rng.randint(0, 5))]
        if python:
            quote = rng.choice("'\"")
            last = f"    s = {rng.choice(PREFIXES)}{quote}9 {_literals(rng, wording, quote)} 7{quote}"
        else:
            last = f"0 {_wrapped(rng, wording)} 8"
        text = "\n".join([*before, last]) + "\n"
        path = "scripts/g.py" if python else "docs/g.md"
        assert len(before) + 1 in wording_search.find(text, path, wording), (case, wording, text)


def test_a_string_literal_boundary_joins_without_a_space_and_only_in_python_and_an_english_word_is_not_split_by_a_break():
    find = wording_search.find
    assert find('x = ("Weekly" "governance check")\n', "a.py", "Weekly governance check") == []
    assert find('x = ("Weekly " "governance check")\n', "a.py", "Weekly governance check") == [1]
    assert find('x = ("Week" "ly governance check")\n', "a.py", "Weekly governance check") == [1]
    assert find("some\nthing\n", "a.md", "something") == []
    assert find("Weekly\n\ngovernance\n", "a.md", "Weekly governance") == []
    assert find('影" "子階段\n', "a.md", "影子階段") == []


def test_an_f_string_is_a_joined_unit_and_chinese_words_apart_are_the_parts_the_caller_gives():
    assert wording_search.apart('x = f"governance weekly {y}"\n', "b.py", "weekly governance") == [1]
    assert wording_search.apart('x = (f"governance {y} "\n     "weekly")\n', "b.py", "weekly governance") == [1]
    assert wording_search.find("影子階段在此\n", "a.md", "影子 階段") == [1]
    assert wording_search.apart("影子階段在此\n", "a.md", "影子 階段") == []
    assert wording_search.apart("階段的影子\n", "a.md", "影子 階段") == [1]


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    return tmp_path


def _places(out: str) -> list[str]:
    return [line for line in out.splitlines() if line.startswith("  ")]


def test_main_below_the_root_reads_every_tracked_file_by_its_path_from_the_root(tmp_path, capsys, monkeypatch):
    repo = _repo(tmp_path, {"docs/CHANGELOG.md": "| 2026-12-26 | v0.1.0 | the Weekly check |\n",
                            "docs/gone.md": "Weekly\n", "x.txt": "a\fb\nWeekly\n"})
    (repo / "docs" / "gone.md").unlink()
    monkeypatch.chdir(repo / "docs")
    assert wording_search.main(["Weekly"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert "dated records (1)" in out and "living files (1)" in out, out
    assert out[out.index("dated records (1)") + 1] == "  docs/CHANGELOG.md:1: | 2026-12-26 | v0.1.0 | the Weekly check |"
    assert out[out.index("living files (1)") + 1] == "  x.txt:2: Weekly"


def test_main_lists_a_line_once_among_the_words_apart_however_many_units_start_on_it(tmp_path, capsys, monkeypatch):
    _repo(tmp_path, {"a.py": 'x = "check governance weekly"  # weekly check, governance\n'})
    monkeypatch.chdir(tmp_path)
    assert wording_search.main(["weekly governance check", "--words"]) == 0
    assert _places(capsys.readouterr().out) == ['  a.py:1: x = "check governance weekly"  # weekly check, governance']


DASH_FILES = {"a.md": "run gh with --body-file\n", "b.md": "git commit --amend, then --words and\n--amend again\n",
          "c.md": "a --wor\nx\n"}


def _heading_lines(out: str) -> list[str]:
    """The lines that open each wording's places, `== <wording>`, and, with --words, its `words apart (<count>)`."""
    return [line for line in out.splitlines() if line.startswith("== ") or line.startswith("words apart (")]


def test_main_searches_a_wording_that_starts_with_a_dash_as_given(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(_repo(tmp_path, DASH_FILES))
    assert wording_search.main(["--body-file"]) == 0
    out = capsys.readouterr().out
    assert _heading_lines(out) == ["== --body-file"]
    assert _places(out) == ["  a.md:1: run gh with --body-file"]


@pytest.mark.parametrize("argv", [["--words", "--amend"], ["--amend", "--words"]])
def test_main_takes_words_wherever_it_stands_beside_a_wording_that_starts_with_a_dash(tmp_path, capsys, monkeypatch, argv):
    monkeypatch.chdir(_repo(tmp_path, DASH_FILES))
    assert wording_search.main(argv) == 0
    out = capsys.readouterr().out
    assert _heading_lines(out) == ["== --amend", "words apart (0)"]
    assert _places(out) == ["  b.md:1: git commit --amend, then --words and", "  b.md:2: --amend again"]


def test_main_takes_no_abbreviation_of_words_so_one_is_a_wording(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(_repo(tmp_path, DASH_FILES))
    assert wording_search.main(["--wor", "x"]) == 0
    assert _heading_lines(capsys.readouterr().out) == ["== --wor", "== x"]


def test_main_searches_words_itself_after_a_double_dash(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(_repo(tmp_path, DASH_FILES))
    assert wording_search.main(["--", "--words"]) == 0
    out = capsys.readouterr().out
    assert _heading_lines(out) == ["== --words"]
    assert _places(out) == ["  b.md:1: git commit --amend, then --words and"]


@pytest.mark.parametrize("argv", [["--words"], ["--"]])
def test_main_exits_2_when_no_wording_is_left(capsys, argv):
    with pytest.raises(SystemExit) as exited:
        wording_search.main(argv)
    assert exited.value.code == 2
    assert "required: wording" in capsys.readouterr().err


def test_main_prints_its_help_for_help_after_a_wording_and_searches_it_after_a_double_dash(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(_repo(tmp_path, DASH_FILES))
    with pytest.raises(SystemExit) as exited:
        wording_search.main(["x", "--help"])
    assert exited.value.code == 0
    assert capsys.readouterr().out.startswith("usage: ")
    assert wording_search.main(["--", "--help"]) == 0
    assert _heading_lines(capsys.readouterr().out) == ["== --help"]


def test_on_generated_arguments_every_one_is_a_wording_but_words_before_the_first_double_dash_and_that_double_dash(
        tmp_path, capsys, monkeypatch):
    """The docstring's rule for `--words` and `--`, on 300 lists drawn from a fixed seed over plain words, words that
    start with `-` (an abbreviation of --words among them), `--words` and `--`: the wordings, in their order, are every
    argument but the `--words` before the first `--` and that `--`, and --words is on where one stands before it."""
    monkeypatch.chdir(_repo(tmp_path, {"a.md": "a\n"}))
    rng = random.Random(822)
    pool = ["a", "b c", "-", "-n", "--amend", "--wor", "--words=x", "--words", "--words", "--", "--"]
    for _ in range(300):
        argv = [rng.choice(pool) for _ in range(rng.randint(0, 6))]
        end = next((n for n, a in enumerate(argv) if a == "--"), len(argv))
        wordings = [a for a in argv[:end] if a != "--words"] + argv[end + 1:]
        words = "--words" in argv[:end]
        if not wordings:
            with pytest.raises(SystemExit) as exited:
                wording_search.main(argv)
            assert exited.value.code == 2, argv
            capsys.readouterr()
            continue
        assert wording_search.main(argv) == 0, argv
        lines = _heading_lines(capsys.readouterr().out)
        expected = [line for w in wordings for line in [f"== {w}", *(["words apart (0)"] * words)]]
        assert lines == expected, argv
