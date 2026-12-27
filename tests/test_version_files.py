"""scripts/version_files.py: what scripts/renumber.py and scripts/version_commit.py both compute about a version commit
(the next version, a row's version, __version__, the demo rebuild)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import version_files  # noqa: E402


def test_the_next_version_is_the_next_patch():
    assert version_files.next_version("0.13.9") == "0.13.10"
    assert version_files.next_version("1.0.0") == "1.0.1"


def test_a_row_takes_another_version_and_keeps_every_other_cell():
    assert (version_files.with_row_version("| 2026-11-19 | v0.13.1 | 摘要 v0.13.1 | t | 0 |\n", "0.13.2")
            == "| 2026-11-19 | v0.13.2 | 摘要 v0.13.1 | t | 0 |\n")


def test_the_version_is_read_from_and_written_into_the_version_file():
    text = '"""mara."""\n\n__version__ = "1.2.3"\n'
    assert version_files.version_of(text) == "1.2.3"
    assert version_files.version_of("no version here\n") is None
    assert version_files.with_version(text, "1.2.4") == '"""mara."""\n\n__version__ = "1.2.4"\n'


def test_the_demo_is_rebuilt_by_the_builder_of_the_root_given_and_a_builder_that_fails_raises(tmp_path):
    (tmp_path / "scripts").mkdir()
    builder = tmp_path / "scripts" / "build_workbench_demo.py"
    builder.write_text("import pathlib\npathlib.Path('built').write_text('yes')\n", encoding="utf-8")
    version_files.rebuild_demo(tmp_path)
    assert (tmp_path / "built").read_text(encoding="utf-8") == "yes", "it ran in the root, with the root's builder"
    builder.write_text("raise SystemExit(3)\n", encoding="utf-8")
    with pytest.raises(subprocess.CalledProcessError):
        version_files.rebuild_demo(tmp_path)


def test_a_minor_is_a_version_whose_patch_is_zero():
    assert version_files.is_minor("0.38.0") and version_files.is_minor("1.0.0")
    assert not version_files.is_minor("0.38.1") and not version_files.is_minor("0.38.10")


def test_the_cover_takes_a_version_and_a_date_on_its_revision_line_and_keeps_the_rest():
    cover = "# 封面\n\n**版本：v0.30.0**　**日期：2026-12-26**（報告修訂；初版 v0.1.0）　**類型：RPT**\n\n其餘。\n"
    assert version_files.cover_date(cover) == "2026-12-26"
    assert version_files.with_cover(cover, "0.39.0", "2026-12-28") == cover.replace("v0.30.0", "v0.39.0").replace("2026-12-26", "2026-12-28")
    assert version_files.with_cover("# 封面\n\n**類型：RPT**\n", "0.39.0", "2026-12-28") is None
    assert version_files.cover_date("# 封面\n") is None


def test_the_report_files_are_those_the_report_scripts_write():
    import build_html
    import build_report

    assert version_files.REPORT_FILES == ("docs/parts/00_cover.md", build_report.OUT.relative_to(ROOT).as_posix(),
                                          build_html.OUT.relative_to(ROOT).as_posix())


def test_the_cover_keeps_every_character_but_its_first_revision_line_s_on_generated_covers():
    """with_cover changes the first revision line's version and date alone, and returns None for a cover with none: on
    covers of text around none, one or two revision lines, each at a line's start, from a fixed seed, the result is the
    cover with the first line's version and date replaced, or None."""
    import random

    rng = random.Random(751)
    alphabet = "ab 版本日期：*　v0.1-\n"

    def text() -> str:
        t = "".join(rng.choice(alphabet) for _ in range(rng.randrange(40)))
        return t + "\n" if t and not t.endswith("\n") else t  # what follows it opens a line

    def line() -> str:
        return (f"**版本：v{rng.randrange(9)}.{rng.randrange(99)}.{rng.randrange(9)}**　"
                f"**日期：20{rng.randrange(10, 99)}-{rng.randrange(1, 13):02}-{rng.randrange(1, 29):02}**")

    for _ in range(3000):
        version, date = f"{rng.randrange(9)}.{rng.randrange(99)}.0", f"2026-{rng.randrange(1, 13):02}-{rng.randrange(1, 29):02}"
        lines = [line() for _ in range(rng.randrange(3))]
        pieces = [text()]
        for revision in lines:
            pieces += [revision, "\n" + text()]
        cover = "".join(pieces)
        got = version_files.with_cover(cover, version, date)
        if not lines:
            assert got is None, repr(cover)
        else:
            assert got == pieces[0] + f"**版本：v{version}**　**日期：{date}**" + "".join(pieces[2:]), repr(cover)
