"""What a version commit (GLOSSARY.md) is made of, and what scripts/renumber.py and scripts/version_commit.py both
compute about it: the next version, a CHANGELOG row's version, __version__ in src/mara/__init__.py, and the demo page
rebuilt by scripts/build_workbench_demo.py. A minor's version commit also sets the report's cover (docs/parts/00_cover.md)
to its version and date, and rebuilds the single-file report and its HTML edition from the parts (REPORT_FILES).

GLOSSARY.md terms: Version commit. Pure, except that rebuild_demo and rebuild_report run the builders, which write the
demo page and the report.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import build_html
import build_report

CHANGELOG = "docs/CHANGELOG.md"
VERSION_FILE = "src/mara/__init__.py"
DEMO = "docs/workbench/index.html"
VERSION_RE = re.compile(r'^__version__ = "(\d+\.\d+\.\d+)"$', re.M)
ROW_RE = re.compile(r"^(\| \d{4}-\d{2}-\d{2} \| v)(\d+\.\d+\.\d+)( \|)", re.M)  # the opening of a CHANGELOG row
COVER = "docs/parts/00_cover.md"
REPORT = build_report.OUT.relative_to(build_report.ROOT).as_posix()
REPORT_HTML = build_html.OUT.relative_to(build_html.ROOT).as_posix()
REPORT_FILES = (COVER, REPORT, REPORT_HTML)
# the cover's revision line, as scripts/build_html.py reads it: **版本：v<x.y.z>**　**日期：<YYYY-MM-DD>**
COVER_RE = re.compile(r"^(\*\*版本：v)(\d+\.\d+\.\d+)(\*\*　\*\*日期：)(\d{4}-\d{2}-\d{2})(\*\*)", re.M)


def version_of(text: str) -> str | None:
    """The `__version__` the text of src/mara/__init__.py gives; None when it gives none."""
    m = VERSION_RE.search(text)
    return m.group(1) if m else None


def with_version(text: str, version: str) -> str:
    """The text of src/mara/__init__.py with its `__version__` made `version`."""
    return VERSION_RE.sub(f'__version__ = "{version}"', text)


def next_version(version: str) -> str:
    """The next patch version: 0.13.9 is followed by 0.13.10."""
    major, minor, patch = (int(n) for n in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def is_minor(version: str) -> bool:
    """Whether `version` is a minor, x.y.0, whose version commit also sets the cover and rebuilds the report."""
    return version.split(".")[2] == "0"


def cover_date(text: str) -> str | None:
    """The date of the cover's revision line in `text`; None when it has none."""
    m = COVER_RE.search(text)
    return m.group(4) if m else None


def with_cover(text: str, version: str, date: str) -> str | None:
    """The cover's text with its revision line's version made `version` and its date `date`, the rest as it was; None
    when it has no revision line."""
    if not COVER_RE.search(text):
        return None
    return COVER_RE.sub(lambda m: m.group(1) + version + m.group(3) + date + m.group(5), text, count=1)


def with_row_version(row: str, version: str) -> str:
    """The CHANGELOG row (or the first row of the text) with its version made `version`; every other cell as it was."""
    return ROW_RE.sub(lambda m: m.group(1) + version + m.group(3), row, count=1)


def rebuild_demo(root: Path) -> None:
    """Re-assemble the demo page with `root`'s scripts/build_workbench_demo.py, which reads mara from `root`;
    CalledProcessError when the builder fails."""
    subprocess.run([sys.executable, str(root / "scripts" / "build_workbench_demo.py")], cwd=root, check=True)


def rebuild_report(root: Path) -> None:
    """Rebuild the single-file report from the parts, then its HTML edition, with `root`'s scripts/build_report.py and
    scripts/build_html.py; CalledProcessError when either fails."""
    for builder in ("build_report.py", "build_html.py"):
        subprocess.run([sys.executable, str(root / "scripts" / builder)], cwd=root, check=True, capture_output=True,
                       encoding="utf-8", errors="replace")
