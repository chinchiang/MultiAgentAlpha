"""The `locked_tool` marker, a pytest plugin (tests/conftest.py loads it): a test that needs a tool installed under
.mara-tools by scripts/install_tools.py names the paths it needs, and the reason to give when one is missing.

    @pytest.mark.locked_tool(TOOLS / "bin" / "semgrep", TOOLS / "semgrep-rules", reason="locked semgrep ... not installed")

When every path exists (a file or a directory alike) the test runs. When one is missing it is skipped with that reason,
marked so at collection, so pytest -rs names the test's own file, and its line unless the marker is the module's
pytestmark: as on a developer's machine and on the CI jobs that install no tools, where scripts/pr_checks.py reads the
reason ("not installed", TOOL_NOT_INSTALLED). On a job that installs the tools the workflow sets
MARA_REQUIRE_LOCKED_TOOLS to 1, and a missing path then fails the test at its setup, naming the paths, so the job cannot
pass with those tests skipped (#625). Any other value requires nothing.

Not pure: it reads the environment and the file system, at collection and, when MARA_REQUIRE_LOCKED_TOOLS is 1, at each
test's setup."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

REQUIRE = "MARA_REQUIRE_LOCKED_TOOLS"


def pytest_configure(config):
    config.addinivalue_line("markers", "locked_tool(*paths, reason): skip when a path is missing, or fail when "
                                       f"{REQUIRE}=1")


def _missing(item) -> list[tuple[str, list[str]]]:
    """The reason and the missing paths of each `locked_tool` marker of `item` that names a path that is not there."""
    out = []
    for mark in item.iter_markers("locked_tool"):
        missing = [str(p) for p in mark.args if not Path(p).exists()]
        if missing:
            out.append((mark.kwargs["reason"], missing))
    return out


def _required() -> bool:
    return os.environ.get(REQUIRE) == "1"


def pytest_collection_modifyitems(config, items):
    if _required():
        return
    for item in items:
        for reason, _ in _missing(item):
            item.add_marker(pytest.mark.skip(reason=reason))


def pytest_runtest_setup(item):
    if not _required():
        return
    for reason, missing in _missing(item):
        pytest.fail(f"{reason}: {', '.join(missing)} missing, and {REQUIRE}=1 says the locked tools are installed",
                    pytrace=False)
