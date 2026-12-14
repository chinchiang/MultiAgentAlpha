"""tests of the package's own dependencies, `[project] dependencies` of pyproject.toml (#626): each but certifi, which
is versioned by date, is bounded below the next major version of the one tools/dev-requirements.txt locks, so that a
plain `pip install .` cannot resolve a major version the code has never run against, and certifi, which
src/mara/providers/openai_compatible.py imports at module level, is declared.

Pure, apart from reading pyproject.toml, tools/dev-requirements.txt and src/mara/providers/openai_compatible.py."""

from __future__ import annotations

import ast
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from advisory_facts import read_lock  # noqa: E402

# certifi is versioned by date (2026.10.19): no major version to stay below, and a bound would refuse next year's
UNBOUNDED = {"certifi"}


def _dependencies() -> list[Requirement]:
    return [Requirement(d) for d in tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]]


def test_every_direct_dependency_is_bounded_below_the_next_major_version_of_the_one_ci_runs():
    locked = read_lock(ROOT / "tools/dev-requirements.txt")
    for req in _dependencies():
        name = canonicalize_name(req.name)
        assert name in locked, f"tools/dev-requirements.txt locks no {name}"
        version = locked[name][0]
        assert req.specifier.contains(version), f"{req} refuses {version}, the version tools/dev-requirements.txt locks"
        if name in UNBOUNDED:
            continue
        uppers = [s.version for s in req.specifier if s.operator == "<"]
        assert uppers == [str(int(version.split(".")[0]) + 1)], f"{req}: not bounded below the next major version of {version}"


def test_certifi_which_the_openai_compatible_provider_imports_is_declared():
    """mara.providers.openai_compatible imports certifi at module level; _trust reads certifi.where() for an endpoint
    with a ca_bundle, unless SSL_CERT_FILE is set."""
    tree = ast.parse((ROOT / "src/mara/providers/openai_compatible.py").read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in tree.body if isinstance(n, ast.Import) for a in n.names}
    assert "certifi" in imported, "the module no longer imports certifi at module level: update this test"
    assert "certifi" in {canonicalize_name(r.name) for r in _dependencies()}
