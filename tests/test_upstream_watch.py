from scripts.upstream_watch import blockers


def test_changed_constraints_require_review():
    sources = {"arvo": "import pkg_resources", "patch": "from pkg_resources import resource_filename"}
    assert not blockers(["mcp == 1.29.0", "wcmatch~=8.3"], sources)
    assert blockers(["mcp>=1.30.0"], {**sources, "patch": "import importlib"}) == ["mcp", "wcmatch", "patch"]
