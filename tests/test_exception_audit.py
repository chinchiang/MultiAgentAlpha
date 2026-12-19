"""A vulnerability group may use multiple aliases, but cannot cover a second package or stale exception."""
from pathlib import Path

import pytest

from scripts.exception_audit import compare


def test_exception_scope():
    lock = Path("requirements.txt")
    row = {"package": {"name": "pkg", "version": "1", "ecosystem": "PyPI"},
           "groups": [{"ids": ["GHSA", "PYSEC"], "aliases": ["CVE"]}],
           "vulnerabilities": [{"id": "GHSA"}, {"id": "PYSEC"}]}
    result = {"source": {"path": str(lock)}, "packages": [row]}
    report = {"results": [result]}
    policy = {"CVE": "pkg==1"}
    compare(report, lock, policy)
    with pytest.raises(ValueError, match="scope"):
        compare(report, lock, {"CVE": "pkg==2"})
    with pytest.raises(ValueError, match="stale"):
        compare(report, lock, {**policy, "OLD": "pkg==1"})
    with pytest.raises(ValueError, match="ambiguous"):
        compare(report, lock, {**policy, "PYSEC": "pkg==1"})
    with pytest.raises(ValueError, match="wrong"):
        compare(report, Path("other"), policy)
    with pytest.raises(ValueError, match="scope"):
        compare({"results": [result, result]}, lock, policy)
    row["vulnerabilities"].append({"id": "NEW"})
    with pytest.raises(ValueError, match="incomplete"):
        compare(report, lock, policy)
