"""Coverage includes unimported files and compares counts without rounding."""
import pytest

from scripts import coverage_gate as gate


def test_coverage_rates_weight_modules_and_refuse_incomplete_reports(tmp_path):
    data = {"meta": {"branch_coverage": True}, "files": {}}
    for name, run, total in (("scripts/a.py", 1, 2), ("scripts/b.py", 9, 10), ("src/mara/c.py", 10, 10)):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        data["files"][name] = {"summary": {"covered_lines": run, "num_statements": total, "covered_branches": 1, "num_branches": 2}}
    assert gate.rates(data, tmp_path) == {"scripts": (10, 12), "core": (10, 10), "total": (20, 22), "branches": (3, 6)}
    with pytest.raises(ValueError, match="branch coverage"):
        gate.rates({**data, "meta": {"branch_coverage": False}}, tmp_path)
    data["files"]["scripts/a.py"]["summary"]["covered_lines"] = 3
    with pytest.raises(ValueError, match="invalid coverage"):
        gate.rates(data, tmp_path)
    del data["files"]["scripts/a.py"]
    with pytest.raises(KeyError):
        gate.rates(data, tmp_path)


def test_gate_checks_each_threshold_without_rounding():
    counts = {key: (limit * 10000, 1000000) for key, limit in gate.TARGETS.items()}
    assert gate.assess(counts, gate.TARGETS) == 0
    for key, (covered, total) in counts.items():
        assert gate.assess(counts | {key: (covered - 1, total)}, gate.TARGETS) == 1
