"""Test installation safeguards without downloading packages in unit tests."""
import sys
from pathlib import Path

import pytest

from scripts import setup_local as setup


def test_offline_never_contacts_index_and_uses_verified_wheels(tmp_path, monkeypatch):
    target = tmp_path / "安裝 測試"
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    calls = []
    monkeypatch.setattr(sys, "version_info", (3, 12))
    monkeypatch.setattr(setup.venv.EnvBuilder, "create", lambda self, dest: None)
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://example.invalid")
    monkeypatch.setenv("MARA_HOME", "other")

    def run(argv, **options):
        assert options["check"] and options["cwd"] == setup.ROOT
        assert "PIP_EXTRA_INDEX_URL" not in options["env"]
        assert options["env"]["MARA_HOME"] == str(setup.ROOT)
        calls.append(argv)
        if "wheel" in argv:
            (Path(argv[argv.index("-w") + 1]) / "mara-example.whl").touch()

    monkeypatch.setattr(setup.subprocess, "run", run)
    assert setup.install(target, wheels, True).is_relative_to(target)
    assert not any("download" in cmd for cmd in calls)
    assert all("--no-index" in cmd for cmd in calls if "install" in cmd or "wheel" in cmd)
    locked = [cmd for cmd in calls if "-r" in cmd]
    assert len(locked) == 3 and all("--require-hashes" in cmd and "--only-binary=:all:" in cmd for cmd in locked)
    assert calls[-1][-2:] == ["check-config", "config/mara.mock.yaml"]
    with pytest.raises(ValueError, match="已存在"):
        setup.install(target, wheels, True)


def test_reject_unsupported_python_missing_cache_and_nested_paths(tmp_path, monkeypatch):
    path = tmp_path / "new"
    monkeypatch.setattr(sys, "version_info", (3, 11))
    with pytest.raises(ValueError, match="3.12"):
        setup.install(path, tmp_path / "wheels", False)
    monkeypatch.setattr(sys, "version_info", (3, 12))
    with pytest.raises(ValueError, match="分開"):
        setup.install(path, path / "wheels", False)
    with pytest.raises(ValueError, match="離線"):
        setup.install(path, tmp_path / "missing", True)
    assert not path.exists()
