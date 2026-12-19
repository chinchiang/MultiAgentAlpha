"""Guard the platform matrix and verify publication on the runner's native filesystem."""
import json

import yaml

from mara.report.publication import REQUIRED_REPORT_FILES, publish, read_publication
from scripts import supply_bom as sb


def test_cross_platform_lock_tracks_linux_and_adds_windows_dependency():
    tools = sb.ROOT / "tools"
    base = sb.packages(tools / "dev-requirements-py312.txt")
    lock = sb.packages(tools / "compat-requirements.txt")
    assert set(lock) == set(base) | {"colorama"}
    for name, (version, hashes) in base.items():
        assert lock[name][0] == version and set(hashes) <= set(lock[name][1])
    workflow = sb.ROOT / ".github/workflows/compatibility.yml"
    job = yaml.safe_load(workflow.read_bytes())["jobs"]["compatibility"]
    assert set(job["strategy"]["matrix"]["os"]) == {"ubuntu-24.04", "windows-2025", "macos-15"}
    assert job["runs-on"] == "${{ matrix.os }}"
    assert job["strategy"]["fail-fast"] is False
    commands = "\n".join(step.get("run", "") for step in job["steps"])
    assert "tools/compat-requirements.txt" in commands and "test_compatibility.py" in commands
    assert "--lockfile tools/compat-requirements.txt" in (workflow.parent / "mara-review.yml").read_text(encoding="utf-8")


def test_native_publication_replaces_files_in_non_ascii_directory(tmp_path):
    target = tmp_path / "審查 報告"
    target.mkdir()
    for revision in ("first", "second"):
        stage = tmp_path / revision
        stage.mkdir()
        for name in REQUIRED_REPORT_FILES:
            (stage / name).write_text(json.dumps([revision, "臺灣"], ensure_ascii=False), encoding="utf-8")
        publish(stage, target, publication_id=revision)
        assert read_publication(target).id == revision
        for name in REQUIRED_REPORT_FILES:
            assert json.loads((target / name).read_bytes()) == [revision, "臺灣"]


def test_matrix_rebuilds_without_index_and_uninstalls():
    path = sb.ROOT / ".github/workflows/compatibility.yml"
    steps = yaml.safe_load(path.read_bytes())["jobs"]["compatibility"]["steps"]
    script = "\n".join(step.get("run", "") for step in steps)
    assert "scripts/setup_local.py" in script and "--offline" in script
    assert "pip uninstall" in script and "安裝 測試" in script


def test_redirected_review_output_preserves_chinese_paths(tmp_path):
    import os
    import subprocess
    import sys

    out = tmp_path / "示範"
    cmd = [sys.executable, "-m", "mara", "review", "fixtures/vuln-sample", "--provider", "mock",
           "--sarif-dir", "fixtures/vuln-sample-sarif", "--out", str(out)]
    env = dict(os.environ, PYTHONIOENCODING="cp1252", MARA_HOME=str(sb.ROOT), NO_COLOR="1", COLUMNS="500")
    result = subprocess.run(cmd, cwd=sb.ROOT, capture_output=True, env=env, timeout=90)
    assert result.returncode == 0, result.stderr[-500:]
    assert "示範" in result.stdout.decode("utf-8") and read_publication(out)
