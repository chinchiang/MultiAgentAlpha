"""Run the promotion controller with an isolated platform that records every request."""
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/promote.sh"
OLD, NEW, SHA = "1" * 64, "2" * 64, "a" * 40


@pytest.mark.parametrize(("fail", "code", "steps"), [
    ("", 0, "current prepare probe activate health"),
    ("current", 1, "current"),
    ("prepare", 1, "current prepare"),
    ("probe", 1, "current prepare probe"),
    ("activate", 1, "current prepare probe activate restore health"),
    ("health", 1, "current prepare probe activate health restore health"),
    ("health restore", 2, "current prepare probe activate health restore hold"),
    ("health old", 2, "current prepare probe activate health restore health hold"),
    ("health restore hold", 3, "current prepare probe activate health restore hold"),
    ("same", 1, "current prepare"),
    ("invalid", 1, "current"),
])
def test_promotion_and_recovery(tmp_path, fail, code, steps):
    adapter = tmp_path / "platform"
    adapter.write_text('''#!/bin/bash
echo "$*" >> "$LOG"
step=$1
if [[ "$1" == health && "$2" == "$OLD" ]]; then step=old; fi
if [[ " $FAIL " == *" $step "* ]]; then exit 9; fi
case "$1" in
    current) if [[ "$FAIL" == invalid ]]; then echo latest; else echo "$OLD"; fi ;;
    prepare) if [[ "$FAIL" == same ]]; then echo "$OLD"; else echo "$NEW"; fi ;;
esac
''', encoding="utf-8")
    adapter.chmod(0o700)
    report = tmp_path / "review"
    report.mkdir()
    log = tmp_path / "calls"
    env = dict(os.environ, FAIL=fail, LOG=str(log), OLD=OLD, NEW=NEW, GITHUB_SHA=SHA, RUNNER_TEMP=str(tmp_path))
    script = SCRIPT.read_text(encoding="utf-8").replace("/usr/local/libexec/mara-platform", str(adapter))
    for commit, path in (("b" * 40, report), (SHA, tmp_path)):
        assert subprocess.run(["bash", "-c", script, "promote", commit, str(path)], env=env).returncode != 0
        assert not log.exists()
    assert subprocess.run(["bash", "-c", script, "promote", SHA, str(report)], env=env).returncode == code
    calls = log.read_text(encoding="utf-8").splitlines()
    assert [c.split()[0] for c in calls] == steps.split()
    if "prepare" in steps:
        assert calls[1] == f"prepare {SHA} {report} {OLD}"
    if "activate" in steps:
        assert calls[3] == f"activate {OLD} {NEW}"
    if "restore" in steps:
        assert f"restore {NEW} {OLD}" in calls
    if "restore health" in steps:
        assert f"health {OLD}" in calls
