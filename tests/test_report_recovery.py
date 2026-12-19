"""Rehearse interrupted publication and restore a separately verified snapshot."""
import errno
import hashlib
import os
import subprocess
import sys
import time

import pytest

from mara.report import publication as pub
from scripts import report_recovery as recovery


def stage(path, revision):
    path.mkdir()
    for name in pub.REPORT_FILES:
        (path / name).write_text(revision, encoding="utf-8")
    return path


def test_verified_backup_and_restore_do_not_overwrite_or_copy_secrets(tmp_path):
    source = tmp_path / "report"
    source.mkdir()
    pub.publish(stage(tmp_path / "stage", "1"), source, publication_id="one")
    (source / "private.env").write_text("private")
    backup = tmp_path / "backup"
    expected = recovery.copy_publication(source, backup, None)
    assert expected == hashlib.sha256((source / pub.PUBLICATION_FILE).read_bytes()).hexdigest()
    assert not (backup / "private.env").exists()
    with pytest.raises(FileExistsError):
        recovery.copy_publication(source, backup, None)
    with pytest.raises(ValueError, match="independent"):
        recovery.copy_publication(source, source / "nested", None)
    with pytest.raises(ValueError, match="digest"):
        recovery.copy_publication(backup, tmp_path / "wrong", "0" * 64)
    (backup / "report.md").write_bytes(b"changed")
    with pytest.raises(ValueError, match="incomplete"):
        recovery.copy_publication(backup, tmp_path / "unsafe", expected)
    (backup / "report.md").unlink()
    (backup / "report.md").symlink_to(source / "report.md")
    with pytest.raises(ValueError, match="symlink"):
        recovery.copy_publication(backup, tmp_path / "linked", expected)


@pytest.mark.parametrize("fault", ["disk_full", "process_exit"])
def test_interruption_does_not_publish_torn_output(tmp_path, monkeypatch, fault):
    out = tmp_path / "published"
    out.mkdir()
    pub.publish(stage(tmp_path / "old", "old"), out, publication_id="old")
    before = pub.read_publication(out)
    backup = tmp_path / "backup"
    expected = recovery.copy_publication(out, backup, None)
    new = stage(tmp_path / "new", "new")
    if fault == "disk_full":
        replace = pub.replace

        def full(src, dst):
            if dst.name == "report.json":
                raise OSError(errno.ENOSPC, "disk full")
            replace(src, dst)

        with monkeypatch.context() as patch, pytest.raises(OSError) as error:
            patch.setattr(pub, "replace", full)
            pub.publish(new, out)
        assert error.value.errno == errno.ENOSPC
    else:
        program = """
import os, sys
from pathlib import Path
from mara.report import publication as pub
original = pub.replace
def crash(src, dst):
    original(src, dst)
    os._exit(17)
pub.replace = crash
pub.publish(Path(sys.argv[1]), Path(sys.argv[2]))
"""
        run = subprocess.run([sys.executable, "-c", program, str(new), str(out)], timeout=20)
        assert run.returncode == 17
    assert pub.read_publication(out) is None
    start = time.monotonic()
    restored = tmp_path / "restored"
    assert recovery.copy_publication(backup, restored, expected) == expected
    assert pub.read_publication(restored) == before
    assert all((restored / name).read_bytes() == b"old" for name in pub.REPORT_FILES)
    print(f"{fault}: restored last committed publication in {time.monotonic() - start:.6f}s")
    pub.publish(stage(tmp_path / "retry", "retry"), out, publication_id="retry")
    assert pub.read_publication(out).id == "retry"


def test_large_context_reports_budget_omissions(tmp_path):
    from mara.context import repo_map

    lines = int(os.environ.get("MARA_SCALE_LINES", "10000"))
    assert lines in (10000, 100000, 1000000)
    for i in range(lines // 1000):
        (tmp_path / f"entry{i}.py").write_text(f"entry = {i:04d}\n" + "sample_value = 123456789\n" * 999)
    start = time.monotonic()
    ctx = repo_map.build_context(tmp_path)
    assert len(ctx.files) == len(ctx.content) + len(ctx.omitted) == lines // 1000
    assert ctx.complete == (lines < 1000000)
    assert all(reason == "repository_size_limit" for reason in ctx.omitted.values())
    print(f"lines={lines} included={len(ctx.content)} omitted={len(ctx.omitted)} elapsed={time.monotonic() - start:.3f}s")
    expanded = repo_map.build_context(tmp_path, max_repository_chars=32_000_000)
    batches = list(expanded.batches())
    assert expanded.complete and len(expanded.content) == lines // 1000
    assert [path for batch in batches for path in batch.content] == list(expanded.content)
    assert all(len(batch.bundle()) <= repo_map.MAX_TOTAL_CHARS for batch in batches)
    print(f"expanded={len(expanded.content)} batches={len(batches)}")


def test_backup_rejects_a_source_replaced_during_copy(tmp_path, monkeypatch):
    out = tmp_path / "published"
    out.mkdir()
    pub.publish(stage(tmp_path / "first", "first"), out, publication_id="first")
    new = stage(tmp_path / "next", "next")
    backup = tmp_path / "backup"
    original = recovery.Path.write_bytes

    def interrupted(path, data):
        if path.name == "report.md":
            pub.publish(new, out, publication_id="next")
        return original(path, data)

    monkeypatch.setattr(recovery.Path, "write_bytes", interrupted)
    with pytest.raises(ValueError, match="publication changed"):
        recovery.copy_publication(out, backup, None)
    assert pub.read_publication(backup) is None
    assert pub.read_publication(out).id == "next"


def test_file_backed_scale(tmp_path):
    from mara.context import repo_map
    from mara.context.snapshot import content_store

    target = tmp_path / "repo"
    target.mkdir()
    lines = int(os.environ.get("MARA_SCALE_LINES", "10000"))
    assert lines in (10000, 100000, 1000000)
    for i in range(lines // 1000):
        (target / f"entry{i}.py").write_text(f"entry = {i:04d}\n" + "sample_value = 123456789\n" * 999, newline="")
    with content_store(True, target, tmp_path) as store:
        ctx = repo_map.build_context(target, max_repository_chars=32_000_000, store=store)
        assert ctx.complete and len(ctx.content) == lines // 1000
        paths = []
        for batch in ctx.batches():
            assert len(batch.bundle()) <= repo_map.MAX_TOTAL_CHARS
            paths.extend(batch.content)
        assert paths == list(ctx.content)
        if lines == 1000000:
            assert ctx.content_hash == "7eaaaaec43fba87f3595fa54facb87440343668cb17717f774064003034b21de"
