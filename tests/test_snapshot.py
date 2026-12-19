"""Temporary snapshots preserve ordered redacted content, fail closed on corruption and close on interruption."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from mara.config import LimitsConfig, load_config
from mara.context.repo_map import build_context
from mara.context.snapshot import Snapshot, content_store
from mara.pipeline import Pipeline
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]


def test_disk_content(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    for i in range(20):
        (target / f"{i}.py").write_text(f"value = '測試{i}'\n", encoding="utf-8")
    original = build_context(target)
    with content_store(True, target, tmp_path) as store:
        ctx = build_context(target, store=store)
        assert ctx.content is store and isinstance(store, Snapshot)
        assert ctx.coverage() == original.coverage()
        assert ctx.bundle() == original.bundle()
        with ThreadPoolExecutor(max_workers=8) as pool:
            assert list(pool.map(store.__getitem__, list(store) * 10)) == list(original.content.values()) * 10
        with pytest.raises(ValueError, match="empty"):
            build_context(target, store=store)
        del store["0.py"]
        assert "0.py" not in store
        store.stream.seek(0)
        store.stream.write(b"X" * 400)
        with pytest.raises(OSError, match="snapshot"):
            ctx.bundle()
    assert store.stream.closed


def test_disk_cleanup(tmp_path):
    with pytest.raises(ValueError, match="outside"):
        with content_store(True, tmp_path, tmp_path):
            pytest.fail("inside target")
    with pytest.raises(KeyboardInterrupt):
        with content_store(True, tmp_path / "repo", tmp_path) as store:
            store["a"] = "text"
            raise KeyboardInterrupt
    assert store.stream.closed and not list(tmp_path.iterdir())


def test_pipeline_disk_mode(tmp_path, monkeypatch):
    cfg = load_config(ROOT / "config/mara.mock.yaml", Workspace(ROOT))
    cfg.limits = LimitsConfig(spool_context=True)
    pipe = Pipeline(cfg, mock_fixtures=str(ROOT / "fixtures/mock-responses"), out_dir=tmp_path)
    seen = []
    original = pipe._bundle

    def capture(*args):
        ctx = original(*args)
        seen.append(ctx.content)
        return ctx

    monkeypatch.setattr(pipe, "_bundle", capture)
    pipe.run(ROOT / "fixtures/vuln-sample", sarif_dir=ROOT / "fixtures/vuln-sample-sarif", provider_mode="mock")
    assert isinstance(seen[0], Snapshot) and seen[0].stream.closed
