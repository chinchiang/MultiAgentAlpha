"""Tests for Track B-2 architecture enhancements:
1. Oversized machine-generated lockfiles (LOCKFILES > MAX_FILE_BYTES) whose content is the lockfile their name says
   (tests/test_lockfile_content.py) are excluded as scanned by L0 tools instead of marking coverage incomplete, while
   oversized source files and human manifests still fail closed.
2. Multi-language import discovery in incremental review (.mjs/.cjs/.mts/.cts, Go, Rust, Java/Kotlin, C/C++).
3. Dynamic batch sizing when a model reports a context window smaller than the default MAX_TOTAL_CHARS batch."""

from __future__ import annotations

from pathlib import Path

from mara import context_window
from mara.config import load_config
from mara.context import repo_map
from mara.context.repo_map import MAX_FILE_BYTES, MAX_TOTAL_CHARS, RepoContext, build_context, import_neighbours
from mara.pipeline import Pipeline
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]
SARIF = ROOT / "fixtures" / "vuln-sample-sarif"


def test_oversize_lockfile_is_excluded_for_l0_and_keeps_coverage_complete(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3, "pad": "' + "a" * (MAX_FILE_BYTES + 100) + '"}\n',
                                                encoding="utf-8")
    ctx = build_context(tmp_path)
    assert ctx.complete, f"oversize lockfile should not mark coverage incomplete: omitted={ctx.omitted}"
    assert ctx.excluded.get("package-lock.json") == "oversize_lockfile_scanned_by_l0"
    assert "package-lock.json" not in ctx.omitted
    assert "package-lock.json" not in ctx.content


def test_oversize_source_and_human_manifest_still_fail_closed(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "big.py").write_text("# " + "x" * (MAX_FILE_BYTES + 100) + "\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"pad": "' + "y" * (MAX_FILE_BYTES + 100) + '"}\n', encoding="utf-8")
    ctx = build_context(tmp_path)
    assert not ctx.complete
    assert ctx.omitted.get("big.py") == "unreadable_unsafe_or_oversize"
    assert ctx.omitted.get("package.json") == "unreadable_unsafe_or_oversize"


def test_small_lockfile_remains_in_bundle_content(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    ctx = build_context(tmp_path)
    assert ctx.complete
    assert "package-lock.json" in ctx.content
    assert "package-lock.json" not in ctx.excluded


def test_import_neighbours_supports_mjs_go_rust_java_and_c_cpp(tmp_path):
    ctx = RepoContext(
        root=tmp_path,
        content={
            # JS/TS .mjs/.mts
            "web/app.mjs": 'import { sign } from "./auth.mts";\n',
            "web/auth.mts": "export function sign() { return 1; }\n",
            # Go
            "cmd/server/main.go": 'package main\nimport (\n\t"fmt"\n\t"github.com/org/proj/internal/auth"\n)\n',
            "internal/auth/jwt.go": "package auth\nfunc Verify() {}\n",
            # Rust
            "src/main.rs": "mod crypto;\nuse crate::crypto::hash;\n",
            "src/crypto.rs": "pub fn hash() {}\n",
            # Java
            "src/main/java/com/acme/Api.java": "import com.acme.sec.Guard;\nclass Api {}\n",
            "src/main/java/com/acme/sec/Guard.java": "package com.acme.sec;\nclass Guard {}\n",
            # C/C++
            "native/handler.c": '#include "util/sanitize.h"\nint handle() { return 0; }\n',
            "native/util/sanitize.h": "int clean(const char *s);\n",
            # Unrelated
            "docs/readme.txt": "nothing\n",
        },
    )
    assert import_neighbours(ctx, ["web/app.mjs"]) == ["web/auth.mts"]
    assert import_neighbours(ctx, ["web/auth.mts"]) == ["web/app.mjs"]
    assert import_neighbours(ctx, ["cmd/server/main.go"]) == ["internal/auth/jwt.go"]
    assert import_neighbours(ctx, ["internal/auth/jwt.go"]) == ["cmd/server/main.go"]
    assert import_neighbours(ctx, ["src/main.rs"]) == ["src/crypto.rs"]
    assert import_neighbours(ctx, ["src/crypto.rs"]) == ["src/main.rs"]
    assert import_neighbours(ctx, ["src/main/java/com/acme/Api.java"]) == ["src/main/java/com/acme/sec/Guard.java"]
    assert import_neighbours(ctx, ["src/main/java/com/acme/sec/Guard.java"]) == ["src/main/java/com/acme/Api.java"]
    assert import_neighbours(ctx, ["native/handler.c"]) == ["native/util/sanitize.h"]
    assert import_neighbours(ctx, ["native/util/sanitize.h"]) == ["native/handler.c"]


def test_context_window_batch_char_limit_scales_down_for_small_windows():
    w = context_window.Window
    assert context_window.batch_char_limit([w("a", False, None)], MAX_TOTAL_CHARS) == MAX_TOTAL_CHARS
    assert context_window.batch_char_limit([w("a", True, 1_000_000)], MAX_TOTAL_CHARS) == MAX_TOTAL_CHARS
    expected_16k = int((16_384 - context_window.REPLY_TOKENS) * context_window.CHARS_PER_TOKEN)
    assert context_window.batch_char_limit([w("a", True, 16_384), w("b", True, 131_072)], MAX_TOTAL_CHARS) == expected_16k
    assert context_window.batch_char_limit([w("a", True, 1_000)], MAX_TOTAL_CHARS) == context_window.MIN_BATCH_CHARS


def test_pipeline_tightens_batch_size_when_model_reports_smaller_context_window(tmp_path, monkeypatch):
    target = tmp_path / "repo"
    target.mkdir()
    for i in range(4):
        (target / f"mod_{i}.py").write_text(f"# file {i}\n" + ("x = 1\n" * 1200), encoding="utf-8")
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).model_copy(
        update={"dimensions": ["vulnerabilities"]})
    pipe = Pipeline(cfg, mock_fixtures=str(ROOT / "fixtures" / "mock-responses"), out_dir=tmp_path / "out")
    small = cfg.roles.reviewers[0]
    for name, prov in pipe.providers.items():
        monkeypatch.setattr(prov, "context_window", (lambda: 8_000) if name == small else (lambda: None))
    seen_batches: list[int] = []
    orig_batches = RepoContext.batches

    def _recording_batches(self):
        out = list(orig_batches(self))
        seen_batches.append(len(out))
        return iter(out)

    monkeypatch.setattr(RepoContext, "batches", _recording_batches)
    pipe.run(target, sarif_dir=SARIF, provider_mode="mock")
    expected_limit = int((8_000 - context_window.REPLY_TOKENS) * context_window.CHARS_PER_TOKEN)
    assert any(f"L2: batching: tightened batch size to {expected_limit:,} chars" in line for line in pipe.log)
    # After tightening, the 4 files (~29k chars total) split into > 1 batch
    assert max(seen_batches) > 1
    assert repo_map.MAX_TOTAL_CHARS == 400_000
