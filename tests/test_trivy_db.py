"""trivy offline database, without network: a fake trivy under a temporary MARA_TOOLS_DIR writes the same
files the real one does (db/trivy.db, db/metadata.json), so download's record, status's freshness and tamper
checks, the export/import bundle round-trip and the version pin are exercised deterministically."""

import datetime as dt
import json
import os
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "trivy_db.py"
sys.path.insert(0, str(ROOT / "scripts"))

from trivy_db import split_ref  # noqa: E402

from mara.tools import trivy_db as tdb  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def _fake_trivy(tools: Path, updated_at: str, version: str = "0.74.0", said: tuple[str, ...] = (), exit_code: int = 0) -> None:
    """A trivy whose `image --download-db-only` writes a database dated `updated_at`, and whose scan writes each line of
    `said` to stderr, copies canned.sarif to its --output and exits `exit_code`."""
    (tools / "bin").mkdir(parents=True, exist_ok=True)
    (tools / "said.txt").write_text("".join(line + "\n" for line in said), encoding="utf-8")
    if sys.platform == "win32":
        py_script = tools / "bin" / "fake_trivy.py"
        py_code = f"""import sys, os
from pathlib import Path
args = sys.argv[1:]
if args and args[0] == '--version':
    print('Version: 0.74.0')
    print('Vulnerability DB:')
    sys.exit(0)
argv_path = Path({str(tools / 'argv.txt')!r})
with open(argv_path, 'a', encoding='utf-8') as f:
    f.write(' '.join(args) + '\\n')
cache = ''
out = ''
i = 0
while i < len(args):
    if args[i] == '--cache-dir' and i + 1 < len(args):
        cache = args[i+1]
        i += 2
    elif args[i] == '--output' and i + 1 < len(args):
        out = args[i+1]
        i += 2
    else:
        i += 1
argv_text = open(argv_path, 'r', encoding='utf-8').read()
if 'download-db-only' in argv_text and not out:
    db_dir = os.path.join(cache, 'db')
    os.makedirs(db_dir, exist_ok=True)
    with open(os.path.join(db_dir, 'trivy.db'), 'wb') as f:
        f.write(b'fake-db-bytes')
    with open(os.path.join(db_dir, 'metadata.json'), 'w', encoding='utf-8') as f:
        f.write('{{"Version":2,"NextUpdate":"2099-01-01T00:00:00Z","UpdatedAt":"{updated_at}","DownloadedAt":"{updated_at}"}}')
    sys.exit(0)
sys.stderr.write(Path({str(tools / 'said.txt')!r}).read_text(encoding='utf-8'))
if out:
    import shutil
    shutil.copyfile(Path({str(tools / 'canned.sarif')!r}), out)
sys.exit({exit_code})
"""
        py_script.write_text(py_code, encoding="utf-8")
        cmd_script = tools / "bin" / "trivy.cmd"
        cmd_script.write_text(f'@"{sys.executable}" "{py_script}" %*\n', encoding="utf-8")
    else:
        fake = tools / "bin" / "trivy"
        # image --download-db-only -> write the db into --cache-dir; fs -> write the canned SARIF to --output; --version
        fake.write_text(f"""#!/bin/sh
if [ "$1" = --version ]; then echo 'Version: 0.74.0'; echo 'Vulnerability DB:'; exit 0; fi
echo "$@" >> {tools}/argv.txt
cache=''; out=''
while [ $# -gt 0 ]; do
  case "$1" in --cache-dir) cache=$2; shift;; --output) out=$2; shift;; esac; shift
done
if grep -q -- download-db-only {tools}/argv.txt && [ -z "$out" ]; then
  mkdir -p "$cache/db"; printf 'fake-db-bytes' > "$cache/db/trivy.db"
  printf '{{"Version":2,"NextUpdate":"2099-01-01T00:00:00Z","UpdatedAt":"{updated_at}","DownloadedAt":"{updated_at}"}}' > "$cache/db/metadata.json"
  exit 0
fi
cat {tools}/said.txt >&2
[ -n "$out" ] && cp {tools}/canned.sarif "$out"
exit {exit_code}
""")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    (tools / "manifest.json").write_text(json.dumps({"tools": {"trivy": {"version": version}}}))
    (tools / "canned.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy"}}, "results": []}]}))


def _run(tools: Path, *args: str, cache: Path | None = None) -> subprocess.CompletedProcess:
    """scripts/trivy_db.py with `args`, run in the test's directory (the one holding `tools`, which each test makes
    directly below its tmp_path), so a cache that a mutant puts below the working directory is not written into the
    repository."""
    env = {**os.environ, "MARA_TOOLS_DIR": str(tools)}
    if cache:
        env["MARA_TRIVY_CACHE_DIR"] = str(cache)
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env, cwd=tools.parent)


def _now_iso(hours_ago: float) -> str:
    return (dt.datetime.now(dt.UTC) - dt.timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def test_split_ref_and_time_parsing():
    assert split_ref("mirror.gcr.io/aquasec/trivy-db:2") == ("mirror.gcr.io", "aquasec/trivy-db", "2")
    assert split_ref("ghcr.io/aquasecurity/trivy-db@sha256:abc") == ("ghcr.io", "aquasecurity/trivy-db", "sha256:abc")
    t = tdb.parse_time("2026-09-13T07:13:14.295197098Z")
    assert t.year == 2026 and t.tzinfo is not None and t.microsecond == 295197
    assert 4.5 < tdb.age_hours({"UpdatedAt": _now_iso(5)}) < 5.5


def test_download_records_provenance_and_status_enforces_freshness_and_integrity(tmp_path):
    tools = tmp_path / "tools"
    _fake_trivy(tools, _now_iso(3))
    cache = tmp_path / "cache"
    r = _run(tools, "download", "--repository", "example.invalid/aquasec/trivy-db:2", cache=cache)
    assert r.returncode == 1 and "did not name the manifest digest" in r.stdout + r.stderr, "an unknown provenance is refused by default"
    assert not (cache / tdb.RECORD_NAME).exists()
    r = _run(tools, "download", "--repository", "example.invalid/aquasec/trivy-db:2", "--allow-unknown-provenance", cache=cache)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "--download-db-only --db-repository example.invalid/aquasec/trivy-db:2" in (tools / "argv.txt").read_text()
    rec = json.loads((cache / tdb.RECORD_NAME).read_text())
    assert rec["repository"] == "example.invalid/aquasec/trivy-db:2" and rec["trivy_version"] == "0.74.0"
    assert rec["manifest_digest"] == "unknown" and rec["provenance"] == "unverified" and "error" not in rec
    assert rec["trivy_db_sha256"] == tdb.sha256_file(cache / "db" / "trivy.db") and rec["metadata"]["Version"] == 2
    r = _run(tools, "status", cache=cache)
    assert r.returncode == 0 and "3.0 h old" in r.stdout and "offline database OK" in r.stdout, r.stdout
    r = _run(tools, "status", "--max-age-hours", "2", cache=cache)
    assert r.returncode == 1 and "older than the 2 h limit" in r.stdout
    (cache / "db" / "trivy.db").write_text("replaced")
    r = _run(tools, "status", cache=cache)
    assert r.returncode == 1 and "does not match the record" in r.stdout
    r = _run(tools, "status", cache=tmp_path / "nowhere")
    assert r.returncode == 1 and "no database" in r.stdout


def test_export_import_round_trip_and_tamper_refusal(tmp_path):
    tools = tmp_path / "tools"
    _fake_trivy(tools, _now_iso(1))
    cache = tmp_path / "cache"
    assert _run(tools, "download", "--repository", "example.invalid/x/trivy-db:2", "--allow-unknown-provenance", cache=cache).returncode == 0
    bundle = tmp_path / "b" / "trivy-db.tar.gz"
    r = _run(tools, "export", "--out", str(bundle), cache=cache)
    assert r.returncode == 0 and bundle.is_file() and bundle.with_name(bundle.name + ".sha256").is_file(), r.stdout + r.stderr
    digest = bundle.with_name(bundle.name + ".sha256").read_text().split()[0]
    with tarfile.open(bundle) as tf:
        assert sorted(m.name for m in tf.getmembers()) == sorted(["db/trivy.db", "db/metadata.json", tdb.RECORD_NAME])
    other = tmp_path / "other"
    r = _run(tools, "import", "--bundle", str(bundle), "--bundle-sha256", digest, cache=other)
    assert r.returncode == 0 and "imported database" in r.stdout, r.stdout + r.stderr
    assert _run(tools, "status", cache=other).returncode == 0
    assert (other / "db" / "trivy.db").read_bytes() == (cache / "db" / "trivy.db").read_bytes()
    r = _run(tools, "import", "--bundle", str(bundle), "--bundle-sha256", "0" * 64, cache=tmp_path / "o2")
    assert r.returncode == 1 and "does not match the expected" in r.stderr
    # a bundle whose trivy.db was altered after the record was written is refused
    bad = tmp_path / "bad.tar.gz"
    with tarfile.open(bad, "w:gz") as tf:
        tf.add(cache / "db" / "metadata.json", arcname="db/metadata.json")
        tf.add(cache / tdb.RECORD_NAME, arcname=tdb.RECORD_NAME)
        (tmp_path / "evil.db").write_text("evil")
        tf.add(tmp_path / "evil.db", arcname="db/trivy.db")
    r = _run(tools, "import", "--bundle", str(bad), "--trust-bundle", cache=tmp_path / "o3")
    assert r.returncode == 1 and "refusing to import" in r.stderr and not (tmp_path / "o3" / "db").exists()


def test_trivy_only_from_tools_dir_and_version_must_match_lock(tmp_path):
    tools = tmp_path / "tools"
    _fake_trivy(tools, _now_iso(1), version="0.60.0")
    r = _run(tools, "download", cache=tmp_path / "c")
    assert r.returncode == 2 and "does not match tools/versions.lock" in r.stderr
    empty = tmp_path / "none"
    empty.mkdir()
    r = _run(empty, "download", cache=tmp_path / "c")
    assert r.returncode == 2 and "not installed" in r.stderr and "PATH is never used" in r.stderr


def test_the_trivy_cache_is_that_of_the_workspace_given_not_of_the_environment(tmp_path, monkeypatch):
    """With a workspace the cache is its own, whether MARA_TRIVY_CACHE_DIR or only MARA_TOOLS_DIR points elsewhere."""
    from mara.workspace import Workspace

    ws = Workspace(tmp_path / "ws")
    monkeypatch.setenv("MARA_TRIVY_CACHE_DIR", str(tmp_path / "environment-cache"))
    assert tdb.cache_dir(workspace=ws) == ws.trivy_cache == tmp_path / "ws" / ".mara-tools" / "trivy-cache"
    monkeypatch.delenv("MARA_TRIVY_CACHE_DIR")
    monkeypatch.setenv("MARA_TOOLS_DIR", str(tmp_path / "environment-tools"))
    assert tdb.cache_dir(workspace=ws) == ws.trivy_cache  # not <MARA_TOOLS_DIR>/trivy-cache
    assert tdb.cache_dir(workspace=Workspace.from_env()) == tmp_path / "environment-tools" / "trivy-cache"  # the environment, named


def test_the_trivy_cache_the_environment_names_follows_one_rule_wherever_the_process_runs(tmp_path, monkeypatch):
    """One rule for the cache the environment names (Workspace.from_env): a relative MARA_TRIVY_CACHE_DIR is below the
    root, MARA_HOME or the working directory, wherever the process runs; an absolute one is taken as it is."""
    home, cwd = tmp_path / "home", tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("MARA_HOME", str(home))
    monkeypatch.setenv("MARA_TRIVY_CACHE_DIR", "db-cache")
    assert tdb.cache_dir(workspace=Workspace.from_env()) == home / "db-cache"
    monkeypatch.setenv("MARA_TRIVY_CACHE_DIR", str(tmp_path / "absolute-cache"))
    assert tdb.cache_dir(workspace=Workspace.from_env()) == tmp_path / "absolute-cache"


def test_reuse_requires_fresh_verified_record(tmp_path):
    import trivy_db

    cache = tmp_path / "cache"
    ref = "ghcr.io/example/data:2"
    digest = "sha256:" + "b" * 64
    tdb.db_path(cache).parent.mkdir(parents=True)
    tdb.db_path(cache).write_bytes(b"fixture")
    record = dict(repository=ref, downloaded_ref=f"ghcr.io/example/data@{digest}", manifest_digest=digest, provenance="digest",
                  trivy_db_sha256=tdb.sha256_file(tdb.db_path(cache)))
    for age in (4, 72):
        record["metadata"] = {"UpdatedAt": _now_iso(age)}
        tdb.metadata_path(cache).write_text(json.dumps(record["metadata"]))
        tdb.record_path(cache).write_text(json.dumps(record))
        assert trivy_db.reusable(cache, [ref], 48) == (age == 4)
        assert not trivy_db.reusable(cache, ["other"], 48)
        tdb.record_path(cache).write_text(json.dumps(dict(record, provenance="unverified")))
        assert not trivy_db.reusable(cache, [ref], 48)
