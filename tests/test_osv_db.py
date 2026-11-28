"""The offline OSV database an in-country review's osv-scanner checks against (#469): mara.tools.osv_db reads and checks
it, scripts/osv_db.py fills it from one all.zip per ecosystem, checks it, and carries it as a bundle; the pipeline runs
the L0 tools in-country on a site other than global. The downloads read file:// addresses in tmp_path, never the
network."""

from __future__ import annotations

import datetime as dt
import hashlib
import sys
from pathlib import Path

import pytest

from mara.config import load_config
from mara.pipeline import Pipeline
from mara.tools import osv_db
from mara.workspace import Workspace, WorkspaceInsideTarget, check_outside

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import osv_db as osv_db_script  # noqa: E402

FIXTURES = str(ROOT / "fixtures" / "mock-responses")


def _published(tmp_path: Path, *ecosystems: str) -> str:
    """A directory of one all.zip per ecosystem, as OSV's bucket lays them out; its address template."""
    for eco in ecosystems:
        (tmp_path / "bucket" / eco).mkdir(parents=True)
        (tmp_path / "bucket" / eco / "all.zip").write_bytes(f"zip of {eco}".encode())
    return (tmp_path / "bucket").as_uri() + "/{ecosystem}/all.zip"


def _download(cache: Path, url: str, *ecosystems: str) -> int:
    return osv_db_script.main(["--cache-dir", str(cache), "download", "--url", url,
                               *(arg for eco in ecosystems for arg in ("--ecosystem", eco))])


def test_download_writes_each_ecosystems_database_where_osv_scanner_reads_it_and_records_what_it_fetched(tmp_path):
    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI", "npm")
    assert _download(cache, url, "PyPI", "npm") == 0
    for eco in ("PyPI", "npm"):
        assert osv_db.zip_path(cache, eco).read_bytes() == f"zip of {eco}".encode()
    record = osv_db.read_record(cache)
    assert record["url"] == url
    assert record["ecosystems"] == {eco: hashlib.sha256(f"zip of {eco}".encode()).hexdigest() for eco in ("PyPI", "npm")}
    assert osv_db.check(cache, 24)[0]


def test_a_download_from_an_address_neither_https_nor_file_is_refused_before_it_is_opened(tmp_path, capsys):
    assert _download(tmp_path / "cache", "ftp://mirror.example/{ecosystem}/all.zip", "PyPI") == 2
    assert "only an https address" in capsys.readouterr().err and not (tmp_path / "cache").exists()


def test_a_download_that_fails_for_one_ecosystem_leaves_no_record(tmp_path, capsys):
    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI")
    assert _download(cache, url, "PyPI", "npm") == 1
    assert osv_db.read_record(cache) is None and "npm" in capsys.readouterr().err


@pytest.mark.parametrize("spoil, why", [
    (lambda cache: osv_db.record_path(cache).unlink(), "no record"),
    (lambda cache: osv_db.zip_path(cache, "npm").unlink(), "npm: no database"),
    (lambda cache: osv_db.zip_path(cache, "npm").write_bytes(b"another zip"), "npm: sha256"),
], ids=["no record", "a database gone", "a database changed"])
def test_status_refuses_a_database_that_no_longer_matches_its_record(tmp_path, capsys, spoil, why):
    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI", "npm")
    _download(cache, url, "PyPI", "npm")
    spoil(cache)
    ok, lines = osv_db.check(cache, 24)
    assert not ok and any(why in line for line in lines), lines
    assert osv_db_script.main(["--cache-dir", str(cache), "status", "--max-age-hours", "24"]) == 1


def test_status_refuses_a_database_older_than_the_bound(tmp_path):
    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI")
    _download(cache, url, "PyPI")
    later = dt.datetime.now(dt.UTC) + dt.timedelta(hours=25)
    ok, lines = osv_db.check(cache, 24, now=later)
    assert not ok and any("older than 24" in line for line in lines), lines
    assert osv_db.check(cache, 26, now=later)[0]


def test_status_refuses_a_database_fetched_in_the_future(tmp_path):
    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI")
    _download(cache, url, "PyPI")
    earlier = dt.datetime.now(dt.UTC) - dt.timedelta(hours=2)
    ok, lines = osv_db.check(cache, 24, now=earlier)
    assert not ok and any("lies in the future" in line for line in lines), lines


@pytest.mark.parametrize("config, record", [
    ("max_age_hours: abc\n", None), ("- a list\n", None), (None, "[]"), (None, '{"ecosystems": ["PyPI"], "downloaded_at": "x"}'),
], ids=["a bound that is no number", "a config that is no mapping", "a record that is no mapping", "ecosystems that are no mapping"])
def test_a_config_or_a_record_of_another_shape_is_read_as_none_and_never_stops_the_review(tmp_path, config, record):
    """The freshness bound falls back to the default, as trivy_db's does; a record of another shape is no record."""
    ws = Workspace(tmp_path / "ws", tools_dir=tmp_path / "tools")
    if config is not None:
        (ws.root / "tools").mkdir(parents=True)
        (ws.root / osv_db.CONFIG_FILE).write_text(config, encoding="utf-8")
    assert osv_db.max_age_hours(workspace=ws) == osv_db.DEFAULT_MAX_AGE_HOURS
    if record is not None:
        cache = osv_db.cache_dir(workspace=ws)
        cache.mkdir(parents=True)
        osv_db.record_path(cache).write_text(record, encoding="utf-8")
        assert not osv_db.check(cache, 24)[0]


def test_import_refuses_a_bundle_whose_database_differs_from_its_record_or_that_holds_another_file(tmp_path, capsys):
    """With --trust-bundle the bundle's own record is all that is checked: a database changed in transit, or a member it
    does not name, is refused, and the cache is left as it was."""
    import tarfile

    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI")
    _download(cache, url, "PyPI")
    for name, extra in (("changed", None), ("another file", "evil.txt")):
        work = tmp_path / name
        (work / "osv-scalibr" / "PyPI").mkdir(parents=True)
        (work / osv_db.RECORD_NAME).write_bytes(osv_db.record_path(cache).read_bytes())
        (work / "osv-scalibr" / "PyPI" / "all.zip").write_bytes(b"another zip" if extra is None else b"zip of PyPI")
        bundle = tmp_path / f"{name}.tar.gz"
        with tarfile.open(bundle, "w:gz") as tf:
            for member in (osv_db.RECORD_NAME, "osv-scalibr/PyPI/all.zip"):
                tf.add(work / member, arcname=member)
            if extra:
                (work / extra).write_text("x", encoding="utf-8")
                tf.add(work / extra, arcname=extra)
        isolated = tmp_path / f"isolated-{name}"
        assert osv_db_script.main(["--cache-dir", str(isolated), "import", "--bundle", str(bundle), "--trust-bundle"]) == 1, name
        assert not isolated.exists(), name


def test_export_and_import_carry_the_database_and_import_refuses_a_bundle_whose_digest_differs_or_is_not_given(tmp_path, capsys):
    cache, url = tmp_path / "cache", _published(tmp_path, "PyPI")
    _download(cache, url, "PyPI")
    bundle = tmp_path / "osv-db-bundle.tar.gz"
    assert osv_db_script.main(["--cache-dir", str(cache), "export", "--out", str(bundle)]) == 0
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    isolated = tmp_path / "isolated"
    assert osv_db_script.main(["--cache-dir", str(isolated), "import", "--bundle", str(bundle)]) == 2, "no digest given"
    assert osv_db_script.main(["--cache-dir", str(isolated), "import", "--bundle", str(bundle), "--bundle-sha256", "0" * 64]) == 1
    assert not isolated.exists() or osv_db.read_record(isolated) is None
    assert osv_db_script.main(["--cache-dir", str(isolated), "import", "--bundle", str(bundle), "--bundle-sha256", digest]) == 0
    assert osv_db.zip_path(isolated, "PyPI").read_bytes() == b"zip of PyPI" and osv_db.check(isolated, 24)[0]


def test_the_osv_database_is_that_of_the_workspace_given_and_lies_outside_the_target(tmp_path, monkeypatch):
    monkeypatch.setenv("MARA_OSV_CACHE_DIR", str(tmp_path / "environment-cache"))
    ws = Workspace(tmp_path / "ws", tools_dir=tmp_path / "tools")
    assert osv_db.cache_dir(workspace=ws) == (tmp_path / "tools" / "osv-cache").resolve()
    assert Workspace.from_env(tmp_path / "ws").osv_cache == (tmp_path / "environment-cache").resolve()
    monkeypatch.setenv("MARA_OSV_CACHE_DIR", "relative-cache")
    monkeypatch.chdir(tmp_path)
    assert Workspace.from_env(tmp_path / "ws").osv_cache == (tmp_path / "ws" / "relative-cache").resolve(), "below the root"
    target = tmp_path / "target"
    target.mkdir()
    inside = Workspace(tmp_path / "ws", tools_dir=tmp_path / "tools", osv_cache=target / "osv-cache")
    with pytest.raises(WorkspaceInsideTarget, match="the OSV database"):
        check_outside(target, workspace=inside)


@pytest.mark.parametrize("site, in_country", [("prc", True), ("global", False)])
def test_the_pipeline_runs_the_l0_tools_in_country_on_a_site_other_than_global(tmp_path, monkeypatch, site, in_country):
    seen: list[bool] = []

    def run_all(target, out_dir, enabled=None, *, workspace, in_country=False):
        seen.append(in_country)
        return []

    monkeypatch.setattr("mara.pipeline.run_all", run_all)
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT)).model_copy(update={"site": site})
    Pipeline(cfg, mock_fixtures=FIXTURES, out_dir=tmp_path / "out").run(ROOT / "fixtures" / "vuln-sample", provider_mode="mock")
    assert seen and set(seen) == {in_country}
