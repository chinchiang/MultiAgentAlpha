"""Offline OSV vulnerability database for an in-country review's osv-scanner: fetch once, record what was fetched,
carry it to an isolated runner (mara.tools.osv_db says what reads it and why).

  python3 scripts/osv_db.py download [--ecosystem NAME]... [--url TEMPLATE] [--cache-dir DIR]
      fetch <ecosystem>/all.zip of each ecosystem tools/osv-db.yaml lists (or each --ecosystem) from its `url` template
      (or --url, `{ecosystem}` in it; https, or file for a local mirror, and no other scheme), then write
      <cache>/mara-osv-db.json: the template, the SHA-256 of each database and when they were fetched. Every database is
      fetched before any replaces the cache: one that fails leaves the cache and its record as they were, exit 1.
  python3 scripts/osv_db.py status [--max-age-hours N] [--cache-dir DIR]
      exit 1 when the record is missing, a database is gone or no longer matches it, or it was fetched more than N
      hours ago (default tools/osv-db.yaml max_age_hours).
  python3 scripts/osv_db.py export --out osv-db-bundle.tar.gz [--cache-dir DIR]
  python3 scripts/osv_db.py import --bundle osv-db-bundle.tar.gz --bundle-sha256 <hex> [--cache-dir DIR]
      move the database to a runner without egress, as scripts/trivy_db.py moves trivy's: the bundle holds the record
      and each database it names; import requires the bundle's SHA-256 as `export` printed it, obtained out of band
      (--trust-bundle skips that), and refuses a database whose SHA-256 differs from the record it travels with.

The cache is MARA_OSV_CACHE_DIR, or osv-cache in the tool directory (mara.workspace). The bucket publishes no signature
for the archives: the record is their provenance.

GLOSSARY.md terms: none. Not pure: it reads the network (download), and reads and writes the cache and bundles.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.tools import osv_db  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def _members(record: dict) -> list[str]:
    """The bundle's members: the record, then each database it names, as paths below the cache."""
    return [osv_db.RECORD_NAME, *(str(osv_db.zip_path(Path(), eco)) for eco in sorted(record.get("ecosystems") or {}))]


def cmd_download(a: argparse.Namespace) -> int:
    cfg = osv_db.config(workspace=a.workspace)
    url = a.url or cfg.get("url", "")
    ecosystems = a.ecosystem or [str(e) for e in cfg.get("ecosystems") or []]
    if "{ecosystem}" not in url or not ecosystems:
        print("ERROR: needs an address template with {ecosystem} in it and at least one ecosystem (tools/osv-db.yaml, or "
              "--url and --ecosystem)", file=sys.stderr)
        return 2
    if urllib.parse.urlsplit(url).scheme not in ("https", "file"):
        print(f"ERROR: {url}: only an https address (OSV's bucket, a mirror) or a file one is fetched", file=sys.stderr)
        return 2
    cache = a.cache_dir.resolve()
    staging = cache.parent / (cache.name + ".downloading")
    shutil.rmtree(staging, ignore_errors=True)
    try:
        digests = {}
        for eco in ecosystems:
            dest = osv_db.zip_path(staging, eco)
            dest.parent.mkdir(parents=True, exist_ok=True)
            source = url.format(ecosystem=eco)
            try:
                with urllib.request.urlopen(source, timeout=600) as r, dest.open("wb") as out:
                    shutil.copyfileobj(r, out)
            except (urllib.error.URLError, OSError) as e:
                print(f"ERROR: {eco}: could not fetch {source}: {e}; the cache is left as it was", file=sys.stderr)
                return 1
            digests[eco] = osv_db.sha256_file(dest)
            print(f"{eco}: {dest.stat().st_size} bytes, sha256 {digests[eco][:16]}…")
        record = {"url": url, "ecosystems": digests, "downloaded_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds")}
        osv_db.record_path(staging).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        shutil.rmtree(cache, ignore_errors=True)
        cache.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging), str(cache))
        print(f"record {osv_db.record_path(cache)}")
        return 0
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def cmd_status(a: argparse.Namespace) -> int:
    max_age = a.max_age_hours if a.max_age_hours is not None else osv_db.max_age_hours(workspace=a.workspace)
    ok, lines = osv_db.check(a.cache_dir.resolve(), max_age)
    for line in lines:
        print(("  " if ok else "ERROR: ") + line)
    print("offline OSV database " + ("OK" if ok else "NOT usable"))
    return 0 if ok else 1


def cmd_export(a: argparse.Namespace) -> int:
    cache = a.cache_dir.resolve()
    ok, lines = osv_db.check(cache, float("inf"))
    if not ok:
        for line in lines:
            print("ERROR: " + line, file=sys.stderr)
        return 1
    out = a.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w:gz") as tf:
        for m in _members(osv_db.read_record(cache) or {}):
            tf.add(cache / m, arcname=m)
    digest = osv_db.sha256_file(out)
    out.with_name(out.name + ".sha256").write_text(f"{digest}  {out.name}\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes) sha256 {digest}"
          f"\n  carry the bundle to the isolated runner, send this digest separately (ticket, chat, signed note), and run:"
          f"\n  scripts/osv_db.py import --bundle {out.name} --bundle-sha256 {digest}")
    return 0


def cmd_import(a: argparse.Namespace) -> int:
    bundle = a.bundle.resolve()
    if not bundle.is_file():
        print(f"ERROR: bundle {bundle} not found", file=sys.stderr)
        return 2
    # the digest comes from elsewhere than the bundle, as scripts/trivy_db.py import requires
    if not a.bundle_sha256 and not a.trust_bundle:
        print("ERROR: --bundle-sha256 is required: pass the digest `export` printed, obtained through a channel other than "
              "the one that carried the bundle (or --trust-bundle to accept the bundle's own consistency)", file=sys.stderr)
        return 2
    if a.bundle_sha256 and osv_db.sha256_file(bundle) != a.bundle_sha256.strip().lower():
        print(f"ERROR: bundle sha256 does not match the expected {a.bundle_sha256}", file=sys.stderr)
        return 1
    cache = a.cache_dir.resolve()
    staging = cache.parent / (cache.name + ".importing")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        with tarfile.open(bundle, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile() or ".." in Path(m.name).parts or Path(m.name).is_absolute():
                    print(f"ERROR: refusing unsafe bundle member {m.name}", file=sys.stderr)
                    return 1
                dest = staging / m.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                assert src is not None
                with dest.open("wb") as out:
                    shutil.copyfileobj(src, out)
            names = {m.name for m in tf.getmembers()}
        record = osv_db.read_record(staging) or {}
        if names != set(_members(record)):
            print(f"ERROR: bundle members {sorted(names)} are not the record and the databases it names", file=sys.stderr)
            return 1
        ok, lines = osv_db.check(staging, float("inf"))
        if not ok:
            print("ERROR: " + "; ".join(lines) + "; refusing to import", file=sys.stderr)
            return 1
        shutil.rmtree(cache, ignore_errors=True)
        cache.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging), str(cache))
        print(f"imported the OSV database of {', '.join(sorted(record['ecosystems']))}, fetched {record.get('downloaded_at')}, "
              f"into {cache}")
        return 0
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ws = Workspace.from_env()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cache-dir", type=Path, default=osv_db.cache_dir(workspace=ws), help="default MARA_OSV_CACHE_DIR or MARA_TOOLS_DIR/osv-cache")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("download")
    s.add_argument("--ecosystem", action="append", help="an ecosystem to fetch instead of tools/osv-db.yaml's; repeats")
    s.add_argument("--url", help="the address template instead of tools/osv-db.yaml's, {ecosystem} in it")
    s = sub.add_parser("status")
    s.add_argument("--max-age-hours", type=float)
    s = sub.add_parser("export")
    s.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("import")
    s.add_argument("--bundle", type=Path, required=True)
    s.add_argument("--bundle-sha256", help="expected sha256 of the bundle file, as `export` printed it, obtained out of band; "
                   "required unless --trust-bundle")
    s.add_argument("--trust-bundle", action="store_true", help="import without --bundle-sha256 (never in CI)")
    a = ap.parse_args(argv)
    a.workspace = ws
    try:
        return {"download": cmd_download, "status": cmd_status, "export": cmd_export, "import": cmd_import}[a.cmd](a)
    except (OSError, tarfile.TarError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
