"""Install the L0 tools pinned in tools/versions.lock into .mara-tools/ (Appendix E prompt 7).

For every tool: download the asset (or wheels), check its SHA-256 against the lock, run the
publisher-side verification named in the lock (cosign keyless bundle, SLSA provenance, GitHub
attestation, publisher checksum file, or pip --require-hashes), then install into
<install_dir>/bin. Any hash mismatch or failed verification aborts with a message and nothing of
that tool is installed. The SHA-256 check can never be skipped; --no-signature-check skips only
the publisher-side step (for networks that block Sigstore's TUF root) and is recorded in the
manifest as signature_verified: false.

Usage:
  python scripts/install_tools.py                 # everything in the lock
  python scripts/install_tools.py --only zizmor trivy
  python scripts/install_tools.py --relock-semgrep <dir of wheels>   # rewrite the hash-pinned requirements
  python scripts/install_tools.py --digest-git semgrep-rules <checkout>  # print commit + paths digest for the lock

Kinds: binary / archive (a release asset), pip (a hash-pinned requirements file), git (a repository
checked out at a pinned commit, e.g. the semgrep rules: the lock's sha256 is a digest over the rule
files themselves, and verify.method git-commit-gpg checks the commit's GPG signature against the key
named in the lock), npm (an immutable registry tarball: SHA-256 pinned by us and cross-checked
against the registry's own dist.integrity SHA-512 for that exact version; the package is unpacked
under the install dir and driven by the repository's driver script, never by a csp-evaluator from PATH;
the node that runs it is the host's, docs/tools-provenance.md §3).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCK = ROOT / "tools" / "versions.lock"
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE_METHODS = {"cosign-keyless", "slsa-provenance", "github-attestation", "git-commit-gpg"}
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
NPM_TARBALL_RE = re.compile(r"^https://registry\.npmjs\.org/[\w.-]+/-/[\w.-]+\.tgz$")
NPM_DOC_RE = re.compile(r"^https://registry\.npmjs\.org/[\w.-]+/[\w.-]+$")
NPM_INTEGRITY_RE = re.compile(r"^sha512-([A-Za-z0-9+/]+={0,2})$")


class InstallError(RuntimeError):
    """Raised on any verification failure; the message says which tool and why."""


# ----------------------------------------------------------------------------- helpers


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def move_into_place(tmp: Path, dest: Path, *, attempts: int = 10) -> None:
    """Rename a finished install into place. On Windows a fresh checkout or extraction is opened by the
    virus scanner or the indexer for a moment, and the rename fails with WinError 5 while it is: retry
    for a few seconds, then give up with the error."""
    for attempt in range(attempts):
        try:
            tmp.replace(dest)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.5)


def download(url: str, dest: Path, *, retries: int = 3, timeout: int = 600) -> Path:
    """Fetch url to dest (file:// allowed for tests). Writes to a temp file then renames."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if url.startswith("file://"):
        try:
            raw = url[len("file://"):]
            if sys.platform == "win32" and raw.startswith("/") and len(raw) > 2 and raw[2] == ":":
                raw = raw[1:]
            local_src = Path(raw)
            if local_src.resolve() != dest.resolve():
                shutil.copyfile(local_src, dest)
        except OSError as e:
            raise InstallError(f"could not download {url}: {e}") from e
        return dest
    last: Exception | None = None
    for attempt in range(1, retries + 1):
        tmp = dest.with_suffix(dest.suffix + ".part")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "mara-install-tools/1"})
            with urllib.request.urlopen(req, timeout=timeout) as r, tmp.open("wb") as out:
                shutil.copyfileobj(r, out, length=1 << 20)
            tmp.replace(dest)
            return dest
        except (urllib.error.URLError, OSError) as e:  # noqa: PERF203
            last = e
            tmp.unlink(missing_ok=True)
            print(f"  download attempt {attempt}/{retries} failed: {e}")
    raise InstallError(f"could not download {url}: {last}")


def run(cmd: list[str], *, env: dict | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, env=env)
    except OSError as e:
        if sys.platform == "win32" and getattr(e, "winerror", None) == 193:
            sh = shutil.which("sh")
            if not sh:
                git = shutil.which("git")
                if git:
                    for cand in (Path(git).parent.parent / "bin" / "sh.exe", Path(git).parent.parent / "usr" / "bin" / "sh.exe"):
                        if cand.exists():
                            sh = str(cand)
                            break
            if sh:
                return subprocess.run([sh, *cmd], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, env=env)
        raise


def load_lock(path: Path) -> dict:
    lock = yaml.safe_load(path.read_text(encoding="utf-8"))
    if lock.get("schema") != 1 or "tools" not in lock:
        raise InstallError(f"{path}: unsupported lock schema")
    for name, t in lock["tools"].items():
        if t.get("kind") in ("binary", "archive"):
            for key in ("version", "url", "sha256", "verify"):
                if key not in t:
                    raise InstallError(f"{path}: tool {name} lacks '{key}'")
            if not SHA_RE.match(str(t["sha256"])):
                raise InstallError(f"{path}: tool {name} has a malformed sha256")
        elif t.get("kind") == "pip":
            for key in ("version", "requirements", "verify"):
                if key not in t:
                    raise InstallError(f"{path}: tool {name} lacks '{key}'")
        elif t.get("kind") == "git":
            for key in ("version", "url", "commit", "paths", "sha256", "verify"):
                if key not in t:
                    raise InstallError(f"{path}: tool {name} lacks '{key}'")
            if not COMMIT_RE.match(str(t["commit"])):
                raise InstallError(f"{path}: tool {name} has a malformed commit (need 40 hex chars)")
            if not SHA_RE.match(str(t["sha256"])):
                raise InstallError(f"{path}: tool {name} has a malformed sha256")
            if not isinstance(t["paths"], list) or not t["paths"] or any(".." in Path(p).parts or Path(p).is_absolute() for p in t["paths"]):
                raise InstallError(f"{path}: tool {name} needs a non-empty list of relative 'paths'")
        elif t.get("kind") == "npm":
            for key in ("version", "url", "sha256", "publisher_checksums_url", "verify"):
                if key not in t:
                    raise InstallError(f"{path}: tool {name} lacks '{key}'")
            if not SHA_RE.match(str(t["sha256"])):
                raise InstallError(f"{path}: tool {name} has a malformed sha256")
            if not NPM_TARBALL_RE.match(str(t["url"])):
                raise InstallError(f"{path}: tool {name} is not an immutable registry tarball URL")
            if f"-{t['version']}.tgz" not in str(t["url"]):
                raise InstallError(f"{path}: tool {name} tarball URL does not pin version {t['version']}")
            if not NPM_DOC_RE.match(str(t["publisher_checksums_url"])):
                raise InstallError(f"{path}: tool {name} needs a registry metadata URL as publisher_checksums_url")
        else:
            raise InstallError(f"{path}: tool {name} has unknown kind {t.get('kind')!r}")
        verify = t.get("verify") or {}
        if verify.get("method") == "github-attestation":
            for key in ("repo", "signer_workflow", "source_ref"):
                if not verify.get(key):
                    raise InstallError(f"{path}: tool {name}'s github-attestation lacks '{key}'")
    return lock


# ----------------------------------------------------------------------------- verification


def check_sha256(name: str, path: Path, expected: str) -> str:
    actual = sha256_file(path)
    if actual != expected:
        raise InstallError(f"{name}: SHA-256 mismatch for {path.name}\n  expected {expected}\n  actual   {actual}\n  The lock or the download is wrong; nothing was installed.")
    return actual


def check_publisher_checksums(name: str, asset_name: str, expected: str, checksums_url: str, cache: Path) -> None:
    """The publisher's checksum file must list exactly the pinned SHA-256 for this asset."""
    path = download(checksums_url, cache / f"{name}.publisher-checksums.txt")
    listed = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == asset_name and SHA_RE.match(parts[0]):
            listed = parts[0]
            break  # first match wins: for SHA256SUM.md-style files the newest section comes first
    if listed is None:
        raise InstallError(f"{name}: publisher checksum file {checksums_url} does not list {asset_name}")
    if listed != expected:
        raise InstallError(f"{name}: publisher checksum {listed} differs from the pinned {expected} for {asset_name}")


def need_tool(bin_dir: Path, tool: str, method: str, name: str, self_artifact: Path | None = None) -> Path:
    """Locate the verifier binary. A verifier verifying its own release (cosign checking cosign's bundle,
    slsa-verifier checking its own provenance) uses the freshly downloaded, SHA-256-checked artifact,
    because it is not installed yet at that point."""
    if self_artifact is not None and name == tool:
        self_artifact.chmod(self_artifact.stat().st_mode | stat.S_IXUSR)
        return self_artifact
    p = bin_dir / tool
    if p.is_file() and os.access(p, os.X_OK):
        return p
    found = shutil.which(tool) if tool == "gh" else None  # gh is the only verifier we accept from PATH
    if found:
        return Path(found)
    raise InstallError(f"{name}: verification method {method} needs '{tool}' but it is not installed "
                       f"({p} missing). Install verifiers first or pass --no-signature-check (never in CI).")


def verify_signature(name: str, spec: dict, artifact: Path, bin_dir: Path, cache: Path) -> str:
    v = spec["verify"]
    method = v["method"]
    if method == "cosign-keyless":
        cosign = need_tool(bin_dir, "cosign", method, name, self_artifact=artifact)
        bundle = download(v["bundle_url"], cache / f"{name}.sigstore.json")
        cp = run([str(cosign), "verify-blob", "--bundle", str(bundle), "--certificate-oidc-issuer", v["oidc_issuer"],
                  "--certificate-identity-regexp", v["certificate_identity_regexp"], str(artifact)])
        if cp.returncode != 0:
            raise InstallError(f"{name}: cosign keyless verification FAILED\n{cp.stderr.strip()[-1500:]}")
        return f"cosign-keyless identity~{v['certificate_identity_regexp']} issuer={v['oidc_issuer']}"
    if method == "slsa-provenance":
        verifier = need_tool(bin_dir, "slsa-verifier", method, name, self_artifact=artifact)
        prov = download(v["provenance_url"], cache / f"{name}.intoto.jsonl")
        cp = run([str(verifier), "verify-artifact", str(artifact), "--provenance-path", str(prov),
                  "--source-uri", v["source_uri"], "--source-tag", v["source_tag"]])
        if cp.returncode != 0:
            raise InstallError(f"{name}: SLSA provenance verification FAILED\n{(cp.stderr or cp.stdout).strip()[-1500:]}")
        return f"slsa-provenance source={v['source_uri']}@{v['source_tag']}"
    if method == "github-attestation":
        gh = need_tool(bin_dir, "gh", method, name)
        env = dict(os.environ)
        if "GH_TOKEN" not in env and env.get("GITHUB_TOKEN"):
            env["GH_TOKEN"] = env["GITHUB_TOKEN"]
        # only an attestation the lock's signer workflow made, of the source ref the lock names, on a GitHub-hosted runner:
        # not one that any workflow of the repository able to attest made
        cp = run([str(gh), "attestation", "verify", str(artifact), "--repo", v["repo"], "--signer-workflow", v["signer_workflow"],
                  "--source-ref", v["source_ref"], "--deny-self-hosted-runners"], env=env)
        if cp.returncode != 0:
            raise InstallError(f"{name}: GitHub attestation verification FAILED\n{(cp.stderr or cp.stdout).strip()[-1500:]}")
        return f"github-attestation repo={v['repo']} signer={v['signer_workflow']} ref={v['source_ref']} github-hosted"
    if method == "checksums-file":
        return "checksums-file (publisher checksum matched; no signature published)"
    raise InstallError(f"{name}: unknown verify method {method!r}")


# ----------------------------------------------------------------------------- install


def extract_member(name: str, archive: Path, member: str, dest: Path) -> None:
    with tarfile.open(archive, "r:*") as tf:
        hit = None
        for m in tf.getmembers():
            if m.isfile() and (m.name == member or m.name.endswith("/" + member)):
                hit = m
                break
        if hit is None:
            raise InstallError(f"{name}: archive {archive.name} has no member named {member}")
        if hit.issym() or hit.islnk() or ".." in Path(hit.name).parts:
            raise InstallError(f"{name}: refusing unsafe archive member {hit.name}")
        src = tf.extractfile(hit)
        assert src is not None
        with dest.open("wb") as out:
            shutil.copyfileobj(src, out)


def install_binary_or_archive(name: str, spec: dict, *, bin_dir: Path, cache: Path, no_signature_check: bool) -> dict:
    url = spec["url"]
    asset_name = url.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    print(f"[{name}] {spec['version']}: downloading {asset_name}")
    asset = download(url, cache / asset_name)
    digest = check_sha256(name, asset, spec["sha256"])
    print(f"[{name}] sha256 ok {digest[:16]}…")
    if spec.get("publisher_checksums_url"):
        check_publisher_checksums(name, asset_name, spec["sha256"], spec["publisher_checksums_url"], cache)
        print(f"[{name}] publisher checksum file agrees")
    method = spec["verify"]["method"]
    if method in SIGNATURE_METHODS and no_signature_check:
        verified_by = f"{method} SKIPPED (--no-signature-check)"
        signature_verified = False
        print(f"[{name}] WARNING: {method} skipped by --no-signature-check")
    else:
        verified_by = verify_signature(name, spec, asset, bin_dir, cache)
        signature_verified = method in SIGNATURE_METHODS
        print(f"[{name}] {verified_by}")
    target = bin_dir / name
    tmp = target.with_suffix(".installing")
    if spec["kind"] == "archive":
        extract_member(name, asset, spec["extract"], tmp)
    else:
        shutil.copyfile(asset, tmp)
    tmp.chmod(tmp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    move_into_place(tmp, target)
    return {"version": str(spec["version"]), "kind": spec["kind"], "url": url, "sha256": digest,
            "verified_by": verified_by, "signature_verified": signature_verified, "path": str(target)}


def git_paths_digest(checkout: Path, paths: list[str]) -> str:
    """SHA-256 over every file under the pinned paths: one line per file, `<relative path>\\0<sha256>\\n`, sorted.
    Independent of git's own SHA-1 object naming, so the lock pins the rule bytes, not only the commit."""
    h = hashlib.sha256()
    for rel in sorted(paths):
        base = checkout / rel
        if not base.is_dir():
            raise InstallError(f"pinned path {rel!r} is not a directory in the checkout")
        for f in sorted(p for p in base.rglob("*") if p.is_file()):
            h.update(f"{f.relative_to(checkout).as_posix()}\0{sha256_file(f)}\n".encode())
    return h.hexdigest()


def verify_commit_gpg(name: str, spec: dict, checkout: Path, cache: Path) -> str:
    """The pinned commit must carry a good, valid GPG signature by the key the lock names by its full fingerprint,
    imported from gpg_key_url into a throwaway keyring. For semgrep-rules that is GitHub's web-flow key: it proves the
    commit object (and so its tree) was produced by GitHub's merge flow. A 64-bit key id alone can be collided, and
    the VALIDSIG line must name that fingerprint, not just appear."""
    v = spec["verify"]
    fingerprint = str(v.get("gpg_fingerprint", "")).upper().replace(" ", "")
    if len(fingerprint) != 40 or any(c not in "0123456789ABCDEF" for c in fingerprint):
        raise InstallError(f"{name}: verify.gpg_fingerprint must be the key's 40-hex fingerprint, got {fingerprint!r}")
    key_id = fingerprint[-16:]
    key = download(v["gpg_key_url"], cache / f"{name}.gpg-key.asc")
    home = cache / f"{name}.gnupg"
    shutil.rmtree(home, ignore_errors=True)
    home.mkdir(mode=0o700)
    env = {**os.environ, "GNUPGHOME": str(home)}
    cp = run(["gpg", "--batch", "--quiet", "--import", str(key)], env=env)
    if cp.returncode != 0:
        raise InstallError(f"{name}: could not import the GPG key from {v['gpg_key_url']}\n{cp.stderr.strip()[-800:]}")
    cp = run(["gpg", "--batch", "--with-colons", "--fingerprint"], env=env)
    fprs = [line.split(":")[9] for line in cp.stdout.splitlines() if line.startswith("fpr:")]
    if fingerprint not in {f.upper() for f in fprs}:
        raise InstallError(f"{name}: the key at {v['gpg_key_url']} is not {fingerprint} (fingerprints: {fprs})")
    cp = run(["git", "-C", str(checkout), "verify-commit", "--raw", str(spec["commit"])], env=env)
    status = cp.stderr
    good = any(line.startswith("[GNUPG:] GOODSIG ") and line.split()[2].upper().endswith(key_id) for line in status.splitlines())
    # VALIDSIG <signing key fpr> ... [<primary key fpr>]: the signature must be by the pinned key itself
    valid = any(line.startswith("[GNUPG:] VALIDSIG ") and fingerprint in (p.upper() for p in line.split()[2:])
                for line in status.splitlines())
    if cp.returncode != 0 or not (good and valid):
        raise InstallError(f"{name}: commit {spec['commit'][:12]} is not validly signed by {key_id}\n{status.strip()[-1200:]}")
    return f"git-commit-gpg key={fingerprint} ({v['gpg_key_url']})"


def check_npm_integrity(name: str, tarball: Path, spec: dict, cache: Path) -> str:
    """The registry's own metadata for this exact version must list the tarball's SHA-512. npm tarballs
    are immutable once published, so this is the publisher-side checksum check (the registry document
    also carries npm's ECDSA signature over the metadata, which is produced and verified by npm itself)."""
    doc_path = download(spec["publisher_checksums_url"], cache / f"{name}.registry-doc.json")
    try:
        doc = json.loads(doc_path.read_text(encoding="utf-8"))
    except ValueError as e:
        raise InstallError(f"{name}: registry metadata {doc_path} is not valid JSON") from e
    # <name> comes from the tarball URL's `<name>/-/<name>-<version>.tgz` shape and the version from the
    # metadata URL's last segment, so even hyphenated or scoped package names parse unambiguously
    tar_url = str(spec["url"]).replace("\\", "/")
    if "/-/" not in tar_url:
        raise InstallError(f"{name}: {tar_url} is not a registry tarball URL (<...>/<name>/-/<name>-<version>.tgz)")
    pkg = tar_url.split("/-/")[0].rstrip("/").rsplit("/", 1)[-1]
    doc_url = str(spec["publisher_checksums_url"]).replace("\\", "/").rstrip("/")
    doc_version = doc_url.rsplit("/", 1)[-1]
    if doc.get("name") != pkg or str(doc.get("version")) != doc_version:
        raise InstallError(f"{name}: registry metadata is for {doc.get('name')}@{doc.get('version')}, not {pkg}@{doc_version}")
    if str(doc.get("version")) != str(spec["version"]) or not tar_url.endswith(f"/{pkg}/-/{pkg}-{spec['version']}.tgz"):
        raise InstallError(f"{name}: registry metadata {pkg}@{doc.get('version')} does not match the pinned tarball {spec['url']}")
    integrity = (doc.get("dist") or {}).get("integrity", "")
    m = NPM_INTEGRITY_RE.match(integrity)
    if not m:
        raise InstallError(f"{name}: registry metadata has no sha512 dist.integrity for {pkg}@{spec['version']}")
    expected = base64.b64decode(m.group(1))
    actual = hashlib.sha512(tarball.read_bytes()).digest()
    if actual != expected:
        raise InstallError(f"{name}: registry dist.integrity mismatch for {pkg}@{spec['version']}\n"
                           f"  registry {integrity}\n  tarball  sha512-{base64.b64encode(actual).decode()}")
    return f"npm-integrity (registry dist.integrity sha512 matched for {pkg}@{spec['version']})"


def install_npm(name: str, spec: dict, *, install_dir: Path, bin_dir: Path, cache: Path) -> dict:
    """Unpack the pinned npm tarball into <install_dir>/<name>/ and install the runner shims. The driver
    (src/mara/tools/csp_driver.js in this repository) is copied next to the package: it is the only code
    that requires the package; node executes it, and the package is never one found on PATH."""
    url = spec["url"]
    asset_name = url.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    print(f"[{name}] {spec['version']}: downloading {asset_name}")
    asset = download(url, cache / asset_name)
    digest = check_sha256(name, asset, spec["sha256"])
    print(f"[{name}] sha256 ok {digest[:16]}…")
    verified_by = check_npm_integrity(name, asset, spec, cache)
    print(f"[{name}] {verified_by}")
    dest = install_dir / name
    tmp = install_dir / f"{name}.installing"
    _rmtree(tmp)
    try:
        with tarfile.open(asset, "r:*") as tf:
            members = tf.getmembers()
            for m in members:
                if m.issym() or m.islnk() or ".." in Path(m.name).parts or Path(m.name).is_absolute():
                    _rmtree(tmp)
                    raise InstallError(f"{name}: refusing unsafe tarball member {m.name}")
            for m in members:
                if not m.isfile() or not m.name.startswith("package/"):
                    continue
                rel = m.name[len("package/"):]
                if not rel:
                    continue
                out = tmp / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                assert src is not None
                with out.open("wb") as f:
                    shutil.copyfileobj(src, f)
        for required in ("dist/evaluator.js", "dist/parser.js", "package.json"):
            if not (tmp / required).is_file():
                _rmtree(tmp)
                raise InstallError(f"{name}: tarball has no {required}")
        driver_src = ROOT / "src" / "mara" / "tools" / "csp_driver.js"
        if not driver_src.is_file():
            _rmtree(tmp)
            raise InstallError(f"{name}: driver source {driver_src} missing")
        shutil.copyfile(driver_src, tmp / "mara_driver.js")
    except Exception:
        _rmtree(tmp)
        raise
    _rmtree(dest)
    move_into_place(tmp, dest)
    shim = bin_dir / name
    shim.write_text("#!/bin/sh\n" + f'exec node "$(dirname "$0")/../{name}/mara_driver.js" "$@"\n', encoding="utf-8", newline="\n")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    (bin_dir / f"{name}.cmd").write_text(
        "@echo off\r\n" + f'node "%~dp0..\\{name}\\mara_driver.js" %*\r\n', encoding="ascii", newline="\r\n")
    return {"version": str(spec["version"]), "kind": "npm", "url": url, "sha256": digest,
            "verified_by": verified_by, "signature_verified": False, "path": str(shim),
            "package_dir": str(dest)}


def _rmtree(p: Path) -> None:
    if not p.exists() and not p.is_symlink():
        return
    if p.is_symlink() or p.is_file():
        p.unlink()
        return

    def _on_err(func, path, exc_info):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except Exception:
            pass

    shutil.rmtree(p, onerror=_on_err)


def install_git(name: str, spec: dict, *, install_dir: Path, cache: Path, no_signature_check: bool) -> dict:
    """Check the repository out at the pinned commit into <install_dir>/<name>, verify the commit id, the
    digest over the pinned paths and (unless skipped) the commit signature. Nothing is copied into the
    repository: the rules stay under the tool directory and are read at scan time."""
    url, commit = spec["url"], str(spec["commit"])
    dest = install_dir / name
    tmp = install_dir / f"{name}.installing"
    _rmtree(tmp)
    print(f"[{name}] {spec['version']}: fetching {url} at {commit[:12]}")
    steps = [("git init", ["git", "init", "-q", str(tmp)]),
             ("git remote add", ["git", "-C", str(tmp), "remote", "add", "origin", url]),
             # fsck every object; allowAnySHA1InWant lets a file:// remote (tests) serve a bare commit id like GitHub does
             ("git fetch", ["git", "-C", str(tmp), "-c", "fetch.fsckObjects=true", "-c", "protocol.file.allow=always",
                            "-c", "uploadpack.allowAnySHA1InWant=true", "fetch", "-q", "--depth", "1", "origin", commit]),
             ("git checkout", ["git", "-C", str(tmp), "checkout", "-q", "--detach", "FETCH_HEAD"])]
    for label, cmd in steps:
        cp = run(cmd)
        if cp.returncode != 0:
            _rmtree(tmp)
            raise InstallError(f"{name}: {label} failed for {url} @ {commit[:12]}\n{(cp.stderr or cp.stdout).strip()[-800:]}")
    head = run(["git", "-C", str(tmp), "rev-parse", "HEAD"]).stdout.strip()
    if head != commit:
        _rmtree(tmp)
        raise InstallError(f"{name}: checked-out commit {head} is not the pinned {commit}")
    print(f"[{name}] commit ok {commit[:12]}")
    digest = git_paths_digest(tmp, list(spec["paths"]))
    if digest != spec["sha256"]:
        _rmtree(tmp)
        raise InstallError(f"{name}: digest over {spec['paths']} mismatch\n  expected {spec['sha256']}\n  actual   {digest}\n  The lock or the checkout is wrong; nothing was installed.")
    print(f"[{name}] paths digest ok {digest[:16]}… ({len(spec['paths'])} pinned paths)")
    method = spec["verify"]["method"]
    try:
        if method == "git-commit-gpg" and not no_signature_check:
            verified_by = verify_commit_gpg(name, spec, tmp, cache)
            signature_verified = True
            print(f"[{name}] {verified_by}")
        elif method == "git-commit-gpg":
            verified_by = f"{method} SKIPPED (--no-signature-check)"
            signature_verified = False
            print(f"[{name}] WARNING: {method} skipped by --no-signature-check")
        elif method == "git-commit":
            verified_by = "git-commit (commit id and paths digest matched; no signature checked)"
            signature_verified = False
        else:
            raise InstallError(f"{name}: unknown verify method {method!r} for a git tool")
    except Exception:
        _rmtree(tmp)
        raise
    _rmtree(dest)
    move_into_place(tmp, dest)
    return {"version": str(spec["version"]), "kind": "git", "url": url, "commit": commit, "paths": list(spec["paths"]), "sha256": digest,
            "verified_by": verified_by, "signature_verified": signature_verified, "path": str(dest)}


def python_for_pip(lock: dict) -> Path:
    """The interpreter the wheel hashes were locked for (lock platform.python). Wheels are ABI-specific,
    so pip under any other CPython would resolve different files and the hash check would fail."""
    want = str(lock.get("platform", {}).get("python", "3.11"))
    if f"{sys.version_info.major}.{sys.version_info.minor}" == want:
        return Path(sys.executable)
    found = shutil.which(f"python{want}")
    if found:
        return Path(found)
    raise InstallError(f"the pip-locked tools need CPython {want} (lock platform.python) but only "
                       f"{sys.version.split()[0]} is available and python{want} is not on PATH; "
                       "install it (CI: actions/setup-python) or relock for the interpreter you run")


def install_pip(name: str, spec: dict, *, install_dir: Path, bin_dir: Path, python: Path) -> dict:
    req = (ROOT / spec["requirements"]).resolve()
    if not req.is_file():
        raise InstallError(f"{name}: requirements file {req} missing")
    text = req.read_text(encoding="utf-8")
    if "--hash=sha256:" not in text:
        raise InstallError(f"{name}: {req.name} carries no hashes; refusing to install")
    pin = re.search(rf"^{re.escape(name)}=={re.escape(str(spec['version']))}\b", text, re.M)
    if not pin:
        raise InstallError(f"{name}: {req.name} does not pin {name}=={spec['version']}")
    venv_dir = install_dir / f"{name}-venv"
    print(f"[{name}] {spec['version']}: creating venv {venv_dir} with {python} and installing with --require-hashes")
    cp = run([str(python), "-m", "venv", "--clear", str(venv_dir)])
    if cp.returncode != 0:
        raise InstallError(f"{name}: could not create venv with {python}\n{cp.stderr.strip()[-800:]}")
    pip = [str(venv_dir / "bin" / "python"), "-m", "pip"]
    cp = run(pip + ["install", "--quiet", "--disable-pip-version-check", "--require-hashes", "--only-binary=:all:", "-r", str(req)])
    if cp.returncode != 0:
        shutil.rmtree(venv_dir, ignore_errors=True)
        raise InstallError(f"{name}: pip --require-hashes install FAILED\n{(cp.stderr or cp.stdout).strip()[-2000:]}")
    exe = venv_dir / "bin" / name
    if not exe.is_file():
        raise InstallError(f"{name}: venv has no {exe}")
    link = bin_dir / name
    link.unlink(missing_ok=True)
    link.symlink_to(exe)
    return {"version": str(spec["version"]), "kind": "pip", "requirements": spec["requirements"],
            "sha256": hashlib.sha256(text.encode()).hexdigest(), "verified_by": "pip-hashes (every wheel hash-pinned)",
            "signature_verified": False, "path": str(link)}


def install(lock: dict, *, install_dir: Path, only: list[str] | None = None, no_signature_check: bool = False) -> dict:
    bin_dir = install_dir / "bin"
    cache = install_dir / "cache"
    bin_dir.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    tools = lock["tools"]
    names = [n for n in tools if not only or n in only]
    unknown = [n for n in (only or []) if n not in tools]
    if unknown:
        raise InstallError(f"unknown tool(s) {unknown}; lock has {list(tools)}")
    # verifiers first, then everything else, so cosign/slsa-verifier exist before they are needed
    names.sort(key=lambda n: (tools[n].get("role") != "verifier", list(tools).index(n)))
    manifest_path = install_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {"tools": {}}
    python = python_for_pip(lock) if any(tools[n]["kind"] == "pip" for n in names) else None
    for n in names:
        spec = tools[n]
        if spec["kind"] == "pip":
            assert python is not None
            entry = install_pip(n, spec, install_dir=install_dir, bin_dir=bin_dir, python=python)
        elif spec["kind"] == "git":
            entry = install_git(n, spec, install_dir=install_dir, cache=cache, no_signature_check=no_signature_check)
        elif spec["kind"] == "npm":
            entry = install_npm(n, spec, install_dir=install_dir, bin_dir=bin_dir, cache=cache)
        else:
            entry = install_binary_or_archive(n, spec, bin_dir=bin_dir, cache=cache, no_signature_check=no_signature_check)
        if spec["kind"] not in ("pip", "git", "npm"):
            # the binary as it now lies in the tool directory, which the review's runner checks each time before it
            # runs it (mara.tools.runner.installed_file_problem): `sha256` above is the downloaded asset's, and for an
            # archive that is not the file that runs
            entry["installed_sha256"] = sha256_file(Path(entry["path"]))
        entry["installed_at"] = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        manifest["tools"][n] = entry
        manifest["lock_sha256"] = lock.get("_sha256")
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"[{n}] installed -> {entry['path']}")
    return manifest


def relock_semgrep(wheel_dir: Path, req_path: Path, version: str) -> int:
    rows = []
    for p in sorted(wheel_dir.glob("*.whl"), key=lambda q: q.name.lower()):
        dist, ver = p.name.split("-")[0], p.name.split("-")[1]
        rows.append((dist.replace("_", "-"), ver, sha256_file(p)))
    if not any(n == "semgrep" and v == version for n, v, _ in rows):
        raise InstallError(f"{wheel_dir} has no semgrep-{version} wheel")
    req_path.write_text(
        "# semgrep and its full dependency closure, hash-pinned for CPython 3.11 / manylinux x86_64.\n"
        "# Regenerate with scripts/install_tools.py --relock-semgrep (see docs/tools-provenance.md).\n"
        + "".join(f"{n}=={v} \\\n    --hash=sha256:{h}\n" for n, v, h in rows), encoding="utf-8")
    print(f"wrote {req_path} ({len(rows)} wheels)")
    return len(rows)



def default_install_dir(lock: dict) -> Path:
    """The directory `mara` runs tools from (mara.tools.runner.tools_dir): MARA_TOOLS_DIR when set, else the lock's
    install_dir resolved like every other workspace path - below MARA_HOME, else the working directory. It used to be
    the repository root, so with MARA_TOOLS_DIR (or a review run from another directory) the tools went where the
    runner never looks, and every tool reported "not installed". Kept import-free: this script bootstraps the tools
    before the package is installed."""
    explicit = os.environ.get("MARA_TOOLS_DIR")
    rel = Path(explicit or str(lock.get("install_dir", ".mara-tools")))
    return rel if rel.is_absolute() else Path(os.environ.get("MARA_HOME") or ".").resolve() / rel

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    ap.add_argument("--dest", type=Path, help="install dir (default: where `mara` looks: MARA_TOOLS_DIR, else the lock's "
                    "install_dir below the MARA workspace, MARA_HOME or the working directory)")
    ap.add_argument("--only", nargs="+", metavar="TOOL")
    ap.add_argument("--no-signature-check", action="store_true", help="skip publisher signature/provenance checks (SHA-256 still enforced); never in CI")
    ap.add_argument("--relock-semgrep", type=Path, metavar="WHEEL_DIR", help="rewrite tools/semgrep-requirements.txt from a directory of wheels")
    ap.add_argument("--digest-git", nargs=2, metavar=("TOOL", "CHECKOUT"), help="print the commit and paths digest of a checkout for a git-kind lock entry")
    args = ap.parse_args()
    try:
        lock = load_lock(args.lock)
        lock["_sha256"] = sha256_file(args.lock)
        if args.relock_semgrep:
            spec = lock["tools"]["semgrep"]
            relock_semgrep(args.relock_semgrep, ROOT / spec["requirements"], str(spec["version"]))
            return 0
        if args.digest_git:
            tool, checkout = args.digest_git[0], Path(args.digest_git[1])
            spec = lock["tools"].get(tool)
            if not spec or spec.get("kind") != "git":
                raise InstallError(f"{tool} is not a git-kind tool in {args.lock}")
            head = run(["git", "-C", str(checkout), "rev-parse", "HEAD"]).stdout.strip()
            print(f"{tool}:\n    commit: {head}\n    sha256: {git_paths_digest(checkout, list(spec['paths']))}   # over {spec['paths']}")
            return 0
        install_dir = (args.dest or default_install_dir(lock)).resolve()
        manifest = install(lock, install_dir=install_dir, only=args.only, no_signature_check=args.no_signature_check)
        unsigned = [n for n, e in manifest["tools"].items() if not e["signature_verified"]]
        print(f"\ninstalled {len(manifest['tools'])} tool(s) into {install_dir}/bin; manifest: {install_dir / 'manifest.json'}")
        if unsigned:
            print(f"signature/provenance NOT verified for: {', '.join(unsigned)} (see manifest and docs/tools-provenance.md)")
        return 0
    except InstallError as e:
        print(f"\nINSTALL ABORTED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
