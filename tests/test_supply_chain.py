"""Check dependency evidence and the boundary around each evaluation. No network or real credentials."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mara.mlbom import validate_schema

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import eval_sandbox  # noqa: E402
import model_eval  # noqa: E402
import supply_chain as sc  # noqa: E402
import verify_wheel as vw  # noqa: E402


def _exceptions(tools: Path, days: int):
    today = dt.date(2027, 1, 2)
    end = today + dt.timedelta(days=days)
    (tools / "osv-semgrep.toml").write_text(f'[[IgnoredVulns]]\nid="A"\nreason="CLI only"\nignoreUntil={end}\n')
    (tools / "trivyignore.yaml").write_text(f"""vulnerabilities:
  - id: A
    paths: [tools/semgrep-requirements.txt]
    statement: CLI only
    expired_at: {end}
""")
    return today


@pytest.mark.parametrize(("days", "band"), [(31, ""), (30, "30"), (14, "14"), (7, "7"), (0, "7")])
def test_warning_bands(tmp_path, capsys, days, band):
    today = _exceptions(tmp_path, days)
    assert sc.exceptions(tmp_path, today)["semgrep"] == ["A"]
    warning = capsys.readouterr().out
    assert (f"within {band} days" in warning) if band else not warning


def test_mismatched_scope(tmp_path):
    today = _exceptions(tmp_path, 31)
    p = tmp_path / "trivyignore.yaml"
    p.write_text(p.read_text().replace("semgrep", "model-eval"))
    with pytest.raises(ValueError, match="mismatch"):
        sc.exceptions(tmp_path, today)


def test_expired(tmp_path):
    today = _exceptions(tmp_path, -1)
    with pytest.raises(ValueError, match="expired"):
        sc.exceptions(tmp_path, today)


def test_lock_inventory():
    tools = ROOT / "tools"
    doc = sc.inventory(tools)
    assert validate_schema(doc) == []
    assert doc == sc.inventory(tools)
    rows = doc["components"]
    assert len({r["bom-ref"] for r in rows}) == len(rows)
    assert {p["value"] for r in rows for p in r["properties"] if p["name"] == "mara:lock"} == {
        p.name for p in tools.glob("*requirements*.txt")}
    assert any(r["name"] == "cosign" for r in rows)


def test_unhashed_lock_is_refused(tmp_path):
    p = tmp_path / "lock"
    p.write_text("bad==1\n")
    with pytest.raises(ValueError, match="hash-locked"):
        sc.pins(p)


def test_wheel_hash(tmp_path):
    p = tmp_path / "wheel"
    p.write_bytes(b"data")
    vw.require_digest(p, hashlib.sha256(b"data").hexdigest())
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        vw.require_digest(p, hashlib.sha256(b"changed").hexdigest())


def test_proof_checks_publisher_and_predicate(monkeypatch):
    seen = []
    monkeypatch.setattr(vw.subprocess, "run", lambda argv, **kwargs: seen.append((argv, kwargs)))
    vw.verify(Path("semgrep-1-linux.whl"), Path("proof"), Path("cosign"))
    (argv, options), = seen
    assert options["check"] and argv[-1] == "semgrep-1-linux.whl"
    assert argv[argv.index("--type") + 1] == "https://docs.pypi.org/attestations/publish/v1"
    assert argv[argv.index("--certificate-identity") + 1] == vw.IDENTITY
    assert argv[argv.index("--certificate-oidc-issuer") + 1] == "https://token.actions.githubusercontent.com"
    assert "--certificate-identity-regexp" not in argv


def test_proof_preserves_signed_content():
    material = {"certificate": "cert", "transparency_entries": ["entry"]}
    entry = {"verification_material": material, "envelope": {"statement": "statement", "signature": "signature"}}
    doc = vw.bundle({"attestation_bundles": [{"attestations": [entry]}]})
    assert doc["verificationMaterial"]["tlogEntries"] == ["entry"]
    assert doc["dsseEnvelope"]["payload"] == "statement" and doc["dsseEnvelope"]["signatures"] == [{"sig": "signature"}]


def _isolated(tmp_path, env, cmd, memory=512):
    return eval_sandbox.isolated(cmd, env, output=tmp_path, datasets="", proxy=None, memory_mib=memory, cpu_seconds=5, processes=512)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox")
def test_network_and_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "venv"))
    env = dict(HOME="/private", PYTHONPATH="/private", AWS_SHARED_CREDENTIALS_FILE="/private")
    cmd = _isolated(tmp_path, env, ["tool"])
    assert "--unshare-all" in cmd and "--share-net" not in cmd
    assert "--no-new-privs" in cmd and "--disable-userns" in cmd
    assert "--cpu=5" in cmd and "--nproc=512" in cmd and "--as=536870912" in cmd
    assert "/private" not in cmd and "/private" not in env.values()
    assert env["HOME"] == "/tmp/home"
    with pytest.raises(ValueError, match="positive"):
        _isolated(tmp_path, {}, ["tool"], 0)


def test_proxy_never_falls_back_to_host_network():
    with pytest.raises(ValueError, match="requires --sandbox"):
        model_eval.cmd_run(argparse.Namespace(proxy_socket=Path("proxy")))


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox")
def test_reject_output_symlink(tmp_path):
    (tmp_path / "report").symlink_to(tmp_path.parent / "outside")
    with pytest.raises(ValueError, match="link"):
        model_eval._check_output(argparse.Namespace(sandbox=True, out=tmp_path))


@pytest.mark.skipif(os.environ.get("MARA_TEST_BWRAP") != "1", reason="requires Linux user namespaces and Bubblewrap")
def test_linux_sandbox(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (tmp_path / "private").write_text("test")
    env = {}
    code = """import os, resource, sys
from pathlib import Path
out = Path(sys.argv[1])
assert not (out.parent / 'private').exists()
assert os.environ['HOME'] == '/tmp/home'
assert resource.getrlimit(resource.RLIMIT_AS) == (536870912, 536870912)
assert resource.getrlimit(resource.RLIMIT_CPU) == (5, 5)
assert resource.getrlimit(resource.RLIMIT_NPROC) == (512, 512)
assert 'NoNewPrivs:\\t1' in Path('/proc/self/status').read_text()
assert len(Path('/proc/net/route').read_text().splitlines()) == 1
(out / 'done').write_text('ok')
"""
    subprocess.run(_isolated(out, env, [sys.executable, "-c", code, str(out)]), env=env, timeout=15, check=True)
    assert (out / "done").read_text() == "ok"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox")
def test_managed_interpreter_alias(tmp_path, monkeypatch):
    base = tmp_path / "python-3.11.17"
    alias = tmp_path / "python-3.11"
    venv = tmp_path / "venv"
    (base / "bin").mkdir(parents=True)
    (base / "bin/python3.11").touch()
    alias.symlink_to(base, target_is_directory=True)
    (venv / "bin").mkdir(parents=True)
    (venv / "bin/python3.11").symlink_to(alias / "bin/python3.11")
    (venv / "bin/python").symlink_to("python3.11")
    monkeypatch.setattr(sys, "executable", str(venv / "bin/python"))
    monkeypatch.setattr(sys, "base_prefix", str(base))
    monkeypatch.setattr(sys, "prefix", str(venv))
    cmd = _isolated(tmp_path / "out", {}, [sys.executable])
    assert str(alias) in cmd and str(base) in cmd and str(tmp_path) not in cmd


def test_inventory_delta():
    previous = {"components": [{"bom-ref": "old"}, {"bom-ref": "same"}, {"bom-ref": "pinned", "version": "1"}]}
    current = {"components": [{"bom-ref": "new"}, {"bom-ref": "same"}, {"bom-ref": "pinned", "version": "2"}]}
    assert sc.changes(previous, current) == {"added": ["new"], "removed": ["old"], "changed": ["pinned"]}


def test_normalized_names(tmp_path):
    (tmp_path / "versions.lock").write_text("tools: {}")
    for name in ["ruamel.yaml", "Ruamel_yaml"]:
        (tmp_path / f"{name}-requirements.txt").write_text(f"{name}==1 --hash=sha256:{'a' * 64}\n")
    assert [row["name"] for row in sc.inventory(tmp_path)["components"]] == ["ruamel-yaml"]


def test_mapping_cannot_supply_paths(tmp_path):
    today = _exceptions(tmp_path, 31)
    path = tmp_path / "trivyignore.yaml"
    path.write_text(path.read_text().replace("[tools/semgrep-requirements.txt]", "{tools/semgrep-requirements.txt: true}"))
    with pytest.raises(ValueError, match="Trivy paths"):
        sc.exceptions(tmp_path, today)


def test_generated_lock_round_trip(tmp_path):
    import random

    rng = random.Random(586)
    path = tmp_path / "lock"
    expected = {}
    lines = []
    for i in range(65):
        name = f"package-{i}"
        hashes = [rng.randbytes(32).hex() for _ in range(rng.randint(1, 6))]
        expected[name] = ("1.0", sorted(hashes))
        lines.append(f"{name}==1.0 " + " \\\n  ".join(f"--hash=sha256:{h}" for h in [*hashes, hashes[0]]))
    path.write_text("\n".join(lines))
    assert sc.pins(path) == expected


@pytest.mark.parametrize("audit", [True, False])
def test_invalid_exceptions_keep_evidence(tmp_path, monkeypatch, audit):
    def invalid(*args):
        raise ValueError("invalid date")

    seen = []
    monkeypatch.setattr(sc, "exceptions", invalid)
    monkeypatch.setattr(sc, "audit", lambda out, ignored: seen.append(ignored))
    monkeypatch.setattr(sys, "argv", ["supply_chain", "--out", str(tmp_path)] + (["--audit"] if audit else []))
    with pytest.raises(SystemExit) as exit_info:
        sc.main()
    assert exit_info.value.code == 1
    if audit:
        assert seen == [{group: [] for group in sc.GROUPS}]
    else:
        assert (tmp_path / "software.cdx.json").is_file()


def test_installed_drift(tmp_path):
    from types import SimpleNamespace

    def dist(name, version, direct=False):
        return SimpleNamespace(metadata={"Name": name}, version=version, read_text=lambda _: "private" if direct else None)

    lock = tmp_path / "lock"
    lock.write_text("".join(f"{name}==1 --hash=sha256:{'a' * 64}\n" for name in ["A_one", "B"]))
    clean = [dist("a-one", "1"), dist("B", "1")]
    bom, diff = sc.installed(lock, clean)
    assert not any(diff.values()) and not validate_schema(bom)
    bom, diff = sc.installed(lock, [dist("a.one", "2"), dist("other", "3", True)])
    assert diff == {"missing": ["b"], "extra": ["other"], "direct_sources": ["other"], "changed": {"a-one": {"expected": "1", "actual": "2"}}}
    assert "private" not in str(bom)
    with pytest.raises(ValueError, match="duplicate"):
        sc.installed(lock, clean + clean)


def test_additional_publishers(monkeypatch):
    commands = []
    monkeypatch.setattr(vw.subprocess, "run", lambda argv, **kw: commands.append(argv))
    for name in ("packaging", "idna", "certifi"):
        vw.verify(Path(f"{name}-1.3-py3-none-any.whl"), Path("bundle"), Path("cosign"))
    identities = [a[a.index("--certificate-identity") + 1] for a in commands]
    assert identities[0].endswith("/pypa/packaging/.github/workflows/publish.yml@refs/heads/main")
    assert identities[1].endswith("/kjd/idna/.github/workflows/deploy.yml@refs/tags/v1.3")
    assert identities[2].endswith("/certifi/python-certifi/.github/workflows/release.yml@refs/tags/1.3")


def test_workflows_limit_trust():
    import re

    import yaml

    paths = list((ROOT / ".github/workflows").glob("*.y*ml"))
    assert paths
    for path in paths:
        flow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        assert flow["permissions"] == {} and "pull_request_target" not in flow["on"], path
        for job in flow["jobs"].values():
            assert job.get("permissions", {}).get("contents") != "write", path
            for step in [job, *job.get("steps", [])]:
                if action := step.get("uses"):
                    assert re.fullmatch(r"[\w./-]+@[a-f0-9]{40}", action), (path, action)
                    if action.startswith("actions/checkout@"):
                        assert step["with"]["persist-credentials"] == "false"


def test_tool_process_isolation(tmp_path, monkeypatch):
    from mara.context import repo_map
    from mara.tools import runner

    monkeypatch.setenv("PRIVATE_API_TOKEN", "do-not-propagate")
    captured = []
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: captured.append(kwargs))
    runner._run(["scanner"], tmp_path)
    repo_map._run_git(tmp_path, "status")
    tool, git = captured
    assert tool["stdin"] == subprocess.DEVNULL and tool["close_fds"]
    assert tool["start_new_session"] == (os.name == "posix")
    assert "PRIVATE_API_TOKEN" not in git["env"]
    assert git["env"]["GIT_TERMINAL_PROMPT"] == "0"


@pytest.mark.skipif(not sys.platform.startswith("linux") or not Path("/usr/bin/prlimit").exists(), reason="Linux prlimit")
def test_limited_process(tmp_path, monkeypatch):
    from mara.tools import runner

    monkeypatch.setenv("MARA_LIMIT_SCANNERS", "1")
    code = """import resource
for key, limit in [(resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 6), (resource.RLIMIT_AS, 8589934592)]:
    assert resource.getrlimit(key) == (limit, limit)
"""
    result = runner._run([sys.executable, "-c", code], tmp_path, timeout=6)
    assert result.returncode == 0, result.stderr
