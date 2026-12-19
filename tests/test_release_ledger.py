"""The POSIX ledger must survive deletion of a runner's output and refuse duplicate authorizations."""
import json
import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from scripts import release_ledger as ledger

pytestmark = pytest.mark.skipif(os.name != "posix", reason="production requires POSIX")
PUBLICATION = "a" * 32


@pytest.fixture
def out(tmp_path, monkeypatch):
    store = tmp_path / "ledger"
    store.mkdir(mode=0o700)
    monkeypatch.setattr(ledger, "STORE", store)
    monkeypatch.setattr(ledger.approval, "current", lambda *args: None)
    for name, value in {"REPOSITORY": "org/project", "RUN_ID": "12", "RUN_ATTEMPT": "1", "SHA": "a" * 40}.items():
        monkeypatch.setenv("GITHUB_" + name, value)
    monkeypatch.setenv("MARA_APPROVAL_SHA256", "b" * 64)
    folder = tmp_path / "review"
    folder.mkdir()
    (folder / "report.json").write_bytes(b"{}")
    return folder


def seal(out):
    ledger.seal(out, PUBLICATION, ledger.approval.mlbom.sha256_file(out / "report.json"))


def test_exclusive_claim(out, monkeypatch):
    def attempt(index):
        try:
            ledger.claim(f"{index:032x}")
            return 1
        except FileExistsError:
            return 0

    with ThreadPoolExecutor(max_workers=16) as pool:
        assert sum(pool.map(attempt, range(32))) == 1
    monkeypatch.setenv("MARA_APPROVAL_SHA256", "c" * 64)
    assert attempt(99) == 0
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    assert attempt(100) == 1


def test_single_authorization(out):
    ledger.claim(PUBLICATION)
    seal(out)
    ledger.authorize(out)
    with pytest.raises(ValueError, match="already authorized"):
        ledger.authorize(out)
    with pytest.raises(FileExistsError):
        ledger.revoke("late")
    local = out / "approval-receipt.json"
    data = json.loads(local.read_bytes())
    local.unlink()
    assert json.loads(ledger.record("receipt").read_bytes()) == data


def test_revocation(out):
    ledger.claim(PUBLICATION)
    seal(out)
    ledger.revoke("operator decision")
    with pytest.raises(ValueError, match="revoked"):
        ledger.authorize(out)
    assert json.loads(ledger.record("decision").read_bytes())["decision"] == "revoke"


@pytest.mark.parametrize("name", ["report.json", "approval-receipt.json"])
def test_tampered_release(out, name):
    ledger.claim(PUBLICATION)
    seal(out)
    (out / name).write_bytes(b'{"changed":true}')
    with pytest.raises(ValueError, match="mismatch"):
        ledger.authorize(out)
    assert not ledger.record("decision").exists()


def test_changed_approval(out, monkeypatch):
    ledger.claim(PUBLICATION)
    with pytest.raises(ValueError, match="report changed"):
        ledger.seal(out, PUBLICATION, "stale")
    monkeypatch.setenv("MARA_APPROVAL_SHA256", "c" * 64)
    with pytest.raises(ValueError, match="claim mismatch"):
        seal(out)
    assert not ledger.record("receipt").exists()


def test_untrusted_storage(out):
    ledger.STORE.chmod(0o755)
    with pytest.raises(ValueError, match="private"):
        ledger.claim(PUBLICATION)
