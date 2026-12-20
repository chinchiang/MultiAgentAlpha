"""Exercise interrupted reviews on real files with mock providers, independent keys and bounded exchanges."""
import os
from pathlib import Path

import pytest

from mara import ballot_round, checkpoints
from mara.config import LimitsConfig, load_config
from mara.context import repo_map
from mara.pipeline import Pipeline
from mara.providers.budget import ExchangeBudget
from mara.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/vuln-sample"
SARIF = ROOT / "fixtures/vuln-sample-sarif"
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX locking")


@pytest.fixture
def folder(tmp_path, monkeypatch):
    directory = tmp_path / "session"
    directory.mkdir(mode=0o700)
    key = tmp_path / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    monkeypatch.setenv("MARA_RESUME_DIR", str(directory))
    monkeypatch.setenv("MARA_RESUME_KEY_FILE", str(key))
    return directory


def pipeline(tmp_path, limit=1000):
    cfg = load_config(ROOT / "config/mara.mock.yaml", Workspace(ROOT))
    cfg.limits = LimitsConfig(max_exchanges=limit, spool_context=True)
    return Pipeline(cfg, out_dir=tmp_path / "out", mock_fixtures=str(ROOT / "fixtures/mock-responses"))


def review(pipe):
    return pipe.run(FIXTURE, sarif_dir=SARIF, provider_mode="mock")


def interrupted(tmp_path, monkeypatch):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(ballot_round, "run", stop)
        review(pipeline(tmp_path))


def test_resume_review(folder, tmp_path, monkeypatch):
    interrupted(tmp_path, monkeypatch)
    pipe = pipeline(tmp_path)
    result = review(pipe)
    assert result.bias_audit["restored_exchanges"] == 34
    assert result.findings
    with pytest.raises(ValueError, match="already finished"):
        review(pipeline(tmp_path))
    monkeypatch.delenv("MARA_RESUME_DIR")
    baseline = pipeline(tmp_path)
    original = review(baseline)
    assert pipe.budget.used == baseline.budget.used
    assert result.bias_audit == {**original.bias_audit, "restored_exchanges": 34}
    assert result.findings == original.findings and result.consensus == original.consensus
    assert result.provider_manifest == original.provider_manifest


def test_modified_checkpoint(folder, tmp_path, monkeypatch):
    interrupted(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="changed"):
        review(pipeline(tmp_path, 999))
    for path in folder.iterdir():
        if path.name != "review":
            data = path.read_bytes()
            path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    with pytest.raises(ValueError, match="authentication"):
        review(pipeline(tmp_path))


def test_checkpoint_lock_and_storage(folder, tmp_path, monkeypatch):
    budget = ExchangeBudget(None)
    with checkpoints.session(FIXTURE, tmp_path / "out", budget):
        with pytest.raises(BlockingIOError), checkpoints.session(FIXTURE, tmp_path / "out", budget):
            pytest.fail("second writer")
    with pytest.raises(ValueError, match="private"), checkpoints.session(tmp_path, tmp_path / "out", budget):
        pytest.fail("inside target")
    folder.chmod(0o755)
    with pytest.raises(ValueError, match="private"), checkpoints.session(FIXTURE, tmp_path / "out", budget):
        pytest.fail("world readable")


def test_interrupted_multibatch(folder, tmp_path, monkeypatch):
    monkeypatch.setattr(repo_map, "MAX_TOTAL_CHARS", 2000)
    original = checkpoints.Checkpoints.save
    saved = []

    def interrupt(self, *args):
        original(self, *args)
        if len(args[2]) > 1:
            saved.append(args[0])
            raise KeyboardInterrupt

    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(checkpoints.Checkpoints, "save", interrupt)
        review(pipeline(tmp_path))
    assert len(saved) == 1
    result = review(pipeline(tmp_path))
    assert result.bias_audit["restored_exchanges"] > 34
    assert result.bias_audit["reviewer_calls"] > 33


def test_lost_process(folder, tmp_path):
    import subprocess
    import sys

    command = """
import os, signal, sys
from pathlib import Path
from tests.test_checkpoints import review, pipeline
from mara import ballot_round

def stop(*args, **kwargs):
    os.kill(os.getpid(), signal.SIGKILL)

ballot_round.run = stop
review(pipeline(Path(sys.argv[1])))
"""
    result = subprocess.run([sys.executable, "-c", command, str(tmp_path)], cwd=ROOT, timeout=60)
    assert result.returncode == -9
    resumed = review(pipeline(tmp_path))
    assert resumed.bias_audit["restored_exchanges"] == 34


def test_source_change_invalidates_checkpoints(folder, tmp_path, monkeypatch):
    import shutil
    import sys

    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE, repo)
    monkeypatch.setattr(sys.modules[__name__], "FIXTURE", repo)
    interrupted(tmp_path, monkeypatch)
    (repo / "extra.py").write_bytes(b"new_source = 1\n")
    with pytest.raises(ValueError, match="changed"):
        review(pipeline(tmp_path))


def test_failed_batch_is_not_reused(folder, tmp_path, monkeypatch):
    from mara.agents import reviewer

    original = reviewer.review_dimension

    def fail(*args, **kwargs):
        from mara.audit import ReplyRecord
        return [], ReplyRecord("reviewer", "mock", "error")

    monkeypatch.setattr(reviewer, "review_dimension", fail)
    with pytest.raises(checkpoints.ProviderOutage, match="reviewer"):
        review(pipeline(tmp_path))
    monkeypatch.setattr(reviewer, "review_dimension", original)
    result = review(pipeline(tmp_path))
    assert result.bias_audit["restored_exchanges"] == 1
    assert result.findings


@pytest.mark.parametrize("role", ["context", "judge"])
def test_provider_outage_does_not_seal(folder, tmp_path, monkeypatch, role):
    from mara.providers.mock import MockProvider

    original = MockProvider.complete
    roles = []

    def unavailable(self, **kwargs):
        roles.append(kwargs["role"])
        if kwargs["role"].split(":")[0] == role:
            raise RuntimeError("provider_service_unavailable:503")
        return original(self, **kwargs)

    with monkeypatch.context() as patch, pytest.raises(checkpoints.ProviderOutage):
        patch.setattr(MockProvider, "complete", unavailable)
        review(pipeline(tmp_path))
    if role == "context":
        assert roles == ["context"]
    assert not (folder / "finished").exists()
    result = review(pipeline(tmp_path))
    assert result.findings and (folder / "finished").is_file()
    assert result.bias_audit.get("restored_exchanges", 0) == (0 if role == "context" else 34)


def test_exchange_limit_is_not_a_service_outage(folder, tmp_path):
    result = review(pipeline(tmp_path, 34))
    assert "exchange_limit_reached" in result.incomplete_reasons
    assert (folder / "finished").is_file()


def test_checkpoint_disk_full(folder, tmp_path, monkeypatch):
    import errno

    replace = os.replace
    writes = []

    def fail(source, destination, **kwargs):
        if Path(destination).parent == folder:
            writes.append(destination)
            if len(writes) == 3:
                raise OSError(errno.ENOSPC, "no space")
        return replace(source, destination, **kwargs)

    with monkeypatch.context() as patch, pytest.raises(OSError) as error:
        patch.setattr(os, "replace", fail)
        review(pipeline(tmp_path))
    assert error.value.errno == errno.ENOSPC
    assert set(folder.iterdir()) == set(writes[:2])
    assert review(pipeline(tmp_path)).bias_audit["restored_exchanges"] == 1


def test_killed_before_replace(folder, tmp_path):
    import subprocess
    import sys

    command = """
import os, signal, sys
from pathlib import Path
from tests.test_checkpoints import review, pipeline

replace = os.replace
def stop(source, destination, **kwargs):
    if Path(destination).parent == Path(os.environ["MARA_RESUME_DIR"]) and destination.name != "review":
        os.kill(os.getpid(), signal.SIGKILL)
    return replace(source, destination, **kwargs)

os.replace = stop
review(pipeline(Path(sys.argv[1])))
"""
    result = subprocess.run([sys.executable, "-c", command, str(tmp_path)], cwd=ROOT, timeout=60)
    assert result.returncode == -9
    pending, = folder.glob(".writing-*")
    assert pending.stat().st_size > 32
    other = folder / ".writing-unrelated"
    pending.rename(other)
    pending.symlink_to(other)
    with pytest.raises(ValueError, match="unsafe checkpoint staging"):
        review(pipeline(tmp_path))
    pending.unlink()
    other.rename(pending)
    other.touch()
    resumed = review(pipeline(tmp_path))
    assert resumed.findings and not resumed.bias_audit.get("restored_exchanges")
    assert not pending.exists() and other.is_file() and (folder / "finished").is_file()


def test_repeated_outages(folder, tmp_path, monkeypatch):
    from mara.providers.mock import MockProvider

    original = MockProvider.complete
    calls = []

    def unavailable(self, **kwargs):
        role = kwargs["role"].split(":")[0]
        calls.append(role)
        if role == failed:
            raise RuntimeError("provider_service_unavailable:503")
        return original(self, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(MockProvider, "complete", unavailable)
        for failed in ("context", "reviewer", "judge"):
            with pytest.raises(checkpoints.ProviderOutage):
                review(pipeline(tmp_path))
            assert failed in calls and not (folder / "finished").exists()
    assert calls.count("context") == 2
    resumed = review(pipeline(tmp_path))
    assert resumed.bias_audit["restored_exchanges"] == 34
    monkeypatch.delenv("MARA_RESUME_DIR")
    clean = review(pipeline(tmp_path))
    assert resumed.findings == clean.findings and resumed.consensus == clean.consensus
