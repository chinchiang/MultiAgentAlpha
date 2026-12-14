"""The review invocation (GLOSSARY.md: Review invocation, Provider mode) through `mara.invocation`'s public functions:
a config's models classify as mock, live or mixed, and a review runs only in the provider mode its models have."""

import dataclasses
import re
import shutil
from pathlib import Path, PurePath
from uuid import UUID

import pytest
import yaml
from typer.main import get_command
from typer.testing import CliRunner

from mara import progress
from mara.cli import app
from mara.invocation import (
    REVIEW_ARTIFACTS,
    FinishedReview,
    InvocationError,
    ReviewInvocation,
    check_paths,
    check_provider_mode,
    config_provider_mode,
    exit_code,
    outcome,
    review_args,
)
from tests import cli_output

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("kinds", "provider_mode"), [({"mock"}, "mock"), ({"bedrock"}, "live"), ({"mock", "bedrock"}, "mixed")])
def test_a_configs_models_classify_as_mock_live_or_mixed(kinds, provider_mode):
    assert config_provider_mode(kinds) == provider_mode


@pytest.mark.parametrize(("kinds", "provider_mode"), [({"mock"}, "mock"), ({"bedrock"}, "live")])
def test_a_review_runs_in_the_provider_mode_its_models_have(kinds, provider_mode):
    check_provider_mode(kinds, provider_mode)


@pytest.mark.parametrize(("kinds", "provider_mode", "message"), [
    ({"mock"}, "live", "the models' providers are ['mock']; --provider live needs no mock model"),
    ({"bedrock"}, "mock", "the models' providers are ['bedrock']; --provider mock needs only mock models"),
    ({"mock", "bedrock"}, "live", "the models' providers are ['bedrock', 'mock']; --provider live needs no mock model"),
    ({"mock", "bedrock"}, "mock", "the models' providers are ['bedrock', 'mock']; --provider mock needs only mock models"),
])
def test_any_other_provider_mode_is_refused_on_provider(kinds, provider_mode, message):
    with pytest.raises(InvocationError) as e:
        check_provider_mode(kinds, provider_mode)
    assert (e.value.kind, e.value.param, str(e.value)) == ("provider_mismatch", "--provider", message)


@pytest.mark.parametrize(("kinds", "provider_mode"), [({"mock", "bedrock"}, "mixed"), ({"mock"}, "mixed"), ({"bedrock"}, "foo"), ({"mock"}, "")])
def test_a_provider_mode_other_than_live_or_mock_is_refused_whatever_the_models(kinds, provider_mode):
    # only Pipeline.run can be given one (the command line's enum and the workbench's Literal refuse it first); a mixed
    # config run as "mixed" would send source to its live models with no secret preflight, which runs for "live" only
    with pytest.raises(InvocationError) as e:
        check_provider_mode(kinds, provider_mode)
    assert (e.value.kind, e.value.param, str(e.value)) == (
        "provider_mismatch", "--provider", f"--provider {provider_mode!r}: a review's provider mode is live or mock")


@pytest.mark.parametrize(("provider_mode", "name"), [("mock", "mara.mock.yaml"), ("live", "mara.yaml")])
def test_without_a_config_the_paths_are_checked_with_the_workspaces_default_for_the_provider_mode(tmp_path, provider_mode, name):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / name).write_text("models: []\n", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    inv = ReviewInvocation(target=target, config=None, provider=provider_mode, out=tmp_path / "out")
    assert check_paths(inv, tmp_path) == tmp_path / "config" / name
    given = tmp_path / "given.yaml"
    given.write_text("models: []\n", encoding="utf-8")
    assert check_paths(dataclasses.replace(inv, config=given), tmp_path) == given


@pytest.mark.parametrize(("psirt_failed", "gate_enforced", "code"), [(False, False, 0), (False, True, 2), (True, False, 3), (True, True, 3)])
def test_the_exit_code_is_3_for_a_failed_psirt_hand_off_which_outranks_an_enforced_gates_2(psirt_failed, gate_enforced, code):
    assert exit_code(psirt_failed, gate_enforced) == code


@pytest.mark.parametrize(("code", "recorded", "gate_enforced", "psirt_failed"), [
    (3, True, True, True),
    (2, False, False, False),
    (2, None, True, False),  # a report written before the field: the exit code is all there is to go by
    (0, None, False, False),
    (None, True, True, None),  # the exit was never recorded: the report still says, and a PSIRT hand-off is not known
    (None, False, False, None),
    (None, None, None, None),  # neither the report nor an exit code: unknown, not "not enforced"
])
def test_a_finished_review_reads_back_as_whether_its_gate_was_enforced_and_its_psirt_hand_off_failed(code, recorded, gate_enforced,
                                                                                                    psirt_failed):
    """`recorded` is the report's gate_enforced, `code` the exit code of the review when it is known."""
    assert outcome(code, recorded) == FinishedReview(gate_enforced=gate_enforced, psirt_failed=psirt_failed)


def native(path: str) -> str:
    """A path as the argv spells it: `str(Path(...))`, so with the host's separators (backslashes on Windows)."""
    return str(Path(path))


def parsed(inv: ReviewInvocation) -> dict:
    """The parameters the real `mara review` command reads from `review_args(inv)`, as it parses them; Typer may give a
    path as a Path, and it is compared as the string the argv spells."""
    args = review_args(inv)
    assert args[0] == "review"
    command = get_command(app).commands["review"]
    return {k: str(v) if isinstance(v, PurePath) else v for k, v in command.make_context("review", args[1:]).params.items()}


def test_the_argv_of_an_invocation_with_every_option_is_read_back_by_mara_review_as_given():
    inv = ReviewInvocation(target=Path("/w/target"), config=Path("/w/config/mara.mock.yaml"), provider="mock", out=Path("/w/out/runs/r1"),
                           sarif_dir=Path("/w/sarif"), mock_fixtures=Path("/w/fixtures"), fail_on_gate=True, notify_psirt=True,
                           psirt_event=Path("/w/event.json"), psirt_resend=True, base="origin/main", calibration_sample=True,
                           progress_file=Path("/w/out/runs/r1/progress.json"), publication_id="1" * 32)
    assert parsed(inv) == {
        "target": native("/w/target"), "config": native("/w/config/mara.mock.yaml"), "provider": "mock", "out": native("/w/out/runs/r1"),
        "sarif_dir": native("/w/sarif"), "mock_fixtures": native("/w/fixtures"), "fail_on_gate": True, "notify_psirt": True,
        "psirt_event": native("/w/event.json"), "psirt_resend": True, "base": "origin/main", "calibration_sample": True,
        "progress_file": native("/w/out/runs/r1/progress.json"), "publication_id": UUID("1" * 32),
    }


def test_the_argv_of_an_invocation_with_no_option_set_is_read_back_with_every_default():
    inv = ReviewInvocation(target=Path("/w/target"), config=None, provider="live", out=Path("/w/out"))
    assert parsed(inv) == {
        "target": native("/w/target"), "config": None, "provider": "live", "out": native("/w/out"), "sarif_dir": None,
        "mock_fixtures": None, "fail_on_gate": False, "notify_psirt": False, "psirt_event": None, "psirt_resend": False,
        "base": None, "calibration_sample": False, "progress_file": None, "publication_id": None,
    }


def test_a_base_ref_that_starts_with_a_dash_stays_the_value_of_base():
    inv = ReviewInvocation(target=Path("/w/target"), config=Path("/w/config/mara.yaml"), provider="live", out=Path("/w/out"), base="-x")
    assert parsed(inv)["base"] == "-x"


def test_a_review_with_the_human_queue_and_psirt_writes_exactly_the_review_artifacts(tmp_path):
    from mara.report.publication import PUBLICATION_FILE

    raw = yaml.safe_load((ROOT / "config" / "mara.mock.yaml").read_text(encoding="utf-8"))
    raw["psirt"] = {"enabled": True, "webhook_url": "https://psirt.example.internal/intake", "product": "IPC-7000 web console",
                    "shipped": True}
    cfg = tmp_path / "mock-psirt.yaml"
    cfg.write_text(yaml.safe_dump(raw), encoding="utf-8")
    out = tmp_path / "out"
    res = CliRunner().invoke(app, ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock", "--config", str(cfg),
                                   "--sarif-dir", str(ROOT / "fixtures" / "vuln-sample-sarif"),
                                   "--mock-fixtures", str(ROOT / "fixtures" / "mock-responses"),
                                   "--out", str(out), "--progress-file", str(out / "progress.json")],
                             env={"MARA_HOME": str(ROOT)})
    assert res.exit_code == 0, res.output
    assert {p.name for p in out.iterdir() if p.is_file()} == {*REVIEW_ARTIFACTS, PUBLICATION_FILE}


def test_a_new_report_publication_replaces_optional_files_from_the_previous_review(tmp_path):
    from mara.report.publication import read_publication

    config = tmp_path / "config.yaml"
    out = tmp_path / "out"
    raw = yaml.safe_load((ROOT / "config" / "mara.mock.yaml").read_text(encoding="utf-8"))
    args = ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock", "--config", str(config),
            "--sarif-dir", str(ROOT / "fixtures" / "vuln-sample-sarif"), "--out", str(out)]
    config.write_text(yaml.safe_dump(raw), encoding="utf-8")
    first = CliRunner().invoke(app, [*args, "--publication-id", "1" * 32])
    assert first.exit_code == 0, first.output
    before = read_publication(out)
    assert before is not None and before.id == "1" * 32
    assert before.queue == (out / "human_queue.json").read_bytes() and (out / "context.json").is_file()
    (out / "keep.txt").write_text("operator's file", encoding="utf-8")
    raw["roles"]["context"] = ""
    raw.setdefault("human_queue", {})["enabled"] = False
    config.write_text(yaml.safe_dump(raw), encoding="utf-8")
    second = CliRunner().invoke(app, args)
    assert second.exit_code == 0, second.output
    after = read_publication(out)
    assert after is not None and after.id != before.id and after.queue is None
    assert sorted(p.name for p in out.iterdir() if p.is_file()) == [
        "keep.txt", "pipeline.log", "report-publication.json", "report.json", "report.md", "report.sarif"
    ]
    (out / "report.json").write_text("{}", encoding="utf-8")
    assert read_publication(out) is None


def test_a_queue_write_failure_leaves_the_previous_report_publication(tmp_path, monkeypatch):
    from mara.report import human_queue_out
    from mara.report.publication import read_publication

    out = tmp_path / "out"
    args = ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock",
            "--sarif-dir", str(ROOT / "fixtures" / "vuln-sample-sarif"), "--out", str(out)]
    env = {"MARA_HOME": str(ROOT)}
    first = CliRunner().invoke(app, args, env=env)
    assert first.exit_code == 0, first.output
    before = read_publication(out)
    assert before is not None and before.queue is not None

    def write_partial_queue(report, staging):
        (staging / "human_queue.md").write_text("half the queue", encoding="utf-8")
        raise OSError("cannot write the queue")

    monkeypatch.setattr(human_queue_out, "write_human_queue", write_partial_queue)
    second = CliRunner().invoke(app, args, env=env)
    assert isinstance(second.exception, OSError)
    assert read_publication(out) == before


def squashed(output: str) -> str:
    """CLI output without ANSI codes, rich's box characters or any whitespace: a path rich folded reads whole again."""
    return "".join(re.sub(r"[│╭╮╰╯─]", "", cli_output.plain(output)).split())


def test_provider_mock_without_the_workspaces_mock_config_is_config_not_found_with_no_fallback_to_mara_yaml(tmp_path):
    workspace = tmp_path / "workspace"
    (workspace / "config").mkdir(parents=True)
    shutil.copy(ROOT / "config" / "mara.yaml", workspace / "config" / "mara.yaml")
    res = CliRunner().invoke(app, ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", "mock", "--out", str(tmp_path / "out")],
                             env={"MARA_HOME": str(workspace)})
    said = squashed(res.output)
    assert res.exit_code == 2, res.output
    assert "Invalidvaluefor--config:configfilenotfound:" in said, res.output
    assert "".join(str(workspace / "config" / "mara.mock.yaml").split()) in said, res.output
    assert "Invalidvaluefor--provider" not in said, res.output


def duplicate_model_names(tmp_path: Path) -> Path:
    """The mock config with its first model listed twice: a structure error (model names must be unique)."""
    raw = yaml.safe_load((ROOT / "config" / "mara.mock.yaml").read_text(encoding="utf-8"))
    raw["models"].append(dict(raw["models"][0]))
    cfg = tmp_path / "duplicate-names.yaml"
    cfg.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return cfg


@pytest.mark.parametrize(("config", "provider_mode", "reason"), [
    (lambda tmp_path: ROOT / "config" / "examples" / "violating.yaml", "live", "configurationviolatespolicy:"),
    (duplicate_model_names, "mock", "modelnamesmustbeunique"),
], ids=["policy", "structure"])
def test_a_config_that_fails_validation_is_a_usage_error_on_config_with_a_failed_progress_record(tmp_path, config, provider_mode, reason):
    out = tmp_path / "out"
    res = CliRunner().invoke(app, ["review", str(ROOT / "fixtures" / "vuln-sample"), "--provider", provider_mode, "--config", str(config(tmp_path)),
                                   "--out", str(out), "--progress-file", str(out / "progress.json")],
                             env={"MARA_HOME": str(ROOT)})
    said = squashed(res.output)
    assert res.exit_code == 2, (res.exit_code, repr(res.exception), res.output)
    assert "Invalidvaluefor--config:" in said and reason in said, res.output
    record = progress.read(out / "progress.json")
    assert record["status"] == "failed" and record["error"] == "config_invalid", record
    assert not (out / "report.json").exists()
