"""The review invocation (GLOSSARY.md: Review invocation, Admitted invocation, Usage error, Provider mode): what one
call of `mara review` takes and what it leaves, for the command line, the pipeline and the workbench alike
(docs/adr/0006-local-web-workbench.md, docs/adr/0007-review-status-and-gate.md).

A config's models classify as mock, live or mixed by their providers, and a review runs only in the provider mode its
models have: a mixed config runs in neither. Once its reports are written, a review exits EXIT_PSIRT when an internal
PSIRT hand-off failed, which outranks EXIT_GATE for an enforced blocked gate, and 0 otherwise; EXIT_GATE is also a
usage error's code, so whether a review finished is its progress record's to say (GLOSSARY.md: Progress record).
A review invocation is admitted in one order, by admit, for the command line and the workbench alike: check_paths; then
its progress record starts; then load, and the target's own options, check_calibration_sample and check_base. Neither
calls those checks itself. The pipeline repeats check_base, calibration_answer_key and check_provider_mode before it
starts. check_paths reads the file system, load reads the config file and, for P7 and P8, the ML-BOM, its bundle and the
Evidence record of the MARA workspace it is given, check_base runs git, calibration_answer_key reads the answer key of a
calibration sample and admit writes the progress record; the rest is pure.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NamedTuple

from .config import INVALID_FILE_ERRORS, load_config
from .progress import Progress
from .report.publication import LOCK_DIR, PUBLICATION_FILE, REPORT_FILES
from .workspace import Workspace

if TYPE_CHECKING:
    from .config import MaraConfig


class InvocationError(ValueError):
    """A review invocation's usage error: `param` is the option (or TARGET) at fault, as the command line names it;
    `kind` is the workbench's code for it."""

    def __init__(self, message: str, *, param: str, kind: str) -> None:
        super().__init__(message)
        self.param = param
        self.kind = kind


class ProviderMode(StrEnum):
    """`mara review --provider`: any other value is a usage error on --provider, before the config is read."""

    live = "live"
    mock = "mock"


def config_provider_mode(kinds: Iterable[str]) -> Literal["mock", "live", "mixed"]:
    """mock when every provider kind is mock, live when none is, mixed otherwise."""
    kinds = set(kinds)
    return "mock" if kinds == {"mock"} else "live" if "mock" not in kinds else "mixed"


def check_provider_mode(kinds: Iterable[str], provider_mode: ProviderMode) -> None:
    """Nothing when `provider_mode` is live or mock and the provider kinds classify as it; InvocationError
    provider_mismatch on --provider otherwise."""
    if provider_mode not in tuple(ProviderMode):
        # only Pipeline.run can be given one: "mixed" would otherwise pass for a mixed config
        raise InvocationError(f"--provider {provider_mode!r}: a review's provider mode is live or mock",
                              param="--provider", kind="provider_mismatch")
    kinds = set(kinds)
    if config_provider_mode(kinds) != provider_mode:
        needs = "needs only mock models" if provider_mode == "mock" else "needs no mock model"
        raise InvocationError(f"the models' providers are {sorted(kinds)}; --provider {provider_mode} {needs}",
                              param="--provider", kind="provider_mismatch")


def default_config(provider_mode: ProviderMode, root: Path) -> Path:
    """The workspace `root`'s config for a review without --config: config/mara.mock.yaml for mock, config/mara.yaml
    otherwise, whether or not the file exists."""
    return root / "config" / ("mara.mock.yaml" if provider_mode == "mock" else "mara.yaml")


def check_paths(inv: ReviewInvocation, root: Path) -> Path:
    """The config file of `inv`, its config or else the workspace `root`'s default for its provider mode, when it, the
    output directory and the path options that are set lie outside the target and it exists; reads no config.
    InvocationError inside_target on TARGET, else config_not_found on --config."""
    from .workspace import WorkspaceInsideTarget, check_outside

    config = inv.config if inv.config is not None else default_config(inv.provider, root)
    try:
        check_outside(inv.target, {f"the config file {config}": config, f"the output directory {inv.out}": inv.out,
                                   **{f"{flag} {p}": p for flag, p in path_options(inv).items()}},
                      workspace=Workspace.from_env(root=root))
    except WorkspaceInsideTarget as e:
        raise InvocationError(str(e), param="TARGET", kind="inside_target") from e
    if inv.progress_file is not None:
        progress = inv.progress_file.resolve()
        if progress in {(inv.out / name).resolve() for name in (*REPORT_FILES, PUBLICATION_FILE)} or progress.is_relative_to(
            (inv.out / LOCK_DIR).resolve()
        ):
            raise InvocationError("the progress file overlaps a review report", param="--progress-file", kind="bad_path")
    if not config.is_file():
        raise InvocationError(f"config file not found: {config} (run from the MARA workspace, set MARA_HOME or pass --config)",
                              param="--config", kind="config_not_found")
    return config


def check_base(target: Path, base: str) -> None:
    """Require a git merge base and a clean target for an incremental review, or raise bad_base_ref on --base. Runs git."""
    from .context.repo_map import check_base_ref

    try:
        check_base_ref(target, base)
    except ValueError as e:
        raise InvocationError(str(e), param="--base", kind="bad_base_ref") from e


def check_increment_head(target: Path, head: str) -> None:
    """Require the incremental target still to be clean and on the reviewed HEAD. Runs git."""
    from .context.repo_map import check_increment_tree

    try:
        check_increment_tree(target, head=head)
    except ValueError as e:
        raise InvocationError(str(e), param="--base", kind="bad_base_ref") from e


def calibration_answer_key(target: Path, root: Path) -> list[dict]:
    """The seeded-secret labels (CWE-798) of a calibration sample, for the secret-preflight exemption.

    Only an operator flag (`mara review --calibration-sample`) asks for it, and only a directory below
    the MARA workspace's calib/samples/ with a MARA answer key qualifies: a reviewed repository cannot
    exempt its own secrets by shipping a labels.json, since its location is the operator's choice and
    the exemption is off for every ordinary review. `root` is the root of the MARA workspace.
    InvocationError bad_calibration_sample on --calibration-sample for any other target."""
    from .context.repo_map import is_calibration_answer_key

    samples = (root / "calib" / "samples").resolve()
    target = Path(target).resolve()
    if samples not in target.parents:
        raise InvocationError(f"needs a target below {samples}, got {target}", param="--calibration-sample", kind="bad_calibration_sample")
    path = target / "labels.json"
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    if not is_calibration_answer_key("labels.json", text):
        raise InvocationError(f"{path} is not a calibration answer key", param="--calibration-sample", kind="bad_calibration_sample")
    return [lab for lab in json.loads(text)["labels"] if str(lab.get("cwe", "")).upper() == "CWE-798"]


def check_calibration_sample(target: Path, root: Path) -> None:
    """Nothing when `target` is a calibration sample below `root` (calibration_answer_key); InvocationError
    bad_calibration_sample on --calibration-sample otherwise."""
    calibration_answer_key(target, root)


def load(config: Path, provider_mode: ProviderMode, workspace: Workspace) -> MaraConfig:
    """The config file `config`, validated (structure and policies, P7 and P8 against the files of `workspace`), whose models'
    providers classify as `provider_mode`. InvocationError config_invalid on --config for a file load_config refuses, else
    check_provider_mode's provider_mismatch."""
    try:
        cfg = load_config(config, workspace)
    except INVALID_FILE_ERRORS as e:  # unreadable, not YAML, or refused
        raise InvocationError(" ".join(str(e).split()), param="--config", kind="config_invalid") from e
    check_provider_mode((m.provider for m in cfg.models), provider_mode)
    return cfg


# Reports and progress the workbench offers for download. Automation reads the report publication separately.
REVIEW_ARTIFACTS = (*REPORT_FILES, "progress.json")

EXIT_GATE = 2  # a blocked gate that is enforced; also a usage error, which only the progress record tells apart
EXIT_PSIRT = 3  # an internal PSIRT hand-off that did not arrive


def exit_code(psirt_failed: bool, gate_enforced: bool) -> int:
    """The exit code of a review whose reports were all written: EXIT_PSIRT outranks EXIT_GATE, else 0."""
    return EXIT_PSIRT if psirt_failed else EXIT_GATE if gate_enforced else 0


class FinishedReview(NamedTuple):
    """What a finished review's exit code and report.json say about it beside its reports: whether its gate was
    enforced and whether its PSIRT hand-off failed, each None where nothing says."""

    gate_enforced: bool | None
    psirt_failed: bool | None


def outcome(code: int | None, gate_enforced: bool | None) -> FinishedReview:
    """What a finished review's report and exit code say. `gate_enforced` is the report's (None: a report written before
    the field, or none that records it) and `code` the review's exit code (None: it was not recorded, as when the server
    stopped before the review's exit). The gate: the report's when it records one (the exit code cannot say, since
    EXIT_PSIRT outranks EXIT_GATE), else code == EXIT_GATE, else unknown. The PSIRT hand-off failed only when the exit
    code is EXIT_PSIRT, and is unknown without one."""
    if isinstance(gate_enforced, bool):
        enforced: bool | None = gate_enforced
    else:
        enforced = None if code is None else code == EXIT_GATE
    return FinishedReview(gate_enforced=enforced, psirt_failed=None if code is None else code == EXIT_PSIRT)


@dataclass(frozen=True)
class ReviewInvocation:
    """One call of `mara review`: a field per option, named as the command names its parameters, the option's flag
    being the name with dashes (`option`); no config is the provider mode's default (check_paths)."""

    target: Path
    config: Path | None
    provider: ProviderMode
    out: Path
    sarif_dir: Path | None = None
    mock_fixtures: Path | None = None
    fail_on_gate: bool = False
    notify_psirt: bool = False
    psirt_event: Path | None = None
    psirt_resend: bool = False
    base: str | None = None
    calibration_sample: bool = False
    progress_file: Path | None = None
    publication_id: str | None = None


@dataclass(frozen=True)
class AdmittedInvocation:
    """A review invocation that passed every check, in order (admit): its config file, that config, loaded, its
    progress record, started (a no-op one without --progress-file), and the root of the workspace it was admitted against."""

    invocation: ReviewInvocation
    config_path: Path
    config: MaraConfig
    progress: Progress
    root: Path


def admit(inv: ReviewInvocation, root: Path) -> AdmittedInvocation:
    """`inv`, admitted against the MARA workspace whose root is `root`, in order: check_paths; then the progress record starts;
    then load, check_calibration_sample and check_base. InvocationError otherwise. Anything raised once the record has
    started leaves it failed, its error a usage error's kind or else the exception's name."""
    config_path = check_paths(inv, root)
    record = Progress(inv.progress_file)  # only now: a progress file inside the target is refused by check_paths
    try:
        config = load(config_path, inv.provider, Workspace(root))
        if inv.calibration_sample:
            check_calibration_sample(inv.target, root)
        if inv.base:  # an empty --base is no base
            check_base(inv.target, inv.base)
    except BaseException as e:  # whatever ends the review before it starts, the record must not read as running
        record.finish(ok=False, error=e.kind if isinstance(e, InvocationError) else type(e).__name__)
        raise
    return AdmittedInvocation(invocation=inv, config_path=config_path, config=config, progress=record, root=root)


# the options naming a file or directory other than the config and the output directory: evidence inputs, which the
# reviewed repository must not supply, and the progress file, an output that would be bundled into the next review
PATH_OPTIONS = ("sarif_dir", "mock_fixtures", "psirt_event", "progress_file")


def option(field: str) -> str:
    """The flag of ReviewInvocation's `field`: "sarif_dir" is --sarif-dir."""
    return "--" + field.replace("_", "-")


def path_options(inv: ReviewInvocation) -> dict[str, Path]:
    """The path options of `inv` that are set, each by its flag, in PATH_OPTIONS' order."""
    paths = {option(f): getattr(inv, f) for f in PATH_OPTIONS}
    return {flag: p for flag, p in paths.items() if p is not None}


def review_args(inv: ReviewInvocation) -> list[str]:
    """`mara review`'s arguments for `inv`, from "review" on: every option that is set, and none that is not."""
    args = ["review", str(inv.target), "--provider", inv.provider]
    if inv.config is not None:
        args += ["--config", str(inv.config)]
    args += ["--out", str(inv.out)]
    for flag, p in path_options(inv).items():
        args += [flag, str(p)]
    if inv.publication_id is not None:
        args += ["--publication-id", inv.publication_id]
    if inv.base is not None:
        args.append(f"--base={inv.base}")  # one argument: the ref can never be read as an option
    flags = (("--fail-on-gate", inv.fail_on_gate), ("--notify-psirt", inv.notify_psirt), ("--psirt-resend", inv.psirt_resend),
             ("--calibration-sample", inv.calibration_sample))
    args += [flag for flag, on in flags if on]
    return args
