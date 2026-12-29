"""The MARA workspace: where MARA's own trust anchors live, never inside the code under review.

Relative paths for MARA's own state - calib/latest.json (the Evidence record policy P8 reads), the human-queue
backlog, the ML-BOM, the PSIRT ledger, and the default tool directory .mara-tools (the pinned,
verified binaries) - resolve against the workspace root: MARA_HOME when set, the working directory
otherwise; so do the defaults of `mara review --config/--out`. A review whose workspace, tool directory,
trivy database, config file or output directory lies inside the review target is refused: run as
`cd target && mara review .` (or a CI job reviewing its own checkout), the reviewed repository would
supply the binaries the runner executes, the evidence the policies trust and the config itself.

The commands `review`, `export-summary`, `check-config` and `serve` read the environment once and hand the workspace
down, and so does each script under scripts/ that reads it, in its `main`. The tool runner, the version lock it reads,
the semgrep rules, the CSP driver, the trivy cache, the OSV database, the cosign commands of the ML-BOM, the environment
page's trivy state and a relative path (`resolve`) use the workspace or root they are given, with no default. The config
loader, the policies P7 and P8 and the readers of the ML-BOM, the human-queue backlog, the training register, a
calibration sample and the standby configs of the model-swap drill status (`drill_status`) take it with no default. A
pipeline takes the root it is given, else the environment's (`root`); it, the environment page, the path checks of an
invocation and the environment of a workbench child take from the environment only the tool directory, the trivy cache
and the OSV database (a workbench child inherits MARA_OSV_CACHE_DIR as it is); a pipeline reads them when it is built,
and its tool runner and the check against the target use that one value (`Pipeline.workspace`). A config is built
without reading any workspace; P7 and P8 read the ML-BOM, its bundle and the Evidence record of the one `load_config` is
given. The checks of scripts/governance_check.py may be left without a workspace and then read the environment's; so do
the trusted CA bundle of a model endpoint and the freshness bound of the trivy database, which read the root of the
environment's workspace (`root`). So does `mara.mlbom.verify_signature`, which is given a root but takes its tool
directory from the environment's workspace (`Workspace.from_env()`).

In src/mara, a parameter that holds the root is named `root`, `resolve`'s `base` apart, and one that holds a `Workspace`
is named `workspace` (the maintenance scripts and some tests still name a root `workspace`).
scripts/code_scanning_prep.py's `--workspace` option and its `workspace` parameters name the checkout of the repository
being scanned, which the locations of a SARIF file are made relative to: not a MARA workspace, and the script reads
none.

GLOSSARY.md terms: MARA workspace, and the Pilot poller and the Sync record for the paths below the workspace that the
poller writes. It follows no ADR of its own. Not pure: `Workspace.from_env`, `root` and `resolve_user_path` read the
environment and resolve against the file system, and `check_outside` resolves paths against it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, init=False)
class Workspace:
    """The MARA workspace a reader is given: its relative paths resolve below `root`, never against the environment.
    The tool directory is `tools_dir`, the trivy cache `trivy_cache` and the offline OSV database `osv_cache`; when not
    given they are <root>/.mara-tools, <tool directory>/trivy-cache and <tool directory>/osv-cache. Building a workspace
    reads no environment variable."""

    root: Path
    tools_dir: Path
    trivy_cache: Path
    osv_cache: Path

    def __init__(self, root: Path, tools_dir: Path | None = None, trivy_cache: Path | None = None,
                 osv_cache: Path | None = None) -> None:
        tools = tools_dir if tools_dir is not None else root / ".mara-tools"
        object.__setattr__(self, "root", root)
        object.__setattr__(self, "tools_dir", tools)
        object.__setattr__(self, "trivy_cache", trivy_cache if trivy_cache is not None else tools / "trivy-cache")
        object.__setattr__(self, "osv_cache", osv_cache if osv_cache is not None else tools / "osv-cache")

    @classmethod
    def from_env(cls, root: Path | None = None) -> Workspace:
        """The workspace the environment names: `root` when given, else MARA_HOME or the working directory; the tool
        directory MARA_TOOLS_DIR, the trivy cache MARA_TRIVY_CACHE_DIR and the OSV database MARA_OSV_CACHE_DIR (a
        relative one of each below the root), each derived from the root when its variable is not set. It reads these
        four variables; no reader of the tool directory, the trivy cache or the OSV database reads them any other
        way."""
        base = Path(root).resolve() if root is not None else Path(os.environ.get("MARA_HOME") or ".").resolve()
        tools = (base / (os.environ.get("MARA_TOOLS_DIR") or ".mara-tools")).resolve()
        cache, osv = os.environ.get("MARA_TRIVY_CACHE_DIR"), os.environ.get("MARA_OSV_CACHE_DIR")
        return cls(base, tools, (base / cache).resolve() if cache else None, (base / osv).resolve() if osv else None)


# what the Pilot poller (scripts/pilot_poller.py) writes below the workspace that others read: its reviews, each in
# <pull request>/<head>/, read by scripts/governance_weekly.py, and its Sync record, read by governance check G-11
PILOT_REVIEWS = Path("pilot") / "reviews"
SYNC_RECORD = Path("pilot") / "sync.json"


class WorkspaceInsideTarget(ValueError):
    """A MARA trust anchor resolves inside the repository under review."""


def root() -> Path:
    return Path(os.environ.get("MARA_HOME") or ".").resolve()


def resolve(path: str | Path, base: Path) -> Path:
    """An absolute path as given; a relative one below `base`, the root of a workspace."""
    p = Path(path)
    return p if p.is_absolute() else base / p


def resolve_user_path(path: str | Path) -> Path:
    """A path a user wrote in a config (a CA bundle): `~` is the user's home, a relative path lies below MARA_HOME (else the
    working directory: `root()`), an absolute one is as given."""
    return resolve(os.path.expanduser(path), root())


def _inside(anchor: Path, target: Path) -> bool:
    return anchor == target or target in anchor.parents


def check_outside(target: Path, extra: dict[str, Path] | None = None, *, workspace: Workspace) -> None:
    """Raise WorkspaceInsideTarget when the root, the tool directory, the trivy cache or the OSV database of `workspace`
    lies inside `target` (or is it). `extra` names further anchors to check (the CLI's config file and output
    directory)."""
    target = Path(target).resolve()
    anchors = {"the MARA workspace": workspace.root, "the tool directory": workspace.tools_dir,
               "the trivy database": workspace.trivy_cache, "the OSV database": workspace.osv_cache, **(extra or {})}
    inside = [f"{name} {path}" for name, path in anchors.items() if _inside(path.resolve(), target)]
    if inside:
        raise WorkspaceInsideTarget(
            f"refusing to review {target}: {'; '.join(inside)} lies inside the review target, so the reviewed "
            "repository would supply the tools the runner executes, the evidence the policies trust or the configuration "
            "itself, or would have the reports bundled into the next review. "
            "Run mara from the MARA workspace (`mara review path/to/target`) or set MARA_HOME (and MARA_TOOLS_DIR, "
            "MARA_TRIVY_CACHE_DIR, MARA_OSV_CACHE_DIR) outside the target, and keep --config and --out outside it."
        )
