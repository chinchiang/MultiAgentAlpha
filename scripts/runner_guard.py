"""Reject production jobs outside the dedicated Linux runner layout before reading release credentials."""
from __future__ import annotations

import os
import sys
from itertools import combinations
from pathlib import Path

HOME = Path("/opt/mara")
POLICY = Path("/etc/mara")
LEDGER = Path("/var/lib/mara/release-ledger")
PLATFORM = Path("/usr/local/libexec/mara-platform")


def separate(paths: list[Path]) -> None:
    for path in paths:
        if not path.is_dir() or path.resolve(strict=True) != path:
            raise ValueError("missing or redirected production directory")
    for left, right in combinations(paths, 2):
        if left.is_relative_to(right) or right.is_relative_to(left) or left.samefile(right):
            raise ValueError("overlapping production directories")


def validate() -> None:
    repo = "chinchiang/MultiAgentAlpha"
    context = {"GITHUB_REPOSITORY_ID": "1360944092", "GITHUB_REPOSITORY": repo,
               "GITHUB_WORKFLOW_REF": f"{repo}/.github/workflows/production.yml@refs/heads/main",
               "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
               "RUNNER_ENVIRONMENT": "self-hosted", "RUNNER_OS": "Linux", "MARA_HOME": str(HOME),
               "MARA_APPROVAL_REGISTRY": str(POLICY / "approvals.toml")}
    if any(os.getenv(k) != v for k, v in context.items()):
        raise ValueError("untrusted production context")
    if sys.platform != "linux" or os.geteuid() == 0 or Path.cwd() != HOME:
        raise ValueError("dedicated unprivileged runner required")
    if any(key.startswith(("MARA_", "GIT_", "PYTHON", "LD_")) and key not in context for key in os.environ):
        raise ValueError("unexpected runner override")
    target, temp = Path(os.environ["GITHUB_WORKSPACE"]), Path(os.environ["RUNNER_TEMP"])
    separate([HOME, POLICY, LEDGER, target, temp, PLATFORM.parent])
    if LEDGER.stat().st_mode & 0o077 or LEDGER.stat().st_uid != os.geteuid() or not os.access(LEDGER, os.W_OK):
        raise ValueError("private writable ledger required")
    if os.path.lexists(temp / "review"):
        raise ValueError("reused review directory")
    for path in (HOME, POLICY, PLATFORM.parent, PLATFORM, HOME / "promote", HOME / "python", HOME / "scripts"):
        if path.is_symlink() or path.stat().st_uid != 0 or os.access(path, os.W_OK):
            raise ValueError(f"untrusted runner path: {path}")
    for path in (HOME, POLICY):
        if not os.statvfs(path).f_flag & os.ST_RDONLY:
            raise ValueError(f"read-only mount required: {path}")


if __name__ == "__main__":
    validate()
