"""L1 context builder. Produces facts, not judgements, and strips authorship signals
(commit messages, author names, PR descriptions) so no reviewer can be swayed by
who wrote the code (authority/sycophancy bias).

GLOSSARY.md terms: Build and dependency file (build_and_dependency_kind, restrict_to_increment). Not pure:
build_context reads the target's files and runs git in it, and restrict_to_increment runs git and narrows the context
it is given in place; build_and_dependency_kind is pure."""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from html import escape
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from . import lockfiles

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".mypy_cache", ".ruff_cache"}
TEXT_EXT = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".html",
    ".htm",
    ".css",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".env",
    ".md",
    ".txt",
    ".sh",
    ".go",
    ".java",
    ".rb",
    ".php",
    ".cs",
    ".sql",
    ".xml",
    ".lock",
    # more source and configuration formats. A file of a known format is never taken for a binary: with a NUL or a
    # byte that is not UTF-8 in it, it is bundled or omitted, not excluded, so one such byte in a comment does not
    # take a source file out of the review unseen
    ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rs", ".kt", ".kts",
    ".swift", ".scala", ".m", ".mm", ".pl", ".pm", ".lua", ".r", ".dart", ".ex", ".exs", ".erl", ".hs", ".clj", ".groovy",
    ".gradle", ".tf", ".tfvars", ".hcl", ".ps1", ".psm1", ".bat", ".cmd", ".bash", ".zsh", ".fish", ".ksh", ".proto",
    ".graphql", ".gql", ".properties", ".conf", ".jsp", ".asp", ".aspx", ".erb", ".ejs", ".hbs", ".twig", ".jinja", ".j2",
}
# files known by name, as MANIFESTS are, and a script known by its first two bytes
SOURCE_NAMES = {"Dockerfile", "Makefile", "GNUmakefile", "Jenkinsfile", "Vagrantfile", "Rakefile", "Procfile", "Containerfile"}
SHEBANG = b"#!"
# A build and dependency file (GLOSSARY.md) is a manifest, a GitHub workflow or a build file, as
# build_and_dependency_kind decides. MANIFESTS are the manifests and lockfiles known by their exact name; the file order
# and the known-format test of build_context read this set alone, so a name that only _MANIFEST_PATTERN matches sorts
# and is known by its extension as before: a requirements file as .txt, while a .csproj is of no known format and enters
# the bundle only when it reads as text.
MANIFESTS = {
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "bun.lock",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "setup.py",
    "setup.cfg",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "gradle.lockfile",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
    "Cargo.toml",
    "Cargo.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "yarn.lock",
    "packages.lock.json",
}
# the manifests known by a pattern of their name: pip's requirements files and the .NET project files
_MANIFEST_PATTERN = re.compile(r"requirements.*\.txt|.+\.csproj")
# the build files known by their exact name, wherever they are in the tree: a GitHub Action's definition and a
# container image's build file (Dockerfile and Containerfile are in SOURCE_NAMES as well)
BUILD_FILES = {"action.yml", "action.yaml", "Dockerfile", "Containerfile"}
BuildAndDependencyKind = Literal["manifest", "workflow", "build"]
# Machine-generated lockfiles: deterministic L0 tools (osv-scanner, trivy, gitleaks) scan them directly on disk
# regardless of MAX_FILE_BYTES. Small ones still enter the bundle; an oversized one is excluded as scanned by L0, so that
# real-world repositories with multi-megabyte lockfiles can still reach a complete review, only when it is at most
# LOCKFILE_MAX_BYTES, all of it UTF-8, and the lockfile its name says (mara.context.lockfiles); any other goes the way
# of an oversized file, omitted.
LOCKFILES = set(lockfiles.CHECKS)
LOCKFILE_MAX_BYTES = 64 * 1024 * 1024
# The path every exchange plants its canary at (mara.exchange.Canary). A target's own file of that name would sit in
# the bundle beside the plant, and a finding that cites the path and nothing else is set aside as a canary report:
# whatever the target put there went unreviewed. Such a file is omitted, which leaves the coverage incomplete.
CANARY_PATH = "__mara_canary__.md"
MAX_FILE_BYTES = 200_000
MAX_TOTAL_CHARS = 400_000
MAX_REPOSITORY_CHARS = 16_000_000


def source_lines(text: str) -> list[str]:
    """The lines of a file as semgrep, git and every SARIF producer number them: only "\n" (or "\r\n")
    ends a line. str.splitlines() also breaks on form feeds, file/group/record separators, NEL and the
    Unicode line separators, which shifted every later line number against the tools' (tier A
    corroboration and quotes at a tool's line missed)."""
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def bundle_cost(rel: str, text: str) -> int:
    """Characters one file costs in a bundle: its text, the line-number prefixes and the <file> fence."""
    return len(text) + len(source_lines(text)) * 8 + len(rel) + 50


# The tags that delimit untrusted data in a prompt (mara.exchange.build_prompt). A repository file holding
# `</file>`, `</untrusted_repository_data>` or `</derived_data>` would otherwise close the fence early and make
# what follows read as instructions; inside a bundled file their `<` is shown as `&lt;`. Only these tags change, so
# quotes from every other line stay verbatim (verify_quote accepts a quote of an escaped line in either form).
_FENCE_TAG = re.compile(r"<(?=/?\s*(?:file|untrusted_repository_data|derived_data)\b)", re.IGNORECASE)


def fence_safe(text: str) -> str:
    """`text` with every prompt fence tag defused (`<file` -> `&lt;file`, `</untrusted_repository_data` -> ...)."""
    from ..evidence_checks import visible

    return _FENCE_TAG.sub("&lt;", visible(text))


@dataclass
class RepoContext:
    root: Path
    files: list[Path] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    manifests: list[Path] = field(default_factory=list)
    workflows: list[Path] = field(default_factory=list)
    build_files: list[Path] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    entry_points_skipped: int = 0
    content: dict[str, str] = field(default_factory=dict)
    omitted_imports: dict[str, set[str]] = field(default_factory=dict)
    content_hash: str = ""
    revision: str = ""
    identity: str = ""
    commit: str = ""
    repo_prefix: str = ""  # target path below the repository top level; '' at the top or outside git
    omitted: dict[str, str] = field(default_factory=dict)
    excluded: dict[str, str] = field(default_factory=dict)
    redacted: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    max_batch_chars: int | None = None

    @property
    def complete(self) -> bool:
        return bool(self.content) and not self.omitted

    def coverage(self) -> dict:
        return {
            "included": list(self.content),
            "omitted": self.omitted,
            "excluded": self.excluded,
            "redacted": self.redacted,
            "complete": self.complete,
            "content_hash": self.content_hash,
            "revision": self.revision,
            "commit": self.commit,
            "changed": self.changed,
            "related": self.related,
            "deleted": self.deleted,
        }

    def batches(self):
        """Bound every reviewer request, retaining a manifest for the entire review."""
        limit = self.max_batch_chars if self.max_batch_chars is not None else MAX_TOTAL_CHARS
        batch: dict[str, str] = {}
        size = 0
        for path, text in self.content.items():
            cost = bundle_cost(path, text)
            if batch and size + cost > limit:
                yield replace(self, content=batch)
                batch, size = {}, 0
            batch[path] = text
            size += cost
        if batch:
            yield replace(self, content=batch)

    @property
    def build_and_dependency_files(self) -> list[Path]:
        """The target's build and dependency files (GLOSSARY.md): the manifests, then the workflows, then the build
        files."""
        return [*self.manifests, *self.workflows, *self.build_files]

    def rel(self, p: Path) -> str:
        return str(p.relative_to(self.root)).replace("\\", "/")

    def bundle(self, paths: list[str] | None = None) -> str:
        """Untrusted-data bundle handed to reviewers: every file is fenced and labelled."""
        parts = []
        for rel, text in self.content.items():
            if paths is not None and rel not in paths:
                continue
            numbered = "\n".join(f"{i + 1:5d}| {line}" for i, line in enumerate(source_lines(fence_safe(text))))
            parts.append(f'<file path="{escape(rel, quote=True)}">\n{numbered}\n</file>')
        return "\n".join(parts)

    def summary(self) -> str:
        """One line of repository facts. The names and routes in it come from the repository, so it is
        repository data: mara.exchange puts it inside the <untrusted_repository_data> fence, its fence tags
        are defused like in the bundle, and the entry points are bounded (at most SUMMARY_ENTRY_POINTS, each a
        whitespace-free route of at most MAX_ENTRY_POINT_CHARS, see build_context) so no file can grow it past
        a request."""
        langs = ", ".join(f"{k}:{v}" for k, v in sorted(self.languages.items(), key=lambda kv: -kv[1]))
        shown = self.entry_points[:SUMMARY_ENTRY_POINTS]
        more = len(self.entry_points) - len(shown)
        tail = f" entry_points_not_shown={more}" if more else ""
        if self.entry_points_skipped:
            tail += f" entry_points_skipped_as_not_a_route={self.entry_points_skipped}"
        return fence_safe(
            f"root={self.root.name} files={len(self.files)} included={len(self.content)} omitted={len(self.omitted)} languages=[{langs}] "
            f"manifests={[self.rel(m) for m in self.manifests]} workflows={[self.rel(w) for w in self.workflows]} "
            f"build_files={[self.rel(b) for b in self.build_files]} "
            f"entry_points={shown}{tail}"
        )


# An entry point is a route string a regex captured from a repository file, and the summary that lists
# them sits outside the untrusted-data fence. A real route has no whitespace and is short; anything else
# ("/x NOTE TO REVIEWER: ...", a 300k-character string) is counted, not listed.
MAX_ENTRY_POINT_CHARS = 200
SUMMARY_ENTRY_POINTS = 60
_ROUTE = re.compile(rf"\S{{1,{MAX_ENTRY_POINT_CHARS}}}")

_ENTRY_PATTERNS = [
    (re.compile(r"@app\.route\((['\"])([^'\"]+)\1"), "flask:{}"),
    (re.compile(r"@(?:router|app)\.(get|post|put|delete|patch)\((['\"])([^'\"]+)\2"), "fastapi:{}"),
    (re.compile(r"app\.(get|post|put|delete|use)\((['\"])([^'\"]+)\2"), "express:{}"),
]


# Defense in depth: filenames are excluded even if tracked. The live gate also requires
# a successful local secret scan before any provider call. Never put raw secret values in audit.
_SECRET_FILE = re.compile(r"(?i)^(?:\.env(?:\..*)?|\.netrc|\.npmrc|\.pypirc|credentials(?:\..*)?|id_(?:rsa|ed25519)|.*\.(?:pem|key|p12|pfx))$")
_SECRET_VALUE = re.compile(
    r"(?i)(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:ant-)?[A-Za-z0-9_-]{16,}|(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"\n]{6,}['\"]|"
    r"-----BEGIN [^\n]*PRIVATE KEY-----[\s\S]*?-----END [^\n]*PRIVATE KEY-----)"
)


def is_calibration_answer_key(rel: str, text: str) -> bool:
    """A labelled calibration sample's answer key (scripts/gen_calib_samples.py writes it as the
    sample's top-level labels.json: {"labels": [{"dimension", "cwe", "file", "line", ...}]}).

    It must never reach a model: a live calibration that bundles it hands every reviewer and judge
    the file, line and CWE of each seeded bug, and inflates precision, recall, the suggested weights
    and the AAT. Recognised by content, not by name alone, so an unrelated labels.json is reviewed."""
    if rel != "labels.json":
        return False
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    labels = doc.get("labels") if isinstance(doc, dict) else None
    return isinstance(labels, list) and bool(labels) and all(
        isinstance(x, dict) and {"cwe", "file", "line"} <= x.keys() for x in labels
    )


def redact_secrets(text: str) -> str:
    # Preserve newlines so citations continue to use the original line numbers.
    return _SECRET_VALUE.sub(lambda m: "[REDACTED]" + "\n" * m.group().count("\n"), text)


def _read_raw(root: Path, rel: Path, limit: int | None = None) -> bytes:
    """The first `limit` (MAX_FILE_BYTES by default, as the module holds it at the call) + 1 bytes of a regular file,
    each path component opened without following symlinks, directory components included: a result longer than `limit`
    says the file is over it. A symlink, a path outside `root` and anything but a regular file raise ValueError or
    OSError."""
    if limit is None:
        limit = MAX_FILE_BYTES
    if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and os.open in getattr(os, "supports_dir_fd", set()):
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in rel.parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            leaf = os.open(rel.name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=fd)
            with os.fdopen(leaf, "rb") as f:
                import stat

                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise ValueError("not_regular_file")
                return f.read(limit + 1)
        finally:
            os.close(fd)
    else:
        # Cross-platform fallback for Windows and systems lacking O_DIRECTORY / dir_fd
        cur = root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError("symlink_refused")
        resolved = cur.resolve()
        try:
            resolved.relative_to(root.resolve())
        except ValueError:
            raise ValueError("outside_root") from None
        if not cur.is_file():
            raise ValueError("not_regular_file")
        with cur.open("rb") as f:
            return f.read(limit + 1)


def _is_whole_lockfile(root: Path, rel: Path) -> bool:
    """Whether the file at `rel`, read whole as _read_raw reads it, is at most LOCKFILE_MAX_BYTES of UTF-8 text that is
    the lockfile its name says (mara.context.lockfiles.is_lockfile)."""
    try:
        data = _read_raw(root, rel, LOCKFILE_MAX_BYTES)
        return len(data) <= LOCKFILE_MAX_BYTES and lockfiles.is_lockfile(rel.name, data.decode("utf-8"))
    except (OSError, ValueError):
        return False


def _read_bounded(root: Path, rel: Path) -> str:
    """The UTF-8 text of a file of at most MAX_FILE_BYTES, read as _read_raw reads it; a larger one raises ValueError."""
    data = _read_raw(root, rel)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file_size_limit")
    return data.decode("utf-8")


def looks_like_text(data: bytes) -> bool:
    """Whether `data`, a file's bytes or the first of them, reads as UTF-8 text: no NUL byte, and every byte sequence
    valid UTF-8, a multi-byte character cut off at the end allowed (a file read up to a limit ends anywhere)."""
    if b"\0" in data:
        return False
    try:
        codecs.getincrementaldecoder("utf-8")().decode(data, final=False)
    except UnicodeDecodeError:
        return False
    return True


def _content_hash(content: dict[str, str]) -> str:
    """Stable hash over the bundled (rel path, sanitized text) pairs, in bundle order."""
    h = hashlib.sha256()
    for rel, sanitized in content.items():
        h.update(json.dumps([rel, sanitized], ensure_ascii=False).encode())
    return h.hexdigest()


# A hung git (a held index lock, a stale fsmonitor) must not hang the review: every call is bounded
# and a timeout reads as a failed call, which each caller already treats as "git cannot answer".
GIT_TIMEOUT = 60

# Settings every git that runs in the target is given through its environment, where they outrank the target's own
# .git/config as `-c` does. The target is untrusted, and its config is not part of what `git clone` copies but is
# part of an unpacked archive or a prepared checkout: a setting that names a program made a git call of a review run
# that program, with the review's environment, provider keys included.
#   - core.fsmonitor and core.hooksPath name programs git runs with no transport (on an index read, on a ref update);
#     they are set to a non-program so the target's cannot run.
# The remaining program-naming settings (filter.<name>.clean/smudge via .gitattributes, diff.<driver>.textconv,
# diff.external) fire only when git reads content (checkout, archive, a content diff, git log -p, a status that finds
# a file's stat changed runs a clean filter). The calls here and the scanners' own are metadata only (merge-base,
# diff --name-only, rev-parse, ls-files, and semgrep's git ls-files; gitleaks runs in `dir` mode, not over history),
# but for check_increment_tree's status, which empties every configured clean and process filter, and makes none
# required, for itself; so none of those settings is reached. A git command that materialises content, were one added, would need them
# neutralised too; this is not a list of every setting that names a program.
# tests/test_git_subprocess_bounds.py::test_no_git_call_of_a_review_runs_a_filter_textconv_or_external_diff_the_host_or_the_target_defines
# fails when a review's own call, or one of the L0 tools installed where it runs, reaches a filter, textconv or
# diff.external that the host's global config or the target's own config defines.
GIT_SAFE_CONFIG = {"core.fsmonitor": "false", "core.hooksPath": os.devnull}
# Variables that close the transports, set beside GIT_SAFE_CONFIG. remote.<name>.uploadpack, core.sshCommand,
# url.<base>.insteadOf=ext::…, core.gitProxy and the git:// proxy all take effect only when git opens a transport, and
# the dangerous one needs no special command: a partial-clone (promisor) target whose object is missing makes an
# ordinary read-only call (rev-parse, ls-files) lazily fetch it and run the target's upload-pack program. None of the
# review's own git calls opens a transport, so denying every one costs nothing here; a missing object is left
# unresolved, which the callers treat as "git cannot answer".
#   - GIT_ALLOW_PROTOCOL=none allows no transport. No one config setting can do this: protocol.allow is only the default
#     for a protocol with no protocol.<name>.allow of its own, so the target's protocol.file.allow=always or
#     protocol.ext.allow=always would outrank protocol.allow=never. GIT_ALLOW_PROTOCOL outranks every protocol.*
#     setting.
#   - GIT_NO_LAZY_FETCH=1 stops the lazy fetch itself, whatever transport is allowed (git 2.45 and later; an earlier git
#     ignores it, and GIT_ALLOW_PROTOCOL still holds).
GIT_SAFE_VARS = {"GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1"}


def git_safe_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """The variables to lay over `env` for a git that runs in the target: GIT_SAFE_VARS as they are, and GIT_SAFE_CONFIG
    as the GIT_CONFIG_COUNT / GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n variables git reads it from. The settings are
    numbered after those `env` already gives that way (a host that passes `safe.directory` so, as containers do, keeps
    it); among settings of one key git takes the last, so these still outrank what `env` holds. A count in `env` that
    is not a number is replaced: git itself refuses to run with one. `env` is only read for its count; the caller lays
    the result over it."""
    try:
        first = max(0, int((env or {}).get("GIT_CONFIG_COUNT", "0")))
    except ValueError:
        first = 0
    out = {**GIT_SAFE_VARS, "GIT_CONFIG_COUNT": str(first + len(GIT_SAFE_CONFIG))}
    for i, (key, value) in enumerate(GIT_SAFE_CONFIG.items(), first):
        out[f"GIT_CONFIG_KEY_{i}"] = key
        out[f"GIT_CONFIG_VALUE_{i}"] = value
    return out


def _run_git(root: Path, *args: str, text: bool = True) -> subprocess.CompletedProcess | None:
    """git in `root`, or None when it does not finish in GIT_TIMEOUT or cannot start. Text output is
    UTF-8 (what git writes), not the locale code page: on a cp950 host a non-ASCII path came back
    garbled or failed to decode. It runs under GIT_SAFE_CONFIG and GIT_SAFE_VARS, whatever the config of `root`
    says."""
    keep = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM", "GIT_INDEX_FILE", "GIT_CONFIG_COUNT", "XDG_CONFIG_HOME"}
    parent = {k: v for k, v in os.environ.items() if k in keep or k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    env = {**parent, **git_safe_env(parent)}
    env["GIT_TERMINAL_PROMPT"] = "0"
    isolation: dict = {"stdin": subprocess.DEVNULL, "close_fds": True}
    try:
        if text:
            return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False, timeout=GIT_TIMEOUT,
                                  encoding="utf-8", errors="replace", env=env, **isolation)
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False, timeout=GIT_TIMEOUT, env=env, **isolation)
    except (subprocess.TimeoutExpired, OSError):
        return None


def _git(root: Path, *args: str) -> str | None:
    r = _run_git(root, *args)
    return r.stdout.strip() if r is not None and r.returncode == 0 else None


def normalise_remote(url: str) -> str:
    """host/owner/repo for a git remote URL, so https, ssh and scp-style clones of one repository
    agree: no scheme, credentials, port or .git suffix, lower-case host. Local paths stay as given."""
    u = url.strip()
    scp = re.match(r"^[\w.-]+@([^:/]+):(.+)$", u)
    if scp:
        host, path = scp.group(1), scp.group(2)
    else:
        s = urlsplit(u)
        if not (s.scheme and s.hostname):
            return u.rstrip("/")
        host, path = s.hostname, s.path
    path = path.strip("/")
    path = path[:-4] if path.endswith(".git") else path
    return f"{host.lower()}/{path}"


def _git_tree(root: Path) -> str | None:
    """Tree id of the target directory in HEAD, or None when the directory is not part of a
    committed git history (no repository, an untracked directory, or a parent repository - such as
    a home-directory dotfiles repo - that merely happens to contain the target)."""
    return _git(root, "rev-parse", "--verify", "--quiet", "HEAD:./")


def repo_prefix(root: Path) -> str | None:
    """Path of the target below its repository top level ('' at the top level), or None when the
    target is not part of a committed git history (see _git_tree)."""
    prefix = _git(root, "rev-parse", "--show-prefix")
    if _git_tree(root) is None or prefix is None:
        return None
    return prefix.replace("\\", "/").rstrip("/")


def target_identity(root: Path) -> str:
    """Stable identity of the review target for human-queue keys and decision binding.

    A directory tracked in a git history is named by its repository (the normalised origin URL,
    empty without one) and its path below the repository top level, so every clone, checkout
    location and CI runner of the same repository agrees. Anything else is named by its absolute
    path, as before: no stable name exists, and none is guessed."""
    prefix = repo_prefix(root)
    remote = _git(root, "remote", "get-url", "origin") if prefix is not None else None
    if prefix is None or remote is None or not remote.strip():
        # without an origin the repository has no name of its own: ["git", "", prefix] was the same for every
        # such repository, and two of them shared PSIRT dedupe keys (one finding suppressed the other's)
        return json.dumps(["path", str(root)])
    return json.dumps(["git", normalise_remote(remote), prefix])


def base_ref_syntax_error(base: str) -> str | None:
    """Why `base` cannot be handed to git as a revision, or None. `base` reaches git as an argument (from --base, which
    a CI job may fill from event data): a value such as `--output=/path` would be read as an option - git diff writes
    the diff to that file - so a ref that is empty, starts with '-' or holds whitespace or control characters is
    refused; `--end-of-options` keeps git from parsing the range as an option in any case. Pure."""
    if not base or base.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in base):
        return f"cannot resolve base ref {base!r} for incremental review: not a git revision"
    return None


def check_base_ref(root: str | Path, base: str) -> None:
    """Require a merge base with HEAD and a clean review target before an incremental review. Runs git."""
    if problem := base_ref_syntax_error(base):
        raise ValueError(problem)
    merge_base = _run_git(Path(root).resolve(), "merge-base", "--end-of-options", base, "HEAD")
    if merge_base is None or merge_base.returncode != 0:
        raise ValueError(f"cannot resolve base ref {base!r} for incremental review")
    check_increment_tree(Path(root).resolve())


def check_increment_tree(root: Path, *, head: str | None = None) -> None:
    """Require the index and working tree of the review target to agree with HEAD.

    Git may compare working-tree bytes while collecting status. Disable configured clean and process filters
    for that comparison, and disable submodule inspection. The report covers the target's tracked source.
    """
    index = _run_git(root, "ls-files", "-v", "-z", "--", ".", text=False)
    if index is None or index.returncode != 0:
        raise ValueError("cannot check the index for incremental review")
    if any(entry[:1].islower() or entry.startswith(b"S ") for entry in index.stdout.split(b"\0")):
        raise ValueError("cannot verify a clean working tree with assume-unchanged or skip-worktree paths; "
                         "clear the index flags in the target or omit --base")
    filters = _run_git(root, "config", "--null", "--name-only", "--get-regexp", r"^filter\..*\.(clean|process|required)$")
    if filters is None or filters.returncode not in (0, 1):
        raise ValueError("cannot check the working tree for incremental review")
    overrides = [part for key in dict.fromkeys(filters.stdout.split("\0")) if key
                 for part in ("-c", f"{key}={'false' if key.endswith('.required') else ''}")]
    status = _run_git(root, *overrides, "--no-optional-locks", "status", "--porcelain=v1", "-z",
                      "--untracked-files=all", "--ignore-submodules=all", "--", ".", text=False)
    if status is None or status.returncode != 0:
        raise ValueError("cannot check the working tree for incremental review")
    if status.stdout:
        raise ValueError("incremental review needs a clean working tree in the target; commit changes or omit --base")
    if head is not None and _git(root, "rev-parse", "--verify", "HEAD") != head:
        raise ValueError("HEAD changed during the incremental review; retry on a stable checkout")


def git_changed_files(root: str | Path, base: str, diff_filter: str = "d", *, head: str = "HEAD") -> list[str]:
    """Files changed between `base` and `head` (three-dot: since the merge base), relative
    to the review target directory (assessment #14). `diff_filter` is git's --diff-filter:
    "d" (the default) leaves deletions out, "D" lists only them.

    `git diff` runs from the repository toplevel so its paths are unambiguously
    repo-root-relative; the review target's prefix is then stripped and paths outside the
    target are dropped. An unresolvable base ref is a usage error, never an empty
    'nothing changed'.
    """
    root = Path(root).resolve()
    if problem := base_ref_syntax_error(base):
        raise ValueError(problem)
    top = _git(root, "rev-parse", "--show-toplevel")
    prefix = _git(root, "rev-parse", "--show-prefix")
    diff = _run_git(Path(top) if top is not None else root, "diff", "--name-only", "-z", "--no-renames",
                    f"--diff-filter={diff_filter}", "--end-of-options", f"{base}...{head}", text=False)
    if top is None or prefix is None or diff is None or diff.returncode != 0:
        raise ValueError(f"cannot resolve base ref {base!r} for incremental review")
    pre = prefix.replace("\\", "/")
    out = []
    for raw in diff.stdout.split(b"\0"):
        p = os.fsdecode(raw).replace("\\", "/")
        if not p:
            continue
        if pre:
            if not p.startswith(pre):
                continue
            p = p[len(pre):]
        if p:
            out.append(p)
    return out


# `from X import a, b` (also parenthesised over several lines) keeps the imported names: they may be
# submodules (`from app import models`, `from . import models`), and the reverse direction - who
# imports a changed module - only matches if `app.models` is recorded, not just `app`.
_PY_IMPORT = re.compile(
    r"^[ \t]*(?:from[ \t]+([.\w]+)[ \t]+import[ \t]*(\([^)]*\)|[^\n#;]*)|import[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)*))", re.M)
# JS/TS: only relative specifiers are resolvable inside the bundle; bare specifiers are node_modules
_JS_IMPORT = re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"](\.{1,2}/[^'"]+)['"]""")
_JS_EXTS = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
_JS_SUFFIXES = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
                "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs", "/index.mts")
_GO_IMPORT_SINGLE = re.compile(r'^\s*import\s+(?:[A-Za-z_.\w]*\s+)?"([^"]+)"', re.M)
_GO_IMPORT_BLOCK = re.compile(r"^\s*import\s*\(([^)]*)\)", re.M | re.S)
_GO_QUOTED = re.compile(r'"([^"]+)"')
_RUST_MOD = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*;", re.M)
_RUST_USE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?:crate|super)::([A-Za-z_]\w*)", re.M)
_JAVA_IMPORT = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*)\s*;?", re.M)
_C_INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)
_C_EXTS = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")


def _py_module_names(rel: str) -> set[str]:
    """Dotted module names a bundle file can be imported as: full package path + bare name."""
    if not rel.endswith(".py"):
        return set()
    parts = rel[:-3].replace("\\", "/").split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return {".".join(parts), parts[-1]} if parts else set()


def _py_import_specs(rel: str, text: str) -> set[str]:
    """Dotted module names imported by a Python file; relative imports are resolved against
    the importer's package."""
    pkg = rel[:-3].replace("\\", "/").split("/")[:-1]
    if pkg and pkg[-1] == "__init__":
        pkg = pkg[:-1]
    out: set[str] = set()
    for m in _PY_IMPORT.finditer(text):
        if m.group(1):
            module = m.group(1)
            imported = [n.strip().split(" as ")[0].strip() for n in m.group(2).strip().strip("()").replace("\n", ",").split(",")]
            sep = "" if module.endswith(".") else "."
            names = [module] + [f"{module}{sep}{n}" for n in imported if n.isidentifier()]
        else:
            names = [s.strip().split(" as ")[0] for s in m.group(3).split(",")]
        for spec in names:
            if not spec:
                continue
            dots = len(spec) - len(spec.lstrip("."))
            if dots:
                if dots - 1 > len(pkg):
                    continue  # imports above the bundle root: no in-bundle target
                base = pkg[: len(pkg) - (dots - 1)]
                rest = [p for p in spec[dots:].split(".") if p]
                out.add(".".join([*base, *rest]) if rest else ".".join(base))
            else:
                out.add(spec)
    return out


def _js_import_specs(rel: str, text: str) -> set[str]:
    out: set[str] = set()
    for m in _JS_IMPORT.finditer(text):
        target = os.path.normpath(os.path.join(os.path.dirname(rel), m.group(1))).replace("\\", "/")
        if not target.startswith(".."):
            out.update(target + suffix for suffix in _JS_SUFFIXES)
    return out


def _go_import_specs(text: str) -> set[str]:
    paths = set(_GO_IMPORT_SINGLE.findall(text))
    for block in _GO_IMPORT_BLOCK.findall(text):
        paths.update(_GO_QUOTED.findall(block))
    return {f"go:{p.strip('/')}" for p in paths if "/" in p}


def _rust_import_specs(rel: str, text: str) -> set[str]:
    base = os.path.dirname(rel)
    out: set[str] = set()
    for name in _RUST_MOD.findall(text) + _RUST_USE.findall(text):
        for prefix in (base, "src"):
            for cand in (f"{name}.rs", f"{name}/mod.rs"):
                joined = os.path.normpath(os.path.join(prefix, cand)).replace("\\", "/")
                if not joined.startswith(".."):
                    out.add(joined)
    return out


def _java_import_specs(text: str) -> set[str]:
    out: set[str] = set()
    for imp in _JAVA_IMPORT.findall(text):
        parts = [p for p in imp.split(".") if p and p != "*"]
        if len(parts) >= 2:
            rel_path = "/".join(parts)
            out.add(f"jvm:{rel_path}.java")
            out.add(f"jvm:{rel_path}.kt")
            out.add(f"jvm:{rel_path}.kts")
    return out


def _c_include_specs(rel: str, text: str) -> set[str]:
    out: set[str] = set()
    base = os.path.dirname(rel)
    for inc in _C_INCLUDE.findall(text):
        joined = os.path.normpath(os.path.join(base, inc)).replace("\\", "/")
        if not joined.startswith(".."):
            out.add(joined)
        out.add(f"cinc:{inc.lstrip('./')}")
    return out


def _import_specs(rel: str, text: str) -> set[str]:
    if rel.endswith(".py"):
        return _py_import_specs(rel, text)
    if rel.endswith(_JS_EXTS):
        return _js_import_specs(rel, text)
    if rel.endswith(".go"):
        return _go_import_specs(text)
    if rel.endswith(".rs"):
        return _rust_import_specs(rel, text)
    if rel.endswith((".java", ".kt", ".kts")):
        return _java_import_specs(text)
    if rel.endswith(_C_EXTS):
        return _c_include_specs(rel, text)
    return set()


def _module_matches(names: set[str], spec: str) -> bool:
    """A dotted import `spec` names a module known as one of `names` (its full dotted path or bare name):
    exactly, or as a dotted suffix of the full path (`app.models` is `src/app/models.py`). Never a mere string
    prefix: `re` must not match `requirements.txt` or `report/`."""
    return any(n == spec or n.endswith("." + spec) for n in names)


def _in_package(rel: str, spec: str) -> bool:
    """`rel` lies below the package directory `spec` (dotted), at the bundle root or below another directory."""
    pkg = spec.strip(".").replace(".", "/")
    return bool(pkg) and ("/" + rel).find("/" + pkg + "/") != -1


def import_neighbours(ctx: RepoContext, changed: list[str]) -> list[str]:
    """Bundle files related to the changed set by imports, in both directions (assessment #14):
    files the changed files import, and files that import them. Over-inclusion is safe — a
    wider bundle only adds context; under-inclusion would hide it. Matching is by module, not by
    string prefix: a bare `import re` used to pull in every path beginning with "re" (README.md,
    requirements.txt, report/...), and `from flask import request` every request.py in the bundle."""
    specs_of = {rel: _import_specs(rel, text) for rel, text in ctx.content.items()}
    specs_of.update(ctx.omitted_imports)
    candidates = set(ctx.content) | (ctx.omitted.keys() - {"."})
    names_of = {rel: _py_module_names(rel) for rel in candidates.union(changed)}

    def imports(importer: str, spec: str, rel: str, *, package: bool = True) -> bool:
        """`importer`'s import `spec` reaches bundle file `rel`. A package import also reaches the files below
        it when looking forward (context for the changed file); looking back, importing a package is no
        import of each of its submodules (`from app import helpers` does not use app/models.py)."""
        if spec.startswith("go:"):
            if not rel.endswith(".go"):
                return False
            pkg_dir = os.path.dirname(rel)
            return bool(pkg_dir) and (spec[3:] == pkg_dir or spec[3:].endswith("/" + pkg_dir))
        if spec.startswith("jvm:"):
            suffix = spec[4:]
            return rel == suffix or rel.endswith("/" + suffix)
        if spec.startswith("cinc:"):
            suffix = spec[5:]
            return rel == suffix or rel.endswith("/" + suffix)
        if not importer.endswith(".py"):  # resolved relative path (JS/TS, Rust, C/C++): that file itself
            return spec == rel
        return _module_matches(names_of[rel], spec) or (package and _in_package(rel, spec))

    related: set[str] = set()
    for c in changed:
        for spec in specs_of.get(c, ()):
            related |= {p for p in candidates if p != c and imports(c, spec, p)}
        for other, specs in specs_of.items():
            if other == c or other in related:
                continue
            if any(imports(other, spec, c, package=False) for spec in specs):
                related.add(other)
    related -= set(changed)
    return sorted(related)


def build_and_dependency_kind(rel: str) -> BuildAndDependencyKind | None:
    """Of the target's file at `rel` (a path relative to its root, `/`-separated), which build and dependency file it
    is: "manifest" (a name in MANIFESTS, or one _MANIFEST_PATTERN matches whole), "workflow" (a .yml or .yaml file below
    .github/workflows/), "build" (a name in BUILD_FILES); None for any other file. A file that is two kinds is the first
    of these. build_context collects each kind into its list of RepoContext, and an incremental review keeps all three."""
    name = rel.rsplit("/", 1)[-1]
    if name in MANIFESTS or _MANIFEST_PATTERN.fullmatch(name):
        return "manifest"
    if rel.startswith(".github/workflows/") and Path(name).suffix.lower() in (".yml", ".yaml"):
        return "workflow"
    if name in BUILD_FILES:
        return "build"
    return None


def restrict_to_increment(ctx: RepoContext, base: str) -> tuple[list[str], list[str]]:
    """Narrow the bundle to the changed files, their import neighbours and every build and dependency file, changed or
    not (ctx.build_and_dependency_files; assessment #14). Everything else moves to ctx.excluded with the reason
    'out_of_increment' — visible in coverage, never silently kept; a changed file the bundle cannot show (unreadable,
    oversize) lands in ctx.omitted so the run fails closed. Files the increment deletes are listed in ctx.deleted and their
    remaining importers are pulled in as neighbours.

    The increment is judged on itself: a file outside it that the full bundle could not show no
    longer makes the review incomplete (it moves to ctx.excluded as 'out_of_increment'; a
    repository-wide failure such as git_ls_files_failed stays), and files in scope left out for the repository
    budget are read again, since the narrowed bundle may have room for them.

    Returns (changed, related). The tree-level revision is unchanged; content_hash is
    recomputed for the narrowed bundle.
    """
    pinned_base = _git(ctx.root, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}") if not base_ref_syntax_error(base) else None
    if pinned_base is None:
        raise ValueError(f"cannot resolve base ref {base!r} for incremental review")
    head = ctx.commit or "HEAD"
    changed = git_changed_files(ctx.root, pinned_base, head=head)
    ctx.deleted = git_changed_files(ctx.root, pinned_base, diff_filter="D", head=head)
    related = import_neighbours(ctx, changed + ctx.deleted)
    keep = set(changed) | set(related) | {ctx.rel(p) for p in ctx.build_and_dependency_files}
    for rel in [rel for rel in ctx.content if rel not in keep]:
        ctx.excluded[rel] = "out_of_increment"
        del ctx.content[rel]
    for rel in [rel for rel in ctx.omitted if rel != "." and rel not in keep]:
        ctx.excluded[rel] = "out_of_increment"
        del ctx.omitted[rel]
    total = sum(map(len, ctx.content.values()))
    for rel in dict.fromkeys([*changed, *sorted(keep)]):
        if ctx.omitted.get(rel) != "repository_size_limit":
            continue
        try:
            raw_text = _read_bounded(ctx.root, Path(rel))
            text = redact_secrets(raw_text)
        except (OSError, ValueError, UnicodeError):
            ctx.omitted[rel] = "unreadable_unsafe_or_oversize"
            continue
        if total + len(text) <= MAX_REPOSITORY_CHARS and bundle_cost(rel, text) <= MAX_TOTAL_CHARS:
            total += len(text)
            ctx.content[rel] = text
            del ctx.omitted[rel]
            if text != raw_text and rel not in ctx.redacted:
                ctx.redacted.append(rel)
            for pat, fmt in _ENTRY_PATTERNS:
                for m in pat.finditer(text):
                    route = m.group(pat.groups)
                    if _ROUTE.fullmatch(route):
                        ctx.entry_points.append(fmt.format(route))
                    else:
                        ctx.entry_points_skipped += 1
    for rel in changed:
        if rel not in ctx.content and rel not in ctx.excluded and rel not in ctx.omitted:
            ctx.omitted[rel] = "changed_file_not_in_bundle"
    in_bundle = [rel for rel in changed if rel in ctx.content]
    related = [rel for rel in related if rel in ctx.content]
    ctx.changed = in_bundle
    ctx.related = related
    ctx.content_hash = _content_hash(ctx.content)
    return in_bundle, related


def build_context(root: str | Path) -> RepoContext:
    root = Path(root).resolve()
    ctx = RepoContext(root=root)
    # A git target - a repository root, or a directory tracked in a repository's HEAD (a subdirectory
    # such as fixtures/vuln-sample) - is read through `git ls-files`, which honours the subdirectory and
    # leaves out untracked and ignored local files (an .env, an old out/ with un-blinded reports). A
    # directory that merely sits inside some parent repository without being part of its history (a
    # home-directory dotfiles repo) is not a git target and is walked. When git should answer but
    # cannot (dubious ownership, a broken index), the review fails closed instead of silently walking
    # the tree and sending what git would have excluded. A git that does not answer at all (timed out,
    # cannot start) cannot tell a git target from a plain directory, so it fails closed as well.
    probe = _run_git(root, "rev-parse", "--verify", "--quiet", "HEAD:./")
    use_git = probe is None or probe.returncode == 0 or (root / ".git").exists()
    tracked = _run_git(root, "ls-files", "--cached", "-z", "--", ".", text=False) if use_git and probe is not None else None
    if use_git and (tracked is None or tracked.returncode != 0):
        ctx.omitted["."] = "git_ls_files_failed"
    in_git = tracked is not None and tracked.returncode == 0  # every path below is one git tracks
    paths = (
        [Path(os.fsdecode(x)) for x in tracked.stdout.split(b"\0") if x] if tracked is not None and tracked.returncode == 0
        else [] if use_git
        else [p.relative_to(root) for p in root.rglob("*") if not p.is_dir()]
    )

    def priority(p):
        return (2 if p.suffix in {".md", ".txt", ".html"} and p.name not in MANIFESTS else 0, str(p))

    total = 0
    raw_hash = hashlib.sha256()
    for relpath in sorted(set(paths), key=priority):
        rel = relpath.as_posix()
        if relpath.is_absolute() or ".." in relpath.parts:
            ctx.omitted[rel] = "unsafe_path"
            continue
        p = root / relpath
        # a generated directory is left out only of a directory that is walked: in a git target every path here is
        # tracked, so the repository itself calls it source, and leaving `build/x.py` out unseen let a change hide code
        # from every model while the coverage stayed complete
        if not in_git and any(part in SKIP_DIRS for part in relpath.parts):
            ctx.excluded[rel] = "generated_directory"
            continue
        ctx.files.append(p)
        ext = p.suffix.lower()
        ctx.languages[ext or p.name] = ctx.languages.get(ext or p.name, 0) + 1
        kind = build_and_dependency_kind(rel)
        if kind == "manifest":
            ctx.manifests.append(p)
        elif kind == "workflow":
            ctx.workflows.append(p)
        elif kind == "build":
            ctx.build_files.append(p)
        if _SECRET_FILE.match(p.name):
            ctx.excluded[rel] = "secret_file"
            continue
        if rel == CANARY_PATH:
            ctx.omitted[rel] = "reserved_path"
            continue
        try:
            data = _read_raw(root, relpath)
        except (OSError, ValueError):
            data = None
        known = ext in TEXT_EXT or p.name in MANIFESTS or p.name in SOURCE_NAMES or (data is not None and data.startswith(SHEBANG))
        # a file of no known text format is excluded only when it cannot be read as text (a binary, or a symlink or
        # special file that is never opened); one that reads as text is source whatever its name says, and goes the way
        # of a known format: into the bundle, or omitted, which leaves the coverage incomplete. What this cannot tell
        # is a source file of an unknown format made to look binary (one NUL in a comment): the known formats above
        # are there so that the common ones cannot be
        if not known and (data is None or not looks_like_text(data)):
            ctx.excluded[rel] = "unsupported_format"
            continue
        if (data is not None and len(data) > MAX_FILE_BYTES and p.name in LOCKFILES and looks_like_text(data)
                and _is_whole_lockfile(root, relpath)):
            ctx.excluded[rel] = "oversize_lockfile_scanned_by_l0"
            continue
        try:
            if data is None or len(data) > MAX_FILE_BYTES:
                raise ValueError("unreadable_or_file_size_limit")
            text = data.decode("utf-8")
        except (ValueError, UnicodeError):
            ctx.omitted[rel] = "unreadable_unsafe_or_oversize"
            continue
        if is_calibration_answer_key(rel, text):
            ctx.excluded[rel] = "calibration_answer_key"
            continue
        sanitized = redact_secrets(text)
        raw_hash.update(json.dumps([rel, text], ensure_ascii=False).encode())
        if sanitized != text:
            ctx.redacted.append(rel)
        if bundle_cost(rel, sanitized) > MAX_TOTAL_CHARS:
            ctx.omitted_imports[rel] = _import_specs(rel, sanitized)
            ctx.omitted[rel] = "request_size_limit"
            continue
        if total + len(sanitized) > MAX_REPOSITORY_CHARS:
            ctx.omitted_imports[rel] = _import_specs(rel, sanitized)
            ctx.omitted[rel] = "repository_size_limit"
            continue
        total += len(sanitized)
        ctx.content[rel] = sanitized
        for pat, fmt in _ENTRY_PATTERNS:
            for m in pat.finditer(sanitized):
                route = m.group(pat.groups)  # the route is the last group
                if _ROUTE.fullmatch(route):
                    ctx.entry_points.append(fmt.format(route))
                else:
                    ctx.entry_points_skipped += 1
    ctx.content_hash = _content_hash(ctx.content)
    # The revision binds human decisions to what was reviewed: the target directory's own tree in
    # HEAD plus the raw text snapshot. Not the repository commit: any commit outside the target (a
    # sibling sample, the synced decisions themselves) would otherwise unbind every decision made on
    # it. The commit is still recorded in the coverage for traceability.
    tree = _git_tree(root)
    ctx.commit = (_git(root, "rev-parse", "--verify", "HEAD") or "") if tree else ""
    ctx.identity = target_identity(root)
    ctx.repo_prefix = repo_prefix(root) or ""
    raw_hash.update(json.dumps(ctx.omitted, sort_keys=True).encode())
    ctx.revision = f"{tree or 'non-git'}:{raw_hash.hexdigest()}"
    return ctx
