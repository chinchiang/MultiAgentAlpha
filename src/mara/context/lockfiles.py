"""Whether a file's text is the machine-generated lockfile its name says, for the bundle's exclusion of an oversize
lockfile as scanned by L0 (`mara.context.repo_map.build_context`): a name alone let a target put anything over the size
limit in a file called `yarn.lock`, which no model was then shown while the review's coverage stayed complete (a file
that fails here is omitted instead, which leaves the **Review status** incomplete). It follows no ADR.

A format with a parser is parsed whole and holds the part every lockfile of it has: JSON (`package-lock.json`,
`composer.lock`), TOML (`Cargo.lock`, `poetry.lock`, `uv.lock`) and YAML (`pnpm-lock.yaml`, its every document, and
`yarn.lock` from yarn 2 on). json and tomllib raise RecursionError past their nesting limit. YAML is not loaded: its
loader, built on libyaml, crashes the process on deep nesting, and what it builds from a scalar or a merge key can
raise or take time out of all proportion to the text, so only the parser's events are read, without an anchor or an
alias, and nested at most MAX_DEPTH deep. The
formats with no parser are held to a grammar of the lines at the margin, each opening a block or a section, and the
indented lines are not read: `go.sum`, all of whose lines are at the margin, `Gemfile.lock` and the `yarn.lock` of
yarn 1. What this does not tell is a lockfile that holds an odd value, in an indented line of those two above all: run
as code, it takes a loader that some other file holds, and that file goes to the models.

Pure.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable

import yaml

MAX_DEPTH = 256
_GO_SUM_LINE = re.compile(r"\S+ v\S+ h1:[A-Za-z0-9+/]+=*")
_GEMFILE_SECTION = re.compile(r"[A-Z][A-Z ]*[A-Z]")
_YARN_V1_MARK = "# yarn lockfile v1"
# what json and tomllib raise on text that is not theirs: ValueError (their decode errors, and a number past int's 4300
# digits), and RecursionError past their nesting limit
_PARSE_ERRORS = (ValueError, RecursionError)


def _json_object(text: str) -> dict | None:
    try:
        doc = json.loads(text)
    except _PARSE_ERRORS:
        return None
    return doc if isinstance(doc, dict) else None


def _yaml_tops(text: str, wanted: frozenset[str]) -> list[dict[str, yaml.Event]] | None:
    """Of each YAML document of `text`, those of its top-level keys that are in `wanted`, each with the first event of
    its value (a ScalarEvent, or the start of a collection; of a key given twice, the later value's): no other event is
    kept. None when the text holds no document, a document is not a mapping, a top-level key is not a scalar, any node
    has an anchor or is an alias, collections nest deeper than MAX_DEPTH, or the text does not parse. Only the parser's
    events are read: no object is built, so neither a scalar (a sexagesimal number) nor a merge key costs more than its
    text."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    docs: list[dict[str, yaml.Event]] = []
    top: dict[str, yaml.Event] = {}
    key: str | None = None
    depth = 0
    try:
        for event in yaml.parse(text, Loader=loader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
                return None
            if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent, yaml.ScalarEvent)):
                if depth == 0 and not isinstance(event, yaml.MappingStartEvent):
                    return None
                if depth == 1:
                    if key is None:
                        if not isinstance(event, yaml.ScalarEvent):
                            return None
                        key = event.value
                    else:
                        if key in wanted:
                            top[key] = event
                        key = None
            if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
                depth += 1
                if depth > MAX_DEPTH:
                    return None
                if depth == 1:
                    top, key = {}, None
            elif isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
                depth -= 1
                if depth == 0:
                    docs.append(top)
    except yaml.YAMLError:
        return None
    return docs or None


def _toml_lock(text: str) -> bool:
    try:
        doc = tomllib.loads(text)
    except _PARSE_ERRORS:
        return False
    packages = doc.get("package")
    return (isinstance(packages, list) and bool(packages)
            and all(isinstance(p, dict) and isinstance(p.get("name"), str) for p in packages))


def _a_version(event: yaml.Event | None) -> bool:
    """Whether `event` is a scalar a lockfile's version can be: quoted, or plain digits and dots (`9.0`), no tag."""
    return (isinstance(event, yaml.ScalarEvent) and event.tag is None
            and (event.style in ("'", '"') or re.fullmatch(r"\d+(?:\.\d+)*", event.value) is not None))


def _package_lock(text: str) -> bool:
    doc = _json_object(text)
    return doc is not None and isinstance(doc.get("lockfileVersion"), int) and not isinstance(doc["lockfileVersion"], bool)


def _composer_lock(text: str) -> bool:
    doc = _json_object(text)
    return doc is not None and isinstance(doc.get("packages"), list)


def _pnpm_lock(text: str) -> bool:
    docs = _yaml_tops(text, frozenset({"lockfileVersion"}))
    return docs is not None and all(_a_version(d.get("lockfileVersion")) for d in docs)


def _margin_grammar(text: str, opens: Callable[[str], bool]) -> bool:
    """Whether every line of `text` at the margin opens a block (`opens`), with at least one, and no indented line
    comes before the first; blank lines and, at the margin, `#` comments aside."""
    blocks = 0
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line[0].isspace():
            if not blocks:
                return False
            continue
        if not opens(line):
            return False
        blocks += 1
    return blocks > 0


def _yarn_header(line: str) -> bool:
    """Whether `line` opens a yarn 1 block: its package specs, parted by ", ", then `:`. A spec holds an `@` after its
    leading `@`s, quoted (no `"` inside) or bare (no blank, `"` or `,`)."""
    if not line.endswith(":"):
        return False
    for spec in line[:-1].split(", "):
        if len(spec) >= 2 and spec[0] == spec[-1] == '"':
            spec = spec[1:-1]
            if '"' in spec:
                return False
        elif any(c.isspace() or c in '",' for c in spec):
            return False
        if "@" not in spec.lstrip("@"):
            return False
    return True


def _yarn_lock(text: str) -> bool:
    if _YARN_V1_MARK not in (line.strip() for line in text.splitlines()):
        docs = _yaml_tops(text, frozenset({"__metadata"}))
        return docs is not None and len(docs) == 1 and isinstance(docs[0].get("__metadata"), yaml.MappingStartEvent)
    return _margin_grammar(text, _yarn_header)


def _go_sum(text: str) -> bool:
    lines = [line for line in text.splitlines() if line]
    return bool(lines) and all(_GO_SUM_LINE.fullmatch(line) for line in lines)


def _gemfile_lock(text: str) -> bool:
    return _margin_grammar(text, lambda line: _GEMFILE_SECTION.fullmatch(line) is not None)


CHECKS: dict[str, Callable[[str], bool]] = {
    "package-lock.json": _package_lock,
    "composer.lock": _composer_lock,
    "pnpm-lock.yaml": _pnpm_lock,
    "yarn.lock": _yarn_lock,
    "poetry.lock": _toml_lock,
    "uv.lock": _toml_lock,
    "Cargo.lock": _toml_lock,
    "go.sum": _go_sum,
    "Gemfile.lock": _gemfile_lock,
}


def is_lockfile(name: str, text: str) -> bool:
    """Whether `text`, a whole file's, is a lockfile of the format its base `name` says; False for any other name."""
    check = CHECKS.get(name)
    return check is not None and check(text)
