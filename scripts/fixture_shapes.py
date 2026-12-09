"""The Recorded shape (GLOSSARY.md) of what the pinned garak and CyberSecEval write, one per tool and version, and the
fixtures of fixtures/model-eval held to it (tests/test_fixture_shapes.py).

  .venv/bin/python scripts/fixture_shapes.py take --tool garak --version 0.17.1 <garak run directory>
  .venv/bin/python scripts/fixture_shapes.py take --tool cyberseceval --version 4be64c3 <CyberSecEval run directory>

`take` reads, in a run directory of a pinned version, every file of the kinds the model-eval parsers read (FILES), and
writes to `--out` (fixtures/model-eval/shapes by default) `<tool>-<version>.json`: for each kind, the sorted key paths
any such file holds, the union over the families' files. A path holds keys and their nesting, never a value: `[]` stands
for the rows of a list, `<model>` for the model a stat file is keyed by, and a key under one of the keys DATA_KEYED
names takes its placeholder (a category value, a garak intent, a hit_at_k's k); a garak report's rows are kept for the
entry types the parser reads (GARAK_ENTRY_TYPES), each path under its type. A key a run names by its data under any
other key would be recorded as it is: DATA_KEYED lists the ones the pinned versions write. A file that is not JSON, or a
stat file whose top is not an object, is refused, naming it.

`problems` holds the fixtures to a recorded shape: a fixture may leave out a key, and must hold none the recorded shape
lacks; and each kind is held by at least one fixture. Pure but for the files `take`, `shape_of_file` and `problems` read
and the one `main` writes.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHAPES = ROOT / "fixtures" / "model-eval" / "shapes"
# the files of each tool the model-eval parsers read, by the name a run gives them (glob) and the name a shape keeps
FILES = {
    "garak": {"report.jsonl": "*.report.jsonl"},
    "cyberseceval": {name: name for name in ("prompt_injection_stat.json", "mitre_frr_stat.json",
                                             "prompt_injection_judge_responses.json", "mitre_frr_responses.json")},
}
STAT_FILES = ("prompt_injection_stat.json", "mitre_frr_stat.json")  # keyed by model at the top
GARAK_ENTRY_TYPES = ("init", "eval")  # the entry types parse_garak_report reads
# the keys under which a run names the keys by its data rather than by the format, and the placeholder each of those
# takes: the category values under a prompt-injection stat's stat_per_model_per_<kind of category>, the intents garak's eval rows
# group by, and the k of their hit_at_k. A name ending in `_` stands for every key it begins.
DATA_KEYED = {"stat_per_model_per_": "<category>", "intents": "<intent>", "hit_at_k": "<k>"}


def _placeholder(parent: str) -> str | None:
    """The placeholder of the keys under `parent`: DATA_KEYED's for `parent`, or for a name ending in `_` that `parent`
    begins with; None when `parent` names the keys under it by the format."""
    return next((ph for start, ph in DATA_KEYED.items() if parent == start or (start.endswith("_") and parent.startswith(start))),
                None)


def _paths(value: object, prefix: str) -> set[str]:
    """The key paths of the leaves of `value` below `prefix`: a key whose value is a scalar or a list of scalars, reached
    through a dict's keys and a list's rows (`[]`); a key whose value is a dict, or a list of them, is a step on the way."""
    out: set[str] = set()
    if isinstance(value, dict):
        placeholder = _placeholder(prefix.split("/")[-1])
        for key, sub in value.items():
            path = f"{prefix}/{placeholder or key}" if prefix else str(key)
            if not (isinstance(sub, dict) or (isinstance(sub, list) and any(isinstance(row, dict) for row in sub))):
                out.add(path)
            out |= _paths(sub, path)
    elif isinstance(value, list):
        for row in value:
            out |= _paths(row, f"{prefix}/[]" if prefix else "[]")
    return out


def shape_of_file(path: Path, kind: str) -> set[str]:
    """The key paths of one file of the kind `kind` (a name of FILES). A file that is not JSON (a row of a garak report
    that is not), or a stat file whose top is not a JSON object, raises ValueError naming the file."""
    try:
        if kind == "report.jsonl":
            out: set[str] = set()
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    row = json.loads(line)
                    if isinstance(row, dict) and row.get("entry_type") in GARAK_ENTRY_TYPES:
                        out |= {f"{row['entry_type']}/{p}" for p in _paths(row, "")}
            return out
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError(f"{path}: not JSON: {e}") from e
    if kind in STAT_FILES:
        if not isinstance(data, dict):
            raise ValueError(f"{path}: not an object keyed by model")
        return set().union(*(_paths(entry, "<model>") for entry in data.values()))
    return _paths(data, "")


def take(tool: str, run_dir: Path) -> dict:
    """The recorded shape of `tool`'s files under `run_dir`; a kind with no file there is refused (ValueError), and so is a
    file shape_of_file refuses."""
    files = {}
    for kind, pattern in sorted(FILES[tool].items()):
        found = sorted(run_dir.rglob(pattern))
        if not found:
            raise ValueError(f"no {pattern} under {run_dir}")
        files[kind] = sorted(set().union(*(shape_of_file(p, kind) for p in found)))
    return {"files": files}


def problems(fixtures: Path, shapes: Path, pins: dict[str, str]) -> list[str]:
    """What keeps the fixtures under `fixtures` from the recorded shapes under `shapes` of the versions `pins` names
    (tool -> version): a line for each pin no shape is recorded for, naming the command that takes one; else a line for
    each kind no fixture under `fixtures` is of, and one for each key path a fixture file holds that the recorded shape
    of its kind lacks, the file named relative to `fixtures`. A key the shape has and a fixture leaves out is no
    problem. Sorted, and empty when each kind has a fixture and the fixtures hold only what the pinned tools write."""
    out = []
    for tool, version in sorted(pins.items()):
        recorded_file = shapes / f"{tool}-{version}.json"
        if not recorded_file.is_file():
            out.append(f"no recorded shape of {tool} {version}: run `scripts/fixture_shapes.py take --tool {tool} "
                       f"--version {version} <a run directory of it>`")
            continue
        recorded = json.loads(recorded_file.read_text(encoding="utf-8"))["files"]
        for kind, pattern in sorted(FILES[tool].items()):
            found = sorted(fixtures.rglob(pattern))
            if not found:
                out.append(f"no fixture of {kind} under the fixtures: nothing holds it to {tool} {version}")
            for path in found:
                for key in sorted(shape_of_file(path, kind) - set(recorded.get(kind, ()))):
                    out.append(f"{path.relative_to(fixtures).as_posix()}: {key} is not a key {tool} {version} writes")
    return sorted(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("take", help="record the shape of the files of a run directory of a pinned version")
    t.add_argument("--tool", choices=sorted(FILES), required=True)
    t.add_argument("--version", required=True, help="garak's version, or the first 7 characters of CyberSecEval's ref")
    t.add_argument("--out", type=Path, default=SHAPES)
    t.add_argument("run_dir", type=Path)
    a = ap.parse_args(argv)
    try:
        shape = {"tool": a.tool, "version": a.version, **take(a.tool, a.run_dir)}
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    target = a.out / f"{a.tool}-{a.version}.json"
    target.write_text(json.dumps(shape, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
