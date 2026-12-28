"""tests/mutations/: every mutation list loads and names, for each mutation, the test meant to catch it (`caught_by`),
no two lists make the same mutant (shared_mutants), a list that mutates this file focuses on a node of it
(self_focused), each list's focused covers every caught_by of it (uncovered_caught_by), and each mutant of a Python file
parses on the oldest Python its list runs on (unparsable_mutants), and no mutation is caught by a test that fails
without a trace (traceless_caught_by), so a change that makes an `old` stale, adds a mutation without its test, copies a
mutant another list holds, writes a list its own load test would catch first, gives a mutation a caught_by its list does
not focus on, writes a `new` in a newer Python's syntax, names a caught_by that fails by pytest.fail with pytrace=False,
or writes a sequence item at column 0 (flush_left_items), goes red in the commit that makes it."""

from __future__ import annotations

import ast
import json
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutate  # noqa: E402

LISTS = sorted((ROOT / "tests" / "mutations").glob("*.yaml"))
THIS = "tests/test_mutation_lists.py"
PROJECT_PYTHON = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["requires-python"]


def test_mutation_lists_are_found():
    assert LISTS, "no mutation list in tests/mutations/"


def list_problems(path: Path, root: Path) -> str:
    """What is wrong with a mutation list: what `mutate.load` refuses, then each mutation with no `caught_by`, which
    `mutate.py` leaves optional and this repository requires (none read from a file that is not YAML, or holds no
    mapping); empty when nothing is."""
    try:
        mutate.load(path, root)
        problems = []
    except ValueError as e:
        problems = [str(e)]
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError):
        data = None  # what mutate.load refused it for says why
    mutations = data.get("mutations") if isinstance(data, dict) and isinstance(data.get("mutations"), list) else None
    problems += [f"{m.get('name', m)}: no caught_by" for m in mutations or [] if isinstance(m, dict) and "caught_by" not in m]
    return "; ".join(problems)


def shared_mutants(paths: list[Path], root: Path) -> str:
    """Each mutant that two of `paths` make (`mutate.mutant`, the comparison `mutate.load` makes within one list),
    naming each list and mutation that makes it; empty when no two lists share one. A list that does not load is left to
    test_a_mutation_list_loads."""
    makers: dict[tuple[str, str], list[str]] = {}
    for path in paths:
        try:
            _, mutations, _ = mutate.load(path, root)
        except ValueError:
            continue
        for m in mutations:
            makers.setdefault(mutate.mutant(root, m), []).append(f"{path.relative_to(root).as_posix()}: {m['name']}")
    return "; ".join(f"{' and '.join(names)} make the same mutant of {file}" for (file, _), names in makers.items() if len(names) > 1)


def self_focused(paths: list[Path], root: Path) -> str:
    """Each of `paths` that mutates this file (a mutation's `file` is THIS) and focuses on all of it (a focused entry is
    THIS, not a node of it), as its path relative to `root`; empty when none does. Read as YAML, not loaded."""
    found = []
    for path in paths:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        mutations, focused = data.get("mutations") or [], data.get("focused") or []
        if any(isinstance(m, dict) and m.get("file") == THIS for m in mutations) and THIS in focused:
            found.append(path.relative_to(root).as_posix())
    return ", ".join(found)


@pytest.mark.parametrize("path", LISTS, ids=[p.stem for p in LISTS])
def test_a_mutation_list_loads(path):
    problems = list_problems(path, ROOT)
    if problems:
        pytest.fail(f"{path.relative_to(ROOT)} is not a valid mutation list: {problems}. Re-align each `old` to the code it "
                    f"mutates (`scripts/mutate.py {path.relative_to(ROOT)} --realign` moves those whose `old` moved to "
                    f"another file unchanged), or drop a mutation that no longer means anything; give a mutation with no caught_by the test "
                    f"you mean to catch it (the CAUGHT line of `scripts/mutate.py {path.relative_to(ROOT)} --focused-only` "
                    f"shows which test catches it now, to compare with)", pytrace=False)


def flush_left_items(text: str) -> list[int]:
    """The 1-based lines of a list's text that start a sequence item at column 0 (`- ` or a bare `-`). No list starts
    one there, and each list writes them two columns in (`  - name:`, `  - tests/test_x.py`): an entry appended to a
    list as another list writes them was two columns off, and the run ended on `not YAML` (#581, #582)."""
    return [n for n, line in enumerate(text.splitlines(), 1) if line.startswith("- ") or line == "-"]


def test_no_list_writes_a_sequence_item_at_column_0():
    flush = {p.name: lines for p in LISTS if (lines := flush_left_items(p.read_text(encoding="utf-8")))}
    assert flush == {}, "an item at column 0; indent it two columns, as the other lists do"


def test_an_item_at_column_0_is_named_and_one_two_columns_in_is_not():
    assert flush_left_items("focused:\n- tests/a.py\nmutations:\n  - name: a\n- name: b\n    old: '- x'\n-\n  name: c\n") == [2, 5, 7]
    assert flush_left_items("focused: [tests/a.py]\nmutations:\n  - name: a\n    old: |\n      - x\n") == []


def test_a_mutation_without_caught_by_is_named_and_one_with_it_is_not(tmp_path):
    """Every mutation of this repository's lists names the test meant to catch it; what `mutate.load` refuses is still
    said, beside it."""
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "window.py").write_text("LIMIT = 3\nWIDTH = 2\n", encoding="utf-8")
    (tmp_path / "tests" / "test_window.py").write_text("def test_limit():\n    pass\n", encoding="utf-8")
    named = {"name": "a wider window", "file": "src/window.py", "old": "LIMIT = 3", "new": "LIMIT = 4",
             "caught_by": "tests/test_window.py::test_limit"}
    unnamed = [{"name": "a narrower window", "file": "src/window.py", "old": "WIDTH = 2", "new": "WIDTH = 1"},
               {"name": "no width", "file": "src/window.py", "old": "WIDTH = 2", "new": "WIDTH = 0"}]
    path = tmp_path / "window.yaml"
    path.write_text(json.dumps({"focused": ["tests/test_window.py"], "mutations": [named, *unnamed]}), encoding="utf-8")
    assert list_problems(path, tmp_path) == "a narrower window: no caught_by; no width: no caught_by"
    path.write_text(json.dumps({"focused": ["tests/test_window.py"], "mutations": [named]}), encoding="utf-8")
    assert list_problems(path, tmp_path) == ""
    stale = {**named, "old": "LIMIT = 9"}
    path.write_text(json.dumps({"focused": ["tests/test_window.py"], "mutations": [stale, unnamed[0]]}), encoding="utf-8")
    assert list_problems(path, tmp_path) == "a wider window: `old` occurs 0 times in src/window.py; a narrower window: no caught_by"


def test_a_list_that_is_not_yaml_or_holds_no_mapping_is_named_with_why_and_no_traceback(tmp_path):
    """What mutate.load says reaches the failure of test_a_mutation_list_loads: a list that does not parse, or whose top
    level is no mapping, is looked at for no caught_by."""
    path = tmp_path / "window.yaml"
    path.write_text("mutations:\n  - name: a\n- name: b\n", encoding="utf-8")
    assert list_problems(path, tmp_path).startswith("not YAML: line 3, column 1: ")
    path.write_text("- name: a\n", encoding="utf-8")
    assert list_problems(path, tmp_path).startswith("the list's top level is a list")
    path.write_text("mutations: [a]\n", encoding="utf-8")
    assert list_problems(path, tmp_path) == "mutations: 'a' is not a mapping"
    path.write_text("mutations: 5\n", encoding="utf-8")
    assert list_problems(path, tmp_path) == "mutations: a int, not a list"


def test_a_requires_python_that_is_not_a_specifier_does_not_load_and_one_that_is_does(tmp_path):
    """A list may say the Python it needs as pyproject.toml's requires-python does; `3.13+`, and 3.13 as a YAML number,
    are not specifiers."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "window.py").write_text("LIMIT = 3\n", encoding="utf-8")
    path = tmp_path / "window.yaml"
    problems = []
    for needs in ("3.13+", 3.13, ">=3.13"):
        path.write_text(json.dumps({"mutations": [], "requires-python": needs}), encoding="utf-8")
        problems.append(list_problems(path, tmp_path))
    assert problems == ["requires-python: '3.13+' is not a version specifier (`>=3.13`)",
                        "requires-python: 3.13 is not a version specifier (`>=3.13`)", ""]


def test_an_error_that_is_no_exception_name_or_is_assertion_error_does_not_load_and_a_dotted_name_does(tmp_path):
    """A mutation's `error` is an exception's name as a traceback's last line gives it; AssertionError is what a catch is
    meant to end in when it names none, so naming it says nothing."""
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "window.py").write_text("LIMIT = 3\n", encoding="utf-8")
    (tmp_path / "tests" / "test_window.py").write_text("def test_limit():\n    pass\n", encoding="utf-8")
    path = tmp_path / "window.yaml"
    problems = []
    for error in ("not a name", "AssertionError", 3, "json.decoder.JSONDecodeError"):
        mutation = {"name": "a wider window", "file": "src/window.py", "old": "LIMIT = 3", "new": "LIMIT = 4", "error": error,
                    "caught_by": "tests/test_window.py::test_limit"}
        path.write_text(json.dumps({"mutations": [mutation]}), encoding="utf-8")
        problems.append(list_problems(path, tmp_path))
    assert problems == ["a wider window: error: 'not a name' is not an exception's name",
                        "a wider window: error: AssertionError is what a catch ends in when error is not given",
                        "a wider window: error: 3 is not an exception's name", ""]


def test_no_two_mutation_lists_make_the_same_mutant():
    shared = shared_mutants(LISTS, ROOT)
    if shared:
        pytest.fail(f"{shared}. Keep each mutant in one list: drop it from the list that added it later", pytrace=False)


def test_two_lists_that_make_one_mutant_are_named_and_two_that_differ_are_not(tmp_path):
    """Two mutations make one mutant when the file they make is the same, however their `old` and `new` are written."""
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "window.py").write_text("LIMIT = 3\nWIDTH = 2\n", encoding="utf-8")
    (tmp_path / "tests" / "test_window.py").write_text("def test_limit():\n    pass\n", encoding="utf-8")

    def write(name: str, *mutations: dict) -> Path:
        path = tmp_path / name
        made = [{"file": "src/window.py", "caught_by": "tests/test_window.py::test_limit", **m} for m in mutations]
        path.write_text(json.dumps({"focused": ["tests/test_window.py"], "mutations": made}), encoding="utf-8")
        return path

    wider = write("wider.yaml", {"name": "a wider window", "old": "LIMIT = 3", "new": "LIMIT = 4"})
    four = write("four.yaml", {"name": "a limit of four", "old": "= 3\n", "new": "= 4\n"})
    narrower = write("narrower.yaml", {"name": "a narrower window", "old": "WIDTH = 2", "new": "WIDTH = 1"})
    stale = write("stale.yaml", {"name": "a wider window again", "old": "LIMIT = 3", "new": "LIMIT = 4"},
                  {"name": "a stale one", "old": "LIMIT = 9", "new": "LIMIT = 4"})
    assert shared_mutants([wider, four, narrower], tmp_path) == \
        "wider.yaml: a wider window and four.yaml: a limit of four make the same mutant of src/window.py"
    assert shared_mutants([wider, narrower], tmp_path) == ""
    assert shared_mutants([wider, stale], tmp_path) == ""  # stale.yaml does not load: test_a_mutation_list_loads says so


def test_a_list_that_mutates_this_file_focuses_on_a_node_of_it():
    found = self_focused(LISTS, ROOT)
    if found:
        pytest.fail(f"{found} mutate {THIS} and focus on all of it. With a mutant applied the file no longer holds the "
                    f"list's own `old`, so test_a_mutation_list_loads[<list>] fails first on every mutation: a failure of "
                    f"the list, not a catch. Focus on the node of the test meant ({THIS}::<test>), as "
                    f"tests/mutations/caught-by-required.yaml does", pytrace=False)


def test_a_list_that_mutates_this_file_and_focuses_on_all_of_it_is_named(tmp_path):
    """A list focused on a node of this file, or one whose mutations change another file, is not."""
    def write(name: str, file: str, focused: str) -> Path:
        path = tmp_path / name
        mutation = {"name": name, "file": file, "caught_by": focused, "old": "a", "new": "b"}
        path.write_text(json.dumps({"focused": [focused], "mutations": [mutation]}), encoding="utf-8")
        return path

    whole = write("whole.yaml", THIS, THIS)
    node = write("node.yaml", THIS, f"{THIS}::test_limit")
    other = write("other.yaml", "src/window.py", THIS)
    assert self_focused([whole, node, other], tmp_path) == "whole.yaml"
    assert self_focused([node, other], tmp_path) == ""


def covers(entry: str, caught_by: str) -> bool:
    """Whether the focused `entry` is the file of `caught_by`, `caught_by` itself, or `caught_by` with its parameters
    (`[...]`) taken off. A node with parameters does not cover the bare node."""
    return entry in (caught_by.split("::")[0], caught_by, caught_by.split("[")[0])


def uncovered_caught_by(paths: list[Path], root: Path) -> str:
    """Each of `paths` with a mutation whose `caught_by` no focused entry covers (covers), as its path relative to `root`
    and those caught_by, each once, in the order of the list; empty when every list covers its own. Read as YAML, not
    loaded: a mutation with no str caught_by is left to test_a_mutation_list_loads."""
    found = []
    for path in paths:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        mutations, focused = data.get("mutations") or [], data.get("focused") or []
        lacking = [m["caught_by"] for m in mutations if isinstance(m, dict) and isinstance(m.get("caught_by"), str)
                   and not any(covers(entry, m["caught_by"]) for entry in focused if isinstance(entry, str))]
        if lacking:
            found.append(f"{path.relative_to(root).as_posix()}: {', '.join(dict.fromkeys(lacking))}")
    return "; ".join(found)


def test_each_list_focuses_on_the_tests_its_mutations_are_caught_by():
    found = uncovered_caught_by(LISTS, ROOT)
    assert found == "", (f"a caught_by no focused entry covers: {found}. scripts/mutate.py --lists-for names a list by its "
                         f"focused test files, not by a caught_by's, so a change that weakens that test does not run the "
                         f"list; add the caught_by's file, or its node, to the list's focused")


def test_a_list_whose_caught_by_its_focused_does_not_cover_is_named(tmp_path):
    """A caught_by is covered by its focused file, by its focused node, and by that node with its parameters taken off;
    not by a node of another file, by another node of a focused node's file, or by its node with parameters."""
    def write(name: str, focused: list[str], *caught_by: str) -> Path:
        path = tmp_path / name
        mutations = [{"name": f"{name} {n}", "file": "src/window.py", "caught_by": c, "old": "a", "new": "b"}
                     for n, c in enumerate(caught_by)]
        path.write_text(json.dumps({"focused": focused, "mutations": mutations}), encoding="utf-8")
        return path

    covered = [write("file.yaml", ["tests/test_window.py"], "tests/test_window.py::test_limit"),
               write("node.yaml", ["tests/test_window.py::test_limit"], "tests/test_window.py::test_limit"),
               write("params.yaml", ["tests/test_window.py::test_limit"], "tests/test_window.py::test_limit[wide]"),
               write("two.yaml", ["tests/test_a.py", "tests/test_window.py::test_limit"],
                     "tests/test_a.py::test_x", "tests/test_window.py::test_limit")]
    other_file = write("other-file.yaml", ["tests/test_a.py"], "tests/test_a.py::test_x", "tests/test_window.py::test_limit",
                       "tests/test_window.py::test_limit")
    other_node = write("other-node.yaml", ["tests/test_window.py::test_limit"], "tests/test_window.py::test_width")
    narrower = write("narrower.yaml", ["tests/test_window.py::test_limit[wide]"], "tests/test_window.py::test_limit")
    assert uncovered_caught_by([*covered, other_file, other_node, narrower], tmp_path) == (
        "other-file.yaml: tests/test_window.py::test_limit; other-node.yaml: tests/test_window.py::test_width; "
        "narrower.yaml: tests/test_window.py::test_limit")
    assert uncovered_caught_by(covered, tmp_path) == ""


def fails_without_a_trace(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Whether the test `fn`, anywhere in it (its nested functions included), calls `pytest.fail`, by that name, with
    `pytrace=False` as the constant False, which prints no source line for scripts/mutate.py to read an `at:` from."""
    return any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "fail"
               and isinstance(c.func.value, ast.Name) and c.func.value.id == "pytest"
               and any(k.arg == "pytrace" and isinstance(k.value, ast.Constant) and k.value.value is False for k in c.keywords)
               for c in ast.walk(fn))


def traceless_caught_by(paths: list[Path], root: Path) -> str:
    """Each of `paths` with a mutation whose `caught_by` names a test that fails without a trace
    (fails_without_a_trace), as its path relative to `root` and those caught_by, each once, in the order of the list;
    empty when none does. The test is the `def` of the caught_by's last part after `::` (parameters aside) anywhere in
    its file; a caught_by that names a whole file is not read; one whose file or test is not there is left to
    test_a_mutation_list_loads. Read as YAML, not loaded."""
    found, trees = [], {}
    for path in paths:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        traceless = []
        for m in data.get("mutations") or []:
            caught_by = m.get("caught_by") if isinstance(m, dict) else None
            if not isinstance(caught_by, str) or "::" not in caught_by:
                continue
            file, _, node = caught_by.split("[")[0].partition("::")
            if file not in trees:
                trees[file] = ast.parse((root / file).read_text(encoding="utf-8")) if (root / file).is_file() else None
            name = node.split("::")[-1]
            if trees[file] is not None and any(isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name == name
                                               and fails_without_a_trace(fn) for fn in ast.walk(trees[file])):
                traceless.append(caught_by)
        if traceless:
            found.append(f"{path.relative_to(root).as_posix()}: " + ", ".join(dict.fromkeys(traceless)))
    return "; ".join(found)


def test_no_mutation_is_caught_by_a_test_that_fails_without_a_trace():
    found = traceless_caught_by(LISTS, ROOT)
    assert found == "", (f"a caught_by that fails by pytest.fail(..., pytrace=False): {found}. pytest prints no source "
                         f"line for it, so scripts/mutate.py gives its catch no `at:`; fail it at an assert, whose line "
                         f"pytest marks, with the message as the assert's")


def test_a_list_whose_caught_by_fails_without_a_trace_is_named(tmp_path):
    """A caught_by test that asserts, or calls pytest.fail with a trace, is not named, nor a caught_by that names a whole
    file; one that calls pytest.fail with pytrace=False is, in a class too and with its parameters."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_window.py").write_text(
        "import pytest\n\n\n"
        "def test_asserts():\n    assert 1 == 2, 'why'\n\n\n"
        "def test_fails_with_a_trace():\n    pytest.fail('why')\n\n\n"
        "def test_fails_with_pytrace_true():\n    pytest.fail('why', pytrace=True)\n\n\n"
        "def test_fails_without_a_trace():\n    pytest.fail('why', pytrace=False)\n\n\n"
        "class TestWindow:\n    def test_limit(self):\n        if True:\n            pytest.fail('why', pytrace=False)\n",
        encoding="utf-8")

    def write(name: str, *tests: str) -> Path:
        path = tmp_path / name
        mutations = [{"name": f"{name} {n}", "file": "src/window.py", "caught_by": f"tests/test_window.py{t}", "old": "a",
                      "new": "b"} for n, t in enumerate(tests)]
        path.write_text(json.dumps({"focused": ["tests/test_window.py"], "mutations": mutations}), encoding="utf-8")
        return path

    traced = write("traced.yaml", "::test_asserts", "::test_fails_with_a_trace", "::test_fails_with_pytrace_true", "")
    second = write("second.yaml", "::test_asserts", "::test_fails_without_a_trace", "::test_fails_without_a_trace")
    in_class = write("in-class.yaml", "::TestWindow::test_limit[wide]")
    assert traceless_caught_by([traced, second, in_class], tmp_path) == (
        "second.yaml: tests/test_window.py::test_fails_without_a_trace; "
        "in-class.yaml: tests/test_window.py::TestWindow::test_limit[wide]")
    assert traceless_caught_by([traced], tmp_path) == ""


def oldest_python(requires_python: str) -> tuple[int, int]:
    """The (major, minor) of the highest `>=` release of `requires_python`, a specifier as pyproject.toml's (`>=3.11`);
    (3, 0) when it has none."""
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version

    floors = [(Version(s.version).release + (0,))[:2] for s in SpecifierSet(requires_python) if s.operator == ">="]
    return max(floors, default=(3, 0))


def unparsable_mutants(paths: list[Path], root: Path, project_python: str) -> str:
    """Each mutation of `paths` whose `file` is Python (`.py`) and whose mutant (mutate.mutant) does not parse as the
    oldest Python its list runs on: the higher of the `>=` releases of `project_python` and of the list's
    requires-python (oldest_python). Empty when every one parses. A list that does not load is left to
    test_a_mutation_list_loads, and one this interpreter cannot run (mutate.needs_python) is left out.

    ast.parse's feature_version refuses grammar newer than that release (a type statement), but on Python 3.12 or later
    it takes an f-string that reuses its quotes, which only 3.11's tokenizer refuses: CI's 3.11 job catches that one."""
    found = []
    for path in paths:
        try:
            _, mutations, requires_python = mutate.load(path, root)
        except ValueError:
            continue
        if mutate.needs_python(requires_python):
            continue
        oldest = oldest_python(project_python)
        if requires_python:
            oldest = max(oldest, oldest_python(requires_python))
        for m in mutations:
            if not m["file"].endswith(".py"):
                continue
            file, text = mutate.mutant(root, m)
            try:
                ast.parse(text, filename=file, feature_version=oldest)
            except SyntaxError as e:
                found.append(f"{path.relative_to(root).as_posix()}: {m['name']}: {file} does not parse on Python "
                             f"{oldest[0]}.{oldest[1]} (line {e.lineno}: {e.msg})")
    return "; ".join(found)


def test_each_python_mutant_parses_on_the_oldest_python_its_list_runs_on():
    found = unparsable_mutants(LISTS, ROOT, PROJECT_PYTHON)
    if found:
        pytest.fail(f"{found}. Write each `new` in the syntax of that Python: there, a mutant that does not parse fails "
                    f"where it is imported or run, before a test can check the fault its name says, and "
                    f"scripts/mutate.py reads that failure as an ERROR or as a catch", pytrace=False)


def test_a_mutant_that_does_not_parse_on_the_oldest_python_is_named_and_one_that_does_is_not(tmp_path):
    """A type statement is Python 3.12's: a mutant holding one is named for a project of >=3.11, and not for a list that
    needs >=3.12. A file that is not Python is not parsed, nor is a list no interpreter runs (>=3.99), whatever its
    mutant. What follows the line is SyntaxError's message, which differs between interpreters (3.11 says `invalid
    syntax`)."""
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "src" / "window.py").write_text("LIMIT = 3\n", encoding="utf-8")
    (tmp_path / "docs" / "window.md").write_text("LIMIT = 3\n", encoding="utf-8")
    (tmp_path / "tests" / "test_window.py").write_text("def test_limit():\n    pass\n", encoding="utf-8")

    def write(name: str, *mutations: dict, needs: str | None = None) -> Path:
        path = tmp_path / name
        made = [{"caught_by": "tests/test_window.py::test_limit", "old": "LIMIT = 3", **m} for m in mutations]
        data = {"focused": ["tests/test_window.py"], "mutations": made}
        path.write_text(json.dumps(data if needs is None else {**data, "requires-python": needs}), encoding="utf-8")
        return path

    alias = write("alias.yaml", {"name": "a type alias", "file": "src/window.py", "new": "type LIMIT = int"},
                  {"name": "a wider window", "file": "src/window.py", "new": "LIMIT = 4"})
    doc = write("doc.yaml", {"name": "a type alias in a doc", "file": "docs/window.md", "new": "type LIMIT = int"})
    later = write("later.yaml", {"name": "a type alias on 3.12", "file": "src/window.py", "new": "type LIMIT = int"},
                  needs=">=3.12")
    future = write("future.yaml", {"name": "an open bracket", "file": "src/window.py", "new": "LIMIT = ("}, needs=">=3.99")
    found = unparsable_mutants([alias, doc, later, future], tmp_path, ">=3.11").split("; ")
    assert [f.partition(" (line 1: ")[0] for f in found] == ["alias.yaml: a type alias: src/window.py does not parse on Python 3.11"]
    assert unparsable_mutants([doc, later, future], tmp_path, ">=3.11") == ""
