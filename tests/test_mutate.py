"""scripts/mutate.py: a mutation is applied, the tests that should catch it run, and the source is restored."""

from __future__ import annotations

import importlib.util
import json
import os
import py_compile
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutate  # noqa: E402

SOURCE = "def limit():\n    return 3  # the window\n"


def _repo(tmp_path: Path) -> Path:
    """A repository of one module and its test."""
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "window.py").write_text(SOURCE, encoding="utf-8")
    (root / "tests" / "test_window.py").write_text("from window import limit\n\n\ndef test_limit():\n    assert limit() == 3\n",
                                                   encoding="utf-8")
    (root / "pyproject.toml").write_text('[tool.pytest.ini_options]\npythonpath = ["src"]\n', encoding="utf-8")
    return root


def _list(tmp_path: Path, mutations: list[dict], focused: list[str] | None = None) -> Path:
    path = tmp_path / "mutations.yaml"
    path.write_text(json.dumps({"focused": focused or [], "mutations": mutations}), encoding="utf-8")  # JSON is YAML
    return path


def test_a_mutation_a_test_catches_and_one_none_does_are_told_apart_and_the_source_is_restored(tmp_path, capsys):
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"},
                 {"name": "another comment", "file": "src/window.py", "old": "# the window", "new": "# a window"}]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs")])
    assert code == 1, "one mutation was missed"
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["mutation"], r["caught"], r["where"]) for r in results] == [("a wider window", True, "focused"),
                                                                          ("another comment", False, "suite")]
    assert results[0]["by"] == "tests/test_window.py::test_limit"
    assert (run / "another_comment.suite.log").is_file(), "the whole suite's output is kept for a missed mutation"
    assert (run / "mutations.yaml").read_text(encoding="utf-8") == (tmp_path / "mutations.yaml").read_text(encoding="utf-8")
    assert not (run / "original").exists() and not (run / "mutant").exists(), "the copies go once every file is restored"
    assert "1 of 2 caught" in capsys.readouterr().out


def test_the_output_of_the_focused_tests_is_kept_for_each_mutation_and_listed_in_the_results(tmp_path):
    """Where the test that caught a mutation fails says whether it was caught for the reason the mutation's name gives; the
    output of the focused tests with a mutation used to be dropped, and a review had to apply the mutant by hand."""
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"},
                 {"name": "another comment", "file": "src/window.py", "old": "# the window", "new": "# a window"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs")])
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [r["logs"] for r in results] == [["a_wider_window.focused.log"],
                                            ["another_comment.focused.log", "another_comment.suite.log"]], "the logs it wrote"
    caught = (run / "a_wider_window.focused.log").read_text(encoding="utf-8")
    assert "test_limit" in caught and "4 == 3" in caught, "the failure of the test that caught it"
    assert "1 passed" in (run / "another_comment.focused.log").read_text(encoding="utf-8"), "a missed mutation keeps its run too"


def test_a_mutation_caught_at_an_assertion_says_the_line_it_failed_at(tmp_path, capsys):
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs")])
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert (result["at"], result["error"]) == ("assert limit() == 3", "AssertionError")
    assert capsys.readouterr().out.splitlines()[0] == "CAUGHT a wider window  <- tests/test_window.py::test_limit  at: assert limit() == 3"


def test_a_catch_by_a_test_whose_name_fills_the_failure_head_says_the_line_it_failed_at(tmp_path):
    """pytest pads a failure's head with underscores to its line width, and a long name leaves room for one on each
    side; its traceback's frames are parted by a line of `_ _ _`."""
    root = _repo(tmp_path)
    long = "test_the_window_limit_is_three_when_the_window_is_read_from_its_module_and_nothing_else_changed"
    (root / "tests" / "test_window.py").write_text(
        f"from window import limit\n\n\ndef check():\n    assert limit() == 3\n\n\ndef {long}():\n    check()\n", encoding="utf-8")
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert f"_ {long} _" in (run / "a_wider_window.focused.log").read_text(encoding="utf-8").splitlines()
    assert (result["at"], result["error"]) == ("check()", "AssertionError")


def test_what_the_failing_test_printed_is_not_read_as_its_exception(tmp_path, capsys):
    """pytest shows a failed test's output after its traceback, under ---- Captured stdout call ----."""
    root = _repo(tmp_path)
    (root / "tests" / "test_window.py").write_text(
        "from window import limit\n\n\ndef test_limit():\n    print('tests/test_door.py:12: KeyError')\n    assert limit() == 3\n",
        encoding="utf-8")
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert "Captured stdout call" in (run / "a_wider_window.focused.log").read_text(encoding="utf-8")
    assert (result["at"], result["error"]) == ("assert limit() == 3", "AssertionError")


def test_a_catch_at_a_list_comparison_says_the_first_item_that_differs_and_one_at_another_assertion_does_not(tmp_path, capsys):
    """A whole-output assertion gives every catch the same `at:`; pytest's `At index <n> diff:` gives the first item
    that differs, so a mutant that breaks an earlier item than its mutation's name gives shows."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text("def sizes():\n    return [1, 2, 3]\n", encoding="utf-8")
    (root / "tests" / "test_window.py").write_text(
        "from window import sizes\n\n\ndef test_sizes():\n    assert sizes() == [1, 2, 3]\n\n\n"
        "def test_first():\n    assert sizes()[0] == 1\n", encoding="utf-8")
    mutations = [{"name": "the second size", "file": "src/window.py", "old": "[1, 2, 3]", "new": "[1, 5, 3]",
                  "caught_by": "tests/test_window.py::test_sizes"},
                 {"name": "the first size", "file": "src/window.py", "old": "return [1, 2, 3]", "new": "return [0, 2, 3]",
                  "caught_by": "tests/test_window.py::test_first"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    assert capsys.readouterr().out.splitlines()[:2] == [
        "CAUGHT the second size  <- tests/test_window.py::test_sizes  at: assert sizes() == [1, 2, 3]  At index 1 diff: 5 != 2",
        "CAUGHT the first size  <- tests/test_window.py::test_first  at: assert sizes()[0] == 1"]
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [r["first_diff"] for r in results] == ["At index 1 diff: 5 != 2", None]


def test_a_mutation_caught_by_an_error_of_the_code_under_test_is_marked_with_the_error(tmp_path, capsys):
    """Still a catch, and the run exits 1: whether a KeyError is the fault the name says is for the reader of the line to
    judge, and a mark is cleared in the list."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text('SIZES = {"window": 3}\n\n\ndef limit():\n    return SIZES["window"]\n', encoding="utf-8")
    mutations = [{"name": "the door's size", "file": "src/window.py", "old": 'SIZES["window"]', "new": 'SIZES["door"]'}]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert (code, result["caught"], result["at"], result["error"]) == (1, True, "assert limit() == 3", "KeyError")
    assert capsys.readouterr().out.splitlines()[0] == ("CAUGHT the door's size  <- tests/test_window.py::test_limit  "
                                                       "at: assert limit() == 3  raised: src/window.py:5  (KeyError)")


def test_a_catch_that_ends_in_the_error_its_mutation_names_is_not_marked_and_one_that_ends_in_another_is(tmp_path, capsys):
    """A mutation's `error` is the exception its catch is meant to end in; AssertionError, or no exception read, is another.
    A miss has no mark."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text('SIZES = {"window": 3}\n\n\ndef limit():\n    return SIZES["window"]\n', encoding="utf-8")
    (root / "tests" / "test_window.py").write_text(SIZES_TEST, encoding="utf-8")
    made = [("the door's size", 'SIZES["window"]', 'SIZES["door"]', "KeyError"),
            ("the wall's sizes", '{"window": 3}', '{"wall": 3}', "FileNotFoundError"),
            ("a wider window", '{"window": 3}', '{"window": 4}', "KeyError"),
            ("a narrower window", '{"window": 3}', '{"window": 2}', "KeyError"),
            ("another blank line", "\n\n\ndef limit", "\n\n\n\ndef limit", "KeyError")]
    mutations = [{"name": n, "file": "src/window.py", "old": o, "new": w, "error": e} for n, o, w, e in made]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    by = "  <- tests/test_window.py::test_limit"
    assert capsys.readouterr().out.splitlines()[:5] == [
        f"CAUGHT the door's size{by}  at: if limit() == 2:  raised: src/window.py:5",
        f"CAUGHT the wall's sizes{by}  at: if limit() == 2:  raised: src/window.py:5  (KeyError, not FileNotFoundError)",
        f"CAUGHT a wider window{by}  at: assert limit() == 3  (AssertionError, not KeyError)",
        f"CAUGHT a narrower window{by}  (no exception, not KeyError)",
        "MISSED another blank line  (focused)"]
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["error"], r["declared_error"]) for r in results] == [("KeyError", "KeyError"), ("KeyError", "FileNotFoundError"),
                                                                    ("AssertionError", "KeyError"), (None, "KeyError"), (None, "KeyError")]


def test_a_run_of_one_list_ends_on_the_line_of_totals_its_marks_included(tmp_path, capsys):
    """The line --base ends on, for the one list: a catch marked for another error than its mutation names is counted."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text('SIZES = {"window": 3}\n\n\ndef limit():\n    return SIZES["window"]\n', encoding="utf-8")
    made = [("the door's size", 'SIZES["window"]', 'SIZES["door"]', "KeyError"),
            ("the wall's sizes", '{"window": 3}', '{"wall": 3}', "FileNotFoundError")]
    mutations = [{"name": n, "file": "src/window.py", "old": o, "new": w, "error": e} for n, o, w, e in made]
    assert mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"]) == 1
    (run,) = (tmp_path / "runs").iterdir()
    out = capsys.readouterr().out.splitlines()
    assert out[-1] == "1 lists, 0 skipped, 2 of 2 caught, 1 marked, 0 with no at:, 0 left"
    assert out[-2] == f"2 of 2 caught; {run / 'results.json'}", "after the list's own last line"


def test_a_run_of_one_list_with_a_miss_and_no_mark_ends_on_its_totals_all_the_same(tmp_path, capsys):
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"},
                 {"name": "another comment", "file": "src/window.py", "old": "# the window", "new": "# a window"}]
    assert mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"]) == 1
    assert capsys.readouterr().out.splitlines()[-1] == "1 lists, 0 skipped, 1 of 2 caught, 0 marked, 0 with no at:, 0 left"


@pytest.mark.parametrize("mark, extra, marked, code", [
    ("none", {}, 0, 0),
    ("another error than it names", {"error": "KeyError"}, 1, 1),
    ("a catch by another test than its caught_by", {"caught_by": "tests/test_door.py::test_width"}, 1, 1)])
def test_a_run_of_one_list_that_catches_all_exits_1_on_a_marked_catch_and_0_on_none(tmp_path, capsys, mark, extra, marked, code):
    """A marked catch is counted among the caught, and fails the run as a miss does."""
    root = _repo(tmp_path)
    (root / "tests" / "test_door.py").write_text("def test_width():\n    pass\n", encoding="utf-8")
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4", **extra}]
    assert mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"]) == code, mark
    assert capsys.readouterr().out.splitlines()[-1] == f"1 lists, 0 skipped, 1 of 1 caught, {marked} marked, 0 with no at:, 0 left"


def test_a_run_of_one_list_whose_baseline_fails_ends_on_totals_of_none_and_a_refused_one_prints_no_totals(tmp_path, capsys):
    """As --base counts a list whose baseline failed: among the lists, adding no mutation. A run refused before its
    baseline (an --only name the list lacks) prints nothing on stdout."""
    root = _repo(tmp_path)
    (root / "tests" / "test_window.py").write_text("from window import limit\n\n\ndef test_limit():\n    assert limit() == 4\n",
                                                   encoding="utf-8")
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 5"}],
                 ["tests/test_window.py"])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    assert capsys.readouterr().out.splitlines() == ["1 lists, 0 skipped, 0 of 0 caught, 0 marked, 0 with no at:, 0 left"]
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--only", "a narrower window"]) == 2
    assert capsys.readouterr().out == ""


SIZES_SOURCE = 'SIZES = {"window": 3}\n\n\ndef size(name):\n    return SIZES[name]\n\n\ndef limit():\n    return size("window")\n'
SIZES_TEST = ("import pytest\nfrom window import limit\n\n\ndef test_limit():\n    if limit() == 2:\n        pytest.fail('two', pytrace=False)\n"
              "    assert limit() == 3\n")


def test_a_catch_that_ends_in_another_exception_than_an_assertion_error_says_where_it_was_raised(tmp_path, capsys):
    """Where it was raised is the traceback's deepest frame of the repository, a frame below the test's line `at:` gives;
    whether the mutation names that exception or not, and whether the catch is marked or not. An AssertionError, a
    failure with no exception read, and a miss have none."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text(SIZES_SOURCE, encoding="utf-8")
    (root / "tests" / "test_window.py").write_text(SIZES_TEST, encoding="utf-8")
    made = [("the door's size", 'size("window")', 'size("door")', {"error": "KeyError"}),
            ("a plural size", "SIZES[name]", 'SIZES[name + "s"]', {}),
            ("a wider window", '{"window": 3}', '{"window": 4}', {}),
            ("a narrower window", '{"window": 3}', '{"window": 2}', {}),
            ("another blank line", "\n\n\ndef limit", "\n\n\n\ndef limit", {})]
    mutations = [{"name": n, "file": "src/window.py", "old": o, "new": w, **e} for n, o, w, e in made]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    by = "  <- tests/test_window.py::test_limit"
    assert capsys.readouterr().out.splitlines()[:5] == [
        f"CAUGHT the door's size{by}  at: if limit() == 2:  raised: src/window.py:5",
        f"CAUGHT a plural size{by}  at: if limit() == 2:  raised: src/window.py:5  (KeyError)",
        f"CAUGHT a wider window{by}  at: assert limit() == 3",
        f"CAUGHT a narrower window{by}",
        "MISSED another blank line  (focused)"]
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [r["raised"] for r in results] == ["src/window.py:5", "src/window.py:5", None, None, None]


def test_an_exception_raised_outside_the_repository_is_placed_at_the_deepest_line_of_the_repository_that_led_to_it(tmp_path, capsys):
    """A file read through pathlib raises in the standard library, a path outside pytest's rootdir: where it was raised,
    for a reader of the repository, is its own last frame, the line that called into it."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text(
        'from pathlib import Path\n\n\ndef size(root):\n    return len(Path(root, "window.txt").read_text())\n', encoding="utf-8")
    (root / "tests" / "test_window.py").write_text(
        "from window import size\n\n\ndef test_limit(tmp_path):\n    (tmp_path / 'window.txt').write_text('abc')\n"
        "    assert size(tmp_path) == 3\n", encoding="utf-8")
    mutations = [{"name": "the door's file", "file": "src/window.py", "old": '"window.txt"', "new": '"door.txt"',
                  "error": "FileNotFoundError"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    assert capsys.readouterr().out.splitlines()[0] == ("CAUGHT the door's file  <- tests/test_window.py::test_limit  "
                                                       "at: assert size(tmp_path) == 3  raised: src/window.py:5")
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert result["raised"] == "src/window.py:5"


def test_an_exception_raised_beside_the_repository_is_placed_at_the_deepest_line_of_the_repository_too(tmp_path, capsys):
    """pytest prints a path beside its rootdir relative to it, from `..`, when that is shorter than the absolute one."""
    root = _repo(tmp_path)
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "sizes.py").write_text('SIZES = {"window": 3}\n\n\ndef size(name):\n    return SIZES[name]\n', encoding="utf-8")
    (root / "pyproject.toml").write_text('[tool.pytest.ini_options]\npythonpath = ["src", "../lib"]\n', encoding="utf-8")
    (root / "src" / "window.py").write_text('from sizes import size\n\n\ndef limit():\n    return size("window")\n', encoding="utf-8")
    mutations = [{"name": "the door's size", "file": "src/window.py", "old": 'size("window")', "new": 'size("door")', "error": "KeyError"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    assert "../lib/sizes.py:5: KeyError" in (run / "the_door's_size.focused.log").read_text(encoding="utf-8").splitlines()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert result["raised"] == "src/window.py:5"


def test_an_exception_raised_in_the_repository_by_a_test_that_changed_directory_is_placed_there_too(tmp_path, capsys):
    """pytest prints every frame's path absolute once a test has left the directory it started in (monkeypatch.chdir):
    a path under the root is named relative to it."""
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text(SIZES_SOURCE, encoding="utf-8")
    (root / "tests" / "test_window.py").write_text(
        "from window import limit\n\n\ndef test_limit(tmp_path, monkeypatch):\n    monkeypatch.chdir(tmp_path)\n"
        "    assert limit() == 3\n", encoding="utf-8")
    mutations = [{"name": "the door's size", "file": "src/window.py", "old": 'size("window")', "new": 'size("door")', "error": "KeyError"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    assert f"{root}/src/window.py:5: KeyError" in (run / "the_door's_size.focused.log").read_text(encoding="utf-8").splitlines()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert result["raised"] == "src/window.py:5"


def test_an_exception_raised_in_an_installed_package_under_the_root_is_placed_at_the_repository_s_line(tmp_path, capsys):
    """A virtual environment in the root, as this checkout's .venv is, puts installed packages under it, in
    site-packages: their frames are not the repository's."""
    root = _repo(tmp_path)
    packages = root / ".venv" / "lib" / "site-packages"
    packages.mkdir(parents=True)
    (packages / "sizes.py").write_text('SIZES = {"window": 3}\n\n\ndef size(name):\n    return SIZES[name]\n', encoding="utf-8")
    (root / "pyproject.toml").write_text('[tool.pytest.ini_options]\npythonpath = ["src", ".venv/lib/site-packages"]\n', encoding="utf-8")
    (root / "src" / "window.py").write_text('from sizes import size\n\n\ndef limit():\n    return size("window")\n', encoding="utf-8")
    mutations = [{"name": "the door's size", "file": "src/window.py", "old": 'size("window")', "new": 'size("door")', "error": "KeyError"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                 "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    assert ".venv/lib/site-packages/sizes.py:5: KeyError" in (run / "the_door's_size.focused.log").read_text(encoding="utf-8").splitlines()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert result["raised"] == "src/window.py:5"


def test_a_catch_by_the_whole_suite_says_where_from_its_log_and_a_failure_with_no_traceback_says_nothing(tmp_path, capsys):
    """pytest.fail(..., pytrace=False), as tests/test_mutation_lists.py fails, prints no source line and no exception."""
    root = _repo(tmp_path)
    (root / "src" / "door.py").write_text("def width():\n    return 2\n\n\ndef height():\n    return 5\n", encoding="utf-8")
    (root / "tests" / "test_door.py").write_text(
        "import pytest\nfrom door import height, width\n\n\ndef test_width():\n    assert width() == 2\n\n\n"
        "def test_height():\n    if height() != 5:\n        pytest.fail('the door is too high', pytrace=False)\n", encoding="utf-8")
    mutations = [{"name": "a wider door", "file": "src/door.py", "old": "return 2", "new": "return 3"},
                 {"name": "a higher door", "file": "src/door.py", "old": "return 5", "new": "return 6"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs")])
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["where"], r["caught"], r["at"], r["error"]) for r in results] == [
        ("suite", True, "assert width() == 2", "AssertionError"), ("suite", True, None, None)]
    assert capsys.readouterr().out.splitlines()[:2] == ["CAUGHT a wider door  <- tests/test_door.py::test_width  at: assert width() == 2",
                                                        "CAUGHT a higher door  <- tests/test_door.py::test_height"]


def test_a_catch_by_another_test_than_the_one_caught_by_names_is_marked_and_still_a_catch(tmp_path, capsys):
    """A test file named alone, run alone, runs each of its tests, and a test named without its parameters each of them;
    a case that does not exist, or another test, catches nothing alone, and the focused tests then catch the mutant."""
    root = _repo(tmp_path)
    (root / "tests" / "test_window.py").write_text(
        "import pytest\nfrom window import limit\n\n\n@pytest.mark.parametrize('n', [3])\ndef test_limit(n):\n    assert limit() == n\n",
        encoding="utf-8")
    (root / "tests" / "test_door.py").write_text("def test_width():\n    pass\n", encoding="utf-8")
    named = {"its file": "tests/test_window.py", "its test": "tests/test_window.py::test_limit",
             "its parameters": "tests/test_window.py::test_limit[3]", "other parameters": "tests/test_window.py::test_limit[4]",
             "another test": "tests/test_door.py::test_width"}
    mutations = [{"name": name, "file": "src/window.py", "old": "return 3", "new": f"return {k}", "caught_by": test}
                 for k, (name, test) in enumerate(named.items(), start=4)]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["where"], r["logs"]) for r in results[:3]] == [
        ("alone", [f"{slug}.alone.log"]) for slug in ("its_file", "its_test", "its_parameters")], \
        "a catch by its own caught_by is its alone run's, and the focused tests do not run"
    assert [r["expected"] for r in results] == [None, None, None, "tests/test_window.py::test_limit[4]", "tests/test_door.py::test_width"]
    assert [r["expected_alone"] for r in results] == [None, None, None, {"exit": 4}, {"exit": 0}]
    caught = "  <- tests/test_window.py::test_limit[3]  at: assert limit() == n"
    assert capsys.readouterr().out.splitlines()[:5] == [
        f"CAUGHT its file{caught}", f"CAUGHT its test{caught}", f"CAUGHT its parameters{caught}",
        f"CAUGHT other parameters{caught}  (expected tests/test_window.py::test_limit[4], alone: pytest exit 4)",
        f"CAUGHT another test{caught}  (expected tests/test_door.py::test_width, alone: passes)"]
    assert code == 1, "two catches are marked"


def test_a_mutation_s_caught_by_runs_first_alone_so_an_earlier_test_of_its_file_does_not_catch_it_first(tmp_path, capsys):
    """test_three, first in the file, fails on every mutant. test_under_five, run alone first, catches the one of 5 and
    test_not_seven the one of 7 (with no traceback, so no at:), and the focused tests never run for them;
    test_under_five passes on the one of 4, which the focused tests then catch, marked with what the alone run gave."""
    root = _repo(tmp_path)
    (root / "tests" / "test_window.py").write_text(
        "import pytest\nfrom window import limit\n\n\ndef test_three():\n    assert limit() == 3\n\n\n"
        "def test_under_five():\n    assert limit() < 5\n\n\n"
        "def test_not_seven():\n    if limit() == 7:\n        pytest.fail('seven', pytrace=False)\n", encoding="utf-8")
    alone = "tests/test_window.py::test_under_five"
    mutations = [{"name": "five", "file": "src/window.py", "old": "return 3", "new": "return 5", "caught_by": alone},
                 {"name": "four", "file": "src/window.py", "old": "return 3", "new": "return 4", "caught_by": alone},
                 {"name": "seven", "file": "src/window.py", "old": "return 3", "new": "return 7",
                  "caught_by": "tests/test_window.py::test_not_seven"}]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"])
    assert code == 1, "four's catch is marked"
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE
    assert capsys.readouterr().out.splitlines()[:3] == [
        f"CAUGHT five  <- {alone}  at: assert limit() < 5",
        f"CAUGHT four  <- tests/test_window.py::test_three  at: assert limit() == 3  (expected {alone}, alone: passes)",
        "CAUGHT seven  <- tests/test_window.py::test_not_seven"]
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["where"], r["expected"], r["expected_alone"]) for r in results] == [
        ("alone", None, None), ("focused", alone, {"exit": 0}), ("alone", None, None)]
    assert [r["logs"] for r in results] == [["five.alone.log"], ["four.alone.log", "four.focused.log"], ["seven.alone.log"]]
    assert "assert 5 < 5" in (run / "five.alone.log").read_text(encoding="utf-8"), "the alone run's output is kept"


def test_a_caught_by_that_fails_alone_without_a_mutation_stops_the_run_before_any_mutation(tmp_path, capsys):
    """test_uses_setup passes after test_setup, as the focused tests run them, and fails alone: its alone run would
    catch every mutant, so the run stops as it does for a baseline that fails. A caught_by pytest cannot run (a case
    that does not exist) is the mark's to say, not the baseline's."""
    root = _repo(tmp_path)
    (root / "tests" / "test_window.py").write_text(
        "from window import limit\n\nSTATE = {}\n\n\ndef test_setup():\n    STATE['ready'] = limit() == 3\n\n\n"
        "def test_uses_setup():\n    assert STATE.get('ready')\n", encoding="utf-8")
    mutations = [{"name": "a comment", "file": "src/window.py", "old": "# the window", "new": "# a window",
                  "caught_by": "tests/test_window.py::test_uses_setup"}]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"])
    assert code == 2
    (run,) = (tmp_path / "runs").iterdir()
    assert capsys.readouterr().err.splitlines()[-1] == (
        "ERROR: the caught_by tests/test_window.py::test_uses_setup fails run alone without a mutation "
        f"(tests/test_window.py::test_uses_setup); {run / 'baseline.alone.log'}")
    assert not (run / "results.json").exists(), "no mutation ran"
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE


def _git_repo(tmp_path: Path) -> Path:
    """_repo, as a git repository with its files committed."""
    root = _repo(tmp_path)
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "base"]):
        _git(root, *args)
    return root


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=root, check=True, capture_output=True)


def test_a_path_a_mutation_leaves_in_the_repository_is_named_with_the_mutation(tmp_path, capsys):
    """A file in a new directory is named as itself, once, after the run that left it: a test that writes one every run
    leaves it in the runs without a mutation. The run's own directory is not a left path."""
    root = _git_repo(tmp_path)
    (root / "tests" / "test_log.py").write_text(
        "import os\n\n\ndef test_log():\n    os.makedirs('logs', exist_ok=True)\n    open('logs/run.txt', 'w').close()\n",
        encoding="utf-8")
    leaves = 'import os; os.makedirs("stray", exist_ok=True); open("stray/file", "w").close(); return 4'
    mutations = [{"name": "a window that leaves a file", "file": "src/window.py", "old": "return 3", "new": leaves},
                 {"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 5"}]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_log.py", "tests/test_window.py"])), "--root", str(root),
                        "--focused-only"])
    (run,) = (root / "out" / "mutations").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [r["left"] for r in results] == [["stray/file"], []]
    out = capsys.readouterr().out.splitlines()
    assert [line for line in out if line.startswith("LEFT")] == ["LEFT logs/run.txt  (baseline)",
                                                                 "LEFT stray/file  (a window that leaves a file)"]
    assert code == 0, "a left path is reported, not counted against the run"
    assert (root / "stray" / "file").is_file(), "and it is not removed"


def test_once_git_status_fails_during_a_run_no_path_is_named_left_after_it(tmp_path, capsys):
    """A failed read is no empty one: compared with it, every path already there would be named left."""
    root = _git_repo(tmp_path)
    (root / "notes.txt").write_text("already here\n", encoding="utf-8")
    mutations = [{"name": "a window that hides .git", "file": "src/window.py", "old": "return 3",
                  "new": 'import os; os.rename(".git", ".git-away"); return 4'},
                 {"name": "a window that brings .git back", "file": "src/window.py", "old": "return 3",
                  "new": 'import os; os.rename(".git-away", ".git"); return 5'}]
    assert mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--focused-only"]) == 0
    captured = capsys.readouterr()
    assert [line for line in captured.out.splitlines() if line.startswith("LEFT")] == []
    assert captured.err.splitlines() == ["left paths no longer checked: git status failed after a window that hides .git"]
    (run,) = (root / "out" / "mutations").iterdir()
    assert [r["left"] for r in json.loads((run / "results.json").read_text(encoding="utf-8"))] == [None, None]


def test_a_run_that_leaves_nothing_names_nothing_and_one_outside_git_says_it_did_not_look(tmp_path, capsys):
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}]
    assert mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(_git_repo(tmp_path)),
                        "--focused-only"]) == 0
    captured = capsys.readouterr()
    assert not [line for line in captured.out.splitlines() if line.startswith("LEFT")] and captured.err == ""
    plain = _repo(tmp_path / "plain")
    assert mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(plain), "--focused-only"]) == 0
    assert capsys.readouterr().err.splitlines() == [f"left paths not checked: {plain} is not a git repository"]


def test_a_mutation_name_with_characters_a_file_name_cannot_have_still_gets_its_logs(tmp_path):
    """Windows refuses " : ? * < > | \\ / in a file name; a name with one of them would have made every run fail there."""
    root = _repo(tmp_path)
    name = 'a "wider" window: 4? *<big>* | a\\b/c'  # every character a file name cannot hold
    mutations = [{"name": name, "file": "src/window.py", "old": "return 3", "new": "return 4"}]
    mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs")])
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    (log,) = result["logs"]
    assert not set('"\\:*?<>|/') & set(log), log
    assert (run / log).is_file()
    assert mutate._slug("a wider window") == "a_wider_window", "a name without such characters is named as before"
    assert len(mutate._slug("x" * 200)) == 80


def test_a_mutation_of_several_lines_is_applied_to_a_file_with_crlf_endings_and_the_file_is_restored_byte_for_byte(tmp_path):
    # a Windows checkout with core.autocrlf=true has CRLF endings; a list's `old` and `new` are written with \n
    root = _repo(tmp_path)
    crlf = SOURCE.replace("\n", "\r\n").encode("utf-8")
    (root / "src" / "window.py").write_bytes(crlf)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "def limit():\n    return 3", "new": "def limit():\n    return 4"}]
    code = mutate.main([str(_list(tmp_path, mutations, ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["mutation"], r["caught"]) for r in results] == [("a wider window", True)]
    assert code == 0
    assert (root / "src" / "window.py").read_bytes() == crlf


def test_every_run_keeps_its_own_results(tmp_path):
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}])
    for _ in range(2):
        assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 0
    assert len(list((tmp_path / "runs").iterdir())) == 2


def test_a_repeated_only_runs_every_name_it_gives(tmp_path):
    """`--only A --only B` once ran B alone; it runs what `--only A B` runs, in the list's order."""
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": n, "file": "src/window.py", "old": "return 3", "new": f"return {k}"}
                            for n, k in (("four", 4), ("five", 5), ("six", 6))], ["tests/test_window.py"])
    ran = []
    for only in (["--only", "six", "--only", "four"], ["--only", "six", "four"]):
        runs = tmp_path / f"runs{len(ran)}"
        assert mutate.main([str(path), "--root", str(root), "--runs", str(runs), "--focused-only", *only]) == 0
        (run,) = runs.iterdir()
        ran.append([r["mutation"] for r in json.loads((run / "results.json").read_text(encoding="utf-8"))])
    assert ran == [["four", "six"], ["four", "six"]]


def test_a_wrong_list_is_refused_before_any_file_is_touched(tmp_path, capsys):
    root = _repo(tmp_path)
    (root / "src" / "window.py").write_text(SOURCE + "# return 3\n", encoding="utf-8")
    wrong = [{"name": "ambiguous", "file": "src/window.py", "old": "return 3", "new": "return 4"},
             {"name": "nowhere", "file": "src/gone.py", "old": "x", "new": "y"},
             {"name": "half", "file": "src/window.py"}]
    assert mutate.main([str(_list(tmp_path, wrong)), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    err = capsys.readouterr().err
    assert "ambiguous: `old` occurs 2 times" in err and "nowhere: no file src/gone.py" in err and "half: no old, new" in err
    assert not (tmp_path / "runs").exists()
    assert mutate.main([str(_list(tmp_path, wrong[:0])), "--root", str(root), "--only", "nothing"]) == 2


def _sizes_repo(tmp_path: Path) -> Path:
    """`_repo` with its window's limit looked up in a module of its own, `src/sizes.py`, which raises a KeyError for a
    size it does not hold: a mutant of the window that asks for another size fails in a file it did not change."""
    root = _repo(tmp_path)
    (root / "src" / "sizes.py").write_text('SIZES = {"window": 3}\n\n\ndef size(name):\n    return SIZES[name]\n', encoding="utf-8")
    (root / "src" / "window.py").write_text('from sizes import size\n\n\ndef limit():\n    return size("window")\n', encoding="utf-8")
    return root


def test_a_catch_raised_in_a_file_neither_its_mutation_nor_its_test_changes_is_marked_unless_raised_in_names_it(tmp_path, capsys):
    """An `error:` the catch ends in covers an exception raised in the mutation's file or in the test's; raised anywhere
    else, the catch is marked with that file, unless the mutation's `raised_in:` names it."""
    root = _sizes_repo(tmp_path)
    door = {"name": "the door's size", "file": "src/window.py", "old": 'size("window")', "new": 'size("door")', "error": "KeyError"}
    by = "  <- tests/test_window.py::test_limit  at: assert limit() == 3  raised: src/sizes.py:5"
    assert mutate.main([str(_list(tmp_path, [door], ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"]) == 1
    assert capsys.readouterr().out.splitlines()[0] == f"CAUGHT the door's size{by}  (KeyError raised in src/sizes.py)"
    assert mutate.main([str(_list(tmp_path, [{**door, "raised_in": "src/sizes.py"}], ["tests/test_window.py"])), "--root", str(root),
                        "--runs", str(tmp_path / "runs-2"), "--focused-only"]) == 0
    assert capsys.readouterr().out.splitlines()[0] == f"CAUGHT the door's size{by}"


def test_a_catch_raised_in_the_file_of_the_test_that_caught_it_is_not_marked(tmp_path, capsys):
    """The test's own read of what the mutant no longer holds is the place its `error:` names."""
    root = _sizes_repo(tmp_path)
    (root / "tests" / "test_window.py").write_text("from sizes import SIZES\n\n\ndef test_limit():\n    assert SIZES['window'] == 3\n",
                                                   encoding="utf-8")
    wall = {"name": "the wall's size", "file": "src/sizes.py", "old": '{"window": 3}', "new": '{"wall": 3}', "error": "KeyError"}
    assert mutate.main([str(_list(tmp_path, [wall], ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"]) == 0
    assert capsys.readouterr().out.splitlines()[0] == ("CAUGHT the wall's size  <- tests/test_window.py::test_limit  "
                                                       "at: assert SIZES['window'] == 3  raised: tests/test_window.py:5")


def test_a_raised_in_with_no_error_of_another_type_or_naming_no_file_is_refused_before_any_file_is_touched(tmp_path, capsys):
    """A file of the repository is named by its path from the root: an absolute path, or one that leaves the root and
    comes back, names none, whatever file it reaches."""
    root = _sizes_repo(tmp_path)
    door = {"file": "src/window.py", "old": 'size("window")', "new": 'size("door")'}
    mutations = [{**door, "name": "no error", "raised_in": "src/sizes.py"},
                 {**door, "name": "a number", "new": 'size("wall")', "error": "KeyError", "raised_in": 5},
                 {**door, "name": "no such file", "new": 'size("roof")', "error": "KeyError", "raised_in": "src/gone.py"},
                 {**door, "name": "an absolute path", "new": 'size("hall")', "error": "KeyError",
                  "raised_in": str(root / "src" / "sizes.py")},
                 {**door, "name": "a path out and back", "new": 'size("yard")', "error": "KeyError", "raised_in": "../repo/src/sizes.py"}]
    assert mutate.main([str(_list(tmp_path, mutations)), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    err = capsys.readouterr().err
    assert "no error: raised_in: without error:" in err
    assert "a number: raised_in: 5 is not a path" in err
    assert "no such file: raised_in: no src/gone.py in the repository" in err
    assert f"an absolute path: raised_in: no {root / 'src' / 'sizes.py'} in the repository" in err
    assert "a path out and back: raised_in: no ../repo/src/sizes.py in the repository" in err
    assert not (tmp_path / "runs").exists()


def test_a_frame_that_is_no_file_of_the_repository_is_not_where_an_exception_was_raised(tmp_path, capsys):
    """A file read as UTF-8 that is not raises its UnicodeDecodeError in `<frozen codecs>`: where it was raised, as the
    repository sees it, is the line of the repository that read it."""
    root = _repo(tmp_path)
    (root / "src" / "window.txt").write_bytes(b"ab\xe9")
    (root / "src" / "window.py").write_text('from pathlib import Path\n\n\ndef limit():\n'
                                            '    return len(Path(__file__).with_name("window.txt").read_text(encoding="latin-1"))\n',
                                            encoding="utf-8")
    mutation = {"name": "the window read as UTF-8", "file": "src/window.py", "old": 'encoding="latin-1"', "new": 'encoding="utf-8"',
                "error": "UnicodeDecodeError"}
    code = mutate.main([str(_list(tmp_path, [mutation], ["tests/test_window.py"])), "--root", str(root), "--runs", str(tmp_path / "runs"),
                        "--focused-only"])
    (run,) = (tmp_path / "runs").iterdir()
    (result,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert result["raised"] == "src/window.py:5"
    assert code == 0, "raised in the mutation's file: not marked"


def test_a_list_with_a_mutation_that_changes_nothing_or_two_that_make_the_same_mutant_is_refused(tmp_path, capsys):
    """A mutation that leaves its file as it was, or one that makes the same file as another of the list (a mis-aligned
    copy of it), is refused. Two of the same `new` that make different files are not, nor the same text made of two
    files."""
    root = _repo(tmp_path)
    (root / "src" / "door.py").write_text(SOURCE, encoding="utf-8")
    mutations = [{"name": "unchanged", "file": "src/window.py", "old": "return 3", "new": "return 3"},
                 {"name": "four", "file": "src/window.py", "old": "return 3", "new": "return 4"},
                 {"name": "four again", "file": "src/window.py", "old": "3  # the", "new": "4  # the"},
                 {"name": "renamed", "file": "src/window.py", "old": "limit", "new": "lim"},
                 {"name": "comment renamed", "file": "src/window.py", "old": "window", "new": "lim"},
                 {"name": "a wider door", "file": "src/door.py", "old": "return 3", "new": "return 4"}]
    assert mutate.main([str(_list(tmp_path, mutations)), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    err = capsys.readouterr().err
    assert "unchanged: new is old, so the file is unchanged" in err and "four, four again: the same mutant of src/window.py" in err
    assert "renamed" not in err and "door" not in err
    assert not (tmp_path / "runs").exists()


def test_a_focused_test_that_does_not_exist_is_refused_before_any_file_is_touched(tmp_path, capsys):
    """pytest exits 4 on a path it cannot find, which a failed test's exit 1 must not be mistaken for."""
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py::test_limit", "tests/test_gone.py"])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    assert "focused: no tests/test_gone.py" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_a_caught_by_naming_a_test_that_does_not_exist_is_refused_before_any_file_is_touched(tmp_path, capsys):
    """A test file, a test of it, or a test with its parameters names one; a file, a test or a class it lacks does not."""
    root = _repo(tmp_path)
    named = {"a file": "tests/test_window.py", "a test": "tests/test_window.py::test_limit",
             "parameters": "tests/test_window.py::test_limit[wide]", "parameters holding ::": "tests/test_window.py::test_limit[a::b]",
             "no file": "tests/test_gone.py",
             "no test": "tests/test_window.py::test_width", "no class": "tests/test_window.py::TestWindow::test_limit"}
    mutations = [{"name": name, "file": "src/window.py", "old": "return 3", "new": f"return {k}", "caught_by": test}
                 for k, (name, test) in enumerate(named.items(), start=4)]
    assert mutate.main([str(_list(tmp_path, mutations)), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    problems = capsys.readouterr().err.removeprefix("ERROR: ").strip().split("; ")
    assert problems == ["no file: caught_by: no tests/test_gone.py", "no test: caught_by: no tests/test_window.py::test_width",
                        "no class: caught_by: no tests/test_window.py::TestWindow::test_limit"]
    assert not (tmp_path / "runs").exists()


def test_a_caught_by_that_is_not_text_is_refused(tmp_path, capsys):
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4", "caught_by": 3}]
    assert mutate.main([str(_list(tmp_path, mutations)), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    assert capsys.readouterr().err.strip() == "ERROR: a wider window: caught_by: no 3"


def test_tests_that_fail_without_a_mutation_stop_the_run_before_any_mutation(tmp_path, capsys):
    """Otherwise every mutation would count as caught by a test that fails anyway."""
    root = _repo(tmp_path)
    (root / "tests" / "test_window.py").write_text("from window import limit\n\n\ndef test_limit():\n    assert limit() == 4\n",
                                                   encoding="utf-8")
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 5"}],
                 ["tests/test_window.py"])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    assert "the focused tests exit 1 without a mutation (tests/test_window.py::test_limit)" in capsys.readouterr().err
    (run,) = (tmp_path / "runs").iterdir()
    assert not (run / "results.json").exists() and (run / "baseline.focused.log").is_file()
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE


def test_a_mutant_the_tests_cannot_run_against_is_an_error_not_a_catch(tmp_path, capsys):
    """A mutant that does not import stops pytest at collection (exit 2): no test failed on it, so nothing caught it."""
    root = _repo(tmp_path)
    broken = [{"name": "a broken module", "file": "src/window.py", "old": "return 3", "new": "return ("}]
    for focused in (["tests/test_window.py"], []):
        runs = tmp_path / f"runs-{len(focused)}"
        assert mutate.main([str(_list(tmp_path, broken, focused)), "--root", str(root), "--runs", str(runs)]) == 1
        (run,) = runs.iterdir()
        (r,) = json.loads((run / "results.json").read_text(encoding="utf-8"))
        assert (r["caught"], r["exit"], r["where"]) == (False, 2, "focused" if focused else "suite")
        assert "ERROR a broken module  (pytest exit 2" in capsys.readouterr().out
        assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE


def test_focused_only_runs_the_focused_tests_alone_and_a_mutation_they_miss_is_missed(tmp_path, capsys):
    """A failing test outside the focused ones stops a run that reads the whole suite; with --focused-only it is never run."""
    root = _repo(tmp_path)
    (root / "tests" / "test_elsewhere.py").write_text("def test_elsewhere():\n    assert False\n", encoding="utf-8")
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"},
                 {"name": "another comment", "file": "src/window.py", "old": "# the window", "new": "# a window"}]
    path = _list(tmp_path, mutations, ["tests/test_window.py"])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "whole")]) == 2
    assert "the whole suite exit 1 without a mutation" in capsys.readouterr().err
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--focused-only"]) == 1
    (run,) = (tmp_path / "runs").iterdir()
    results = json.loads((run / "results.json").read_text(encoding="utf-8"))
    assert [(r["mutation"], r["caught"], r["where"]) for r in results] == [("a wider window", True, "focused"),
                                                                          ("another comment", False, "focused")]
    assert sorted(p.name for p in run.iterdir()) == [
        "a_wider_window.focused.log", "another_comment.focused.log", "baseline.focused.log", "mutations.yaml", "pid", "results.json"], \
        "the focused tests' logs, and no run of the whole suite"
    assert "MISSED another comment  (focused)" in capsys.readouterr().out
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE


def test_a_mutation_in_scripts_runs_as_its_source_not_as_bytecode_cached_before_it(tmp_path):
    """Bytecode Python never checks against its source stands in for a mutant written within a second of the original."""
    root = _repo(tmp_path)
    (root / "scripts").mkdir()
    (root / "scripts" / "window.py").write_text(SOURCE, encoding="utf-8")
    (root / "pyproject.toml").write_text('[tool.pytest.ini_options]\npythonpath = ["scripts"]\n', encoding="utf-8")
    source = str(root / "scripts" / "window.py")
    py_compile.compile(source, cfile=importlib.util.cache_from_source(source), invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    path = _list(tmp_path, [{"name": "a wider window", "file": "scripts/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py"])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 0
    assert (root / "scripts" / "window.py").read_text(encoding="utf-8") == SOURCE


def test_focused_only_without_focused_tests_is_refused(tmp_path, capsys):
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--focused-only"]) == 2
    assert "--focused-only needs focused tests" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_a_list_this_python_does_not_satisfy_is_refused_before_any_file_is_touched_and_one_it_satisfies_runs(tmp_path, capsys):
    """`<3` no interpreter that runs this satisfies, and `>=3` every one does; the version is the one sys.version opens with."""
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}]
    path = _list(tmp_path, mutations, ["tests/test_window.py"])
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**data, "requires-python": "<3"}), encoding="utf-8")
    refused = mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")])
    err = capsys.readouterr().err
    untouched = (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE and not (tmp_path / "runs").exists()
    path.write_text(json.dumps({**data, "requires-python": ">=3"}), encoding="utf-8")
    run = mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")])
    assert refused == 2 and err == f"ERROR: {path} needs Python <3, this is {sys.version.split()[0]}\n"
    assert run == 0 and "1 of 1 caught" in capsys.readouterr().out
    assert untouched, "the refused list touched no file and made no run directory"


def _stand_in_python(tmp_path: Path, version: str, packages: list[str] | None = None) -> tuple[Path, Path]:
    """An interpreter for --python: asked its version (a -c that reads platform.python_version), it says `version`;
    asked its installed distributions (a -c that reads importlib.metadata's distributions), it says `packages`, one
    `name==version` a line, when they are given; any other run it logs, its arguments on a line, and hands to the
    interpreter that runs these tests."""
    log = tmp_path / "stand-in.log"
    script = tmp_path / "stand-in-python"
    listed = "\n".join(packages or [])
    distributions = f"  *distributions*) printf '%s\\n' '{listed}'; exit 0 ;;\n" if packages is not None else ""
    script.write_text(f"""#!/bin/sh
case "$*" in
  *python_version*) echo {version}; exit 0 ;;
{distributions}esac
echo "$*" >> {log}
exec {sys.executable} "$@"
""", encoding="utf-8")
    script.chmod(0o755)
    return script, log


@pytest.mark.skipif(sys.platform == "win32", reason="a stand-in interpreter is a shell script")
def test_a_list_this_python_does_not_satisfy_runs_its_pytest_under_the_python_given_when_that_one_satisfies_it(tmp_path, capsys):
    """`>=99` the interpreter that runs this does not take, and the stand-in, which says 99.0.0, does: the list runs, every
    pytest of it under the stand-in. Focused only, with a caught_by its alone run catches, the run makes three: the
    baseline's focused tests and its caught_by alone, then the mutation's alone run. `<3` neither takes, and the
    refusal names the stand-in's version."""
    root = _repo(tmp_path)
    mutations = [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4",
                  "caught_by": "tests/test_window.py::test_limit"}]
    path = _list(tmp_path, mutations, ["tests/test_window.py"])
    data = json.loads(path.read_text(encoding="utf-8"))
    python, log = _stand_in_python(tmp_path, "99.0.0")
    path.write_text(json.dumps({**data, "requires-python": ">=99"}), encoding="utf-8")
    argv = [str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--focused-only", "--python", str(python)]
    run = mutate.main(argv)
    assert run == 0 and "1 of 1 caught" in capsys.readouterr().out
    pytests = [line for line in log.read_text(encoding="utf-8").splitlines() if "-m pytest" in line] if log.exists() else []
    assert len(pytests) == 3, f"every pytest of the list ran under the interpreter given: {pytests}"
    path.write_text(json.dumps({**data, "requires-python": "<3"}), encoding="utf-8")
    refused = mutate.main(argv)
    assert refused == 2 and capsys.readouterr().err == f"ERROR: {path} needs Python <3, this is 99.0.0\n"


@pytest.mark.skipif(sys.platform == "win32", reason="a stand-in interpreter is a shell script")
def test_a_list_this_python_satisfies_runs_under_it_whatever_python_is_given(tmp_path, capsys):
    """`>=3` every interpreter takes: the list runs under the one running mutate.py, and the stand-in is asked its version
    alone, which it does not log."""
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py"])
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "requires-python": ">=3"}), encoding="utf-8")
    python, log = _stand_in_python(tmp_path, "99.0.0")
    run = mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--focused-only", "--python", str(python)])
    assert run == 0 and "1 of 1 caught" in capsys.readouterr().out
    assert not log.exists(), "no pytest ran under the interpreter given"


@pytest.mark.skipif(sys.platform == "win32", reason="a stand-in interpreter is a shell script")
def test_a_python_given_that_prints_no_version_is_a_usage_error_before_any_file_is_touched(tmp_path, capsys):
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py"])
    python, _ = _stand_in_python(tmp_path, "not-a-version")
    code = mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--python", str(python)])
    assert code == 2 and capsys.readouterr().err == f"ERROR: --python {python}: it prints no version: 'not-a-version'\n"
    assert not (tmp_path / "runs").exists(), "no run directory made"


@pytest.mark.skipif(sys.platform == "win32", reason="a stand-in interpreter is a shell script")
def test_a_python_given_whose_packages_are_not_its_locks_pins_is_refused_before_any_file_is_touched(tmp_path, capsys):
    """The stand-in says 99.0.0, so the lock is tools/dev-requirements-py990.txt; with no such file its packages are not
    checked, and one that holds no pin refuses it. A pin installed at another version and one not installed are named,
    in the lock's order; names compare as packaging normalises them, of two distributions of a name the first counts,
    and an installed distribution the lock does not pin is not named. Once its packages are the pins, the list runs."""
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py"])
    python, _ = _stand_in_python(tmp_path, "99.0.0", ["anthropic==1.12.0"])
    argv = [str(path), "--root", str(root), "--focused-only", "--python", str(python)]
    assert mutate.main([*argv, "--runs", str(tmp_path / "unchecked")]) == 0, "no lock of its version: not checked"
    assert "1 of 1 caught" in capsys.readouterr().out
    argv += ["--runs", str(tmp_path / "runs")]
    (root / "tools").mkdir()
    (root / "tools" / "dev-requirements-py990.txt").write_text("# a lock that pins nothing\n", encoding="utf-8")
    assert mutate.main(argv) == 2 and capsys.readouterr().err == (
        f"ERROR: --python {python}: dev-requirements-py990.txt holds no `name==version` pin\n")
    (root / "tools" / "dev-requirements-py990.txt").write_text(
        "# a lock\nanthropic==1.17.0 \\\n    --hash=sha256:aa\nAnnotated_Types==0.8.0 \\\n    --hash=sha256:bb\n"
        "missing-pkg==2.0 \\\n    --hash=sha256:cc\n", encoding="utf-8")
    _stand_in_python(tmp_path, "99.0.0", ["anthropic==1.12.0", "Annotated.Types==0.8.0", "extra==1.0", "anthropic==1.17.0"])
    code = mutate.main(argv)
    assert code == 2 and capsys.readouterr().err == (
        f"ERROR: --python {python}: its packages are not the ones tools/dev-requirements-py990.txt pins: anthropic "
        f"1.12.0, pinned 1.17.0; missing-pkg not installed, pinned 2.0. Rebuild it as docs/agents/pr-flow.md step 4 "
        f"says\n")
    untouched = (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE and not (tmp_path / "runs").exists()
    assert untouched, "no file touched and no run directory made"
    _stand_in_python(tmp_path, "99.0.0", ["anthropic==1.17.0", "Annotated.Types==0.8.0", "missing-pkg==2.0"])
    assert mutate.main(argv) == 0 and "1 of 1 caught" in capsys.readouterr().out


def test_python_is_refused_beside_lists_for_and_realign_which_run_no_pytest(tmp_path, capsys):
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}])
    for argv in (["--lists-for", "base"], [str(path), "--realign"]):
        with pytest.raises(SystemExit) as stop:
            mutate.main([*argv, "--root", str(root), "--python", sys.executable])
        assert stop.value.code == 2 and "--python runs a list's pytest" in capsys.readouterr().err, argv


def test_a_python_given_that_does_not_run_is_a_usage_error_before_any_file_is_touched(tmp_path, capsys):
    root = _repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py"])
    missing = tmp_path / "no-such-python"
    code = mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--python", str(missing)])
    assert code == 2 and capsys.readouterr().err.startswith(f"ERROR: --python {missing}: "), "a usage error naming it"
    untouched = (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE and not (tmp_path / "runs").exists()
    assert untouched, "no file touched and no run directory made"


@pytest.mark.skipif(sys.platform == "win32", reason="SIGKILL to a process group")
def test_a_mutant_left_by_a_killed_run_is_restored_before_the_next_run(tmp_path, capsys):
    """Killed, a run never reaches the finally that restores the file: the next one restores it from the run's copy."""
    root = _repo(tmp_path)
    test = (root / "tests" / "test_window.py").read_text(encoding="utf-8")
    running = tmp_path / "mutant-running"
    (root / "tests" / "test_window.py").write_text(
        "import time\nfrom pathlib import Path\nfrom window import limit\n\n\ndef test_limit():\n    if limit() != 3:\n"
        f"        Path({str(running)!r}).touch()\n        time.sleep(60)\n    assert limit() == 3\n", encoding="utf-8")
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 4"}],
                 ["tests/test_window.py"])
    args = [str(path), "--root", str(root), "--runs", str(tmp_path / "runs"), "--focused-only"]
    proc = subprocess.Popen([sys.executable, str(ROOT / "scripts" / "mutate.py"), *args], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 60
        while not running.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert running.exists(), "the focused test ran on the mutant"
    finally:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(30)
    (killed,) = (tmp_path / "runs").iterdir()
    assert "return 4" in (root / "src" / "window.py").read_text(encoding="utf-8"), "the mutant is left in place"
    assert (killed / "original" / "src" / "window.py").read_text(encoding="utf-8") == SOURCE
    (root / "tests" / "test_window.py").write_text(test, encoding="utf-8")
    assert mutate.main(args) == 0
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE
    assert f"restored src/window.py, left mutated by the run {killed}" in capsys.readouterr().out
    assert not (killed / "original").exists() and not (killed / "mutant").exists()


def _left(tmp_path: Path, root: Path, current: str, pid: int) -> Path:
    """A run that left src/window.py mutated, its copies kept, run by `pid`; the file now holding `current`."""
    run = tmp_path / "runs" / "20261022T000000000000Z"
    for kind, text in (("original", SOURCE), ("mutant", SOURCE.replace("return 3", "return 4"))):
        (run / kind / "src").mkdir(parents=True)
        (run / kind / "src" / "window.py").write_text(text, encoding="utf-8")
    (run / "pid").write_text(str(pid), encoding="utf-8")
    (root / "src" / "window.py").write_text(current, encoding="utf-8")
    return run


def _gone_pid() -> int:
    done = subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True, text=True, check=True)
    return int(done.stdout)


@pytest.mark.skipif(sys.platform == "win32", reason="mutate._alive takes every run for alive on Windows, where os.kill ends it")
def test_a_file_changed_since_a_killed_run_left_it_is_not_restored_and_no_run_starts(tmp_path, capsys):
    """Neither the original nor the mutant: someone edited it since, and restoring it would lose that edit."""
    root = _repo(tmp_path)
    edited = SOURCE.replace("return 3", "return 5")
    run = _left(tmp_path, root, edited, _gone_pid())
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 5", "new": "return 6"}])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    err = capsys.readouterr().err
    assert f"src/window.py is neither the original nor the mutant the run {run} left" in err
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == edited
    assert (run / "original" / "src" / "window.py").is_file(), "the copies stay until the file is sorted out"
    assert [p.name for p in (tmp_path / "runs").iterdir()] == [run.name], "no run starts"


def test_the_copies_of_a_run_still_going_are_left_to_it_and_no_run_starts(tmp_path, capsys):
    """Its copies are not a leftover: restoring the file under it would end its mutation for it."""
    root = _repo(tmp_path)
    mutant = SOURCE.replace("return 3", "return 4")
    run = _left(tmp_path, root, mutant, os.getpid())
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 4", "new": "return 5"}])
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    assert f"the run {run} is still going (pid {os.getpid()})" in capsys.readouterr().err
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == mutant


# --lists-for: the lists a change touches


def _touching_repo(tmp_path: Path) -> Path:
    """_git_repo with more modules, their tests and one list per way a change can touch a list, committed and tagged
    `base`."""
    root = _git_repo(tmp_path)
    for name in ("door", "wall", "gone"):
        (root / "src" / f"{name}.py").write_text(f"{name.upper()} = 1\n", encoding="utf-8")
        (root / "tests" / f"test_{name}.py").write_text(f"def test_{name}():\n    pass\n", encoding="utf-8")
    lists = {"a-file-committed": ("src/window.py", "tests/test_wall.py"),
             "b-focused-test": ("src/wall.py", "tests/test_door.py::test_door"),
             "c-itself": ("src/wall.py", "tests/test_wall.py"),
             "d-file-untracked": ("src/new.py", "tests/test_wall.py"),
             "e-file-deleted": ("src/gone.py", "tests/test_wall.py"),
             "f-untouched": ("src/wall.py", "tests/test_wall.py")}
    (root / "tests" / "mutations").mkdir()
    for name, (file, focused) in lists.items():
        mutation = {"name": name, "file": file, "caught_by": focused, "old": "1", "new": "2"}
        (root / "tests" / "mutations" / f"{name}.yaml").write_text(json.dumps({"focused": [focused], "mutations": [mutation]}),
                                                                    encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "lists")
    _git(root, "tag", "base")
    return root


def test_lists_for_names_each_list_a_change_touches_and_no_other(tmp_path, capsys):
    """A list is touched when the change, committed or not, untracked files included, changes the file of one of its
    mutations (also by deleting it), one of its focused test files (also named with `::`), or the list itself."""
    root = _touching_repo(tmp_path)
    (root / "src" / "window.py").write_text(SOURCE.replace("return 3", "return 4"), encoding="utf-8")
    _git(root, "commit", "-qam", "a wider window")  # committed
    (root / "tests" / "test_door.py").write_text("def test_door():\n    assert True\n", encoding="utf-8")  # not committed
    with (root / "tests" / "mutations" / "c-itself.yaml").open("a", encoding="utf-8") as f:
        f.write("\n")
    (root / "src" / "new.py").write_text("NEW = 1\n", encoding="utf-8")  # untracked
    (root / "src" / "gone.py").unlink()  # its lines only removed
    assert mutate.main(["--lists-for", "base", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == [f"tests/mutations/{name}.yaml" for name in
                                                    ("a-file-committed", "b-focused-test", "c-itself", "d-file-untracked",
                                                     "e-file-deleted")]


def test_lists_for_through_tests_names_only_the_lists_the_change_touches_through_a_focused_test_file(tmp_path, capsys):
    """With --through-tests, --lists-for names the lists the change touches through one of their focused test files,
    the change uncommitted, whatever else it touches of them (b-focused-test is touched by itself too), and not one
    touched only through a mutation's file or by the list itself."""
    root = _touching_repo(tmp_path)
    (root / "src" / "window.py").write_text(SOURCE.replace("return 3", "return 4"), encoding="utf-8")
    (root / "tests" / "test_door.py").write_text("def test_door():\n    assert True\n", encoding="utf-8")  # not committed
    for itself in ("b-focused-test", "c-itself"):
        with (root / "tests" / "mutations" / f"{itself}.yaml").open("a", encoding="utf-8") as f:
            f.write("\n")
    assert mutate.main(["--lists-for", "base", "--through-tests", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == ["tests/mutations/b-focused-test.yaml"]


def test_through_tests_is_given_only_beside_lists_for(tmp_path, capsys):
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 5"}])
    with pytest.raises(SystemExit):
        mutate.main([str(path), "--realign", "--through-tests", "--root", str(_git_repo(tmp_path))])
    assert "--through-tests applies only to --lists-for" in capsys.readouterr().err


def test_lists_for_prints_nothing_when_the_change_touches_no_list(tmp_path, capsys):
    root = _touching_repo(tmp_path)
    (root / "README.md").write_text("a file no list names\n", encoding="utf-8")
    assert mutate.main(["--lists-for", "base", "--root", str(root)]) == 0
    assert capsys.readouterr().out == ""


def test_a_list_or_lists_for_is_given_and_lists_for_alone_runs_no_mutation(tmp_path, capsys):
    root = _touching_repo(tmp_path)
    path = _list(tmp_path, [{"name": "a wider window", "file": "src/window.py", "old": "return 3", "new": "return 5"}])
    for argv, said in (([str(path), "--lists-for", "base"], "give a list, --lists-for BASE, --base BASE or --all"),
                       ([], "give a list, --lists-for BASE, --base BASE or --all"),
                       (["--lists-for", "base", "--focused-only"], "--lists-for runs no mutation"),
                       (["--lists-for", "base", "--only", "a wider window"], "--lists-for runs no mutation")):
        with pytest.raises(SystemExit) as stop:
            mutate.main([*argv, "--root", str(root)])
        assert stop.value.code == 2 and said in capsys.readouterr().err, argv
    assert not (root / "out").exists(), "no run starts"
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE


def test_lists_for_names_a_list_that_is_not_yaml_and_reads_one_that_is_not_a_mapping_as_naming_only_itself(tmp_path, capsys):
    """A list that is not YAML is named whatever the change, so its run says what is wrong with it; one that is YAML but
    holds no mapping names no file but itself."""
    root = _touching_repo(tmp_path)
    (root / "tests" / "mutations" / "g-not-yaml.yaml").write_text("focused: [unclosed\n", encoding="utf-8")
    (root / "tests" / "mutations" / "h-a-sequence.yaml").write_text("- src/wall.py\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "two odd lists")
    _git(root, "tag", "-f", "base")
    (root / "src" / "wall.py").write_text("WALL = 2\n", encoding="utf-8")
    assert mutate.main(["--lists-for", "base", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == [f"tests/mutations/{name}.yaml" for name in
                                                    ("b-focused-test", "c-itself", "f-untouched", "g-not-yaml")]  # each mutates src/wall.py


def test_lists_for_a_base_git_does_not_know_says_what_git_said(tmp_path, capsys):
    root = _touching_repo(tmp_path)
    assert mutate.main(["--lists-for", "no-such-base", "--root", str(root)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: git merge-base no-such-base HEAD: ") and "no-such-base" in err[len("ERROR: git merge-base"):]


def test_an_old_held_back_by_single_quotes_says_to_use_double_quotes_and_no_other_does(tmp_path, capsys):
    r"""In single quotes YAML keeps `\n` as a backslash and an `n`, so an `old` of several lines written there never
    matches; the refusal says so only when reading each `\n` as a newline makes it match once."""
    root = _repo(tmp_path)
    path = tmp_path / "quoted.yaml"
    path.write_text("mutations:\n"
                    "  - {name: two lines, file: src/window.py, old: 'def limit():\\n    return 3', new: 'def limit():\\n    return 4'}\n"
                    "  - {name: one line, file: src/window.py, old: 'return 9', new: 'return 4'}\n"
                    "  - {name: two wrong lines, file: src/window.py, old: 'def limit():\\n    return 9', new: 'x'}\n",
                    encoding="utf-8")
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    problems = capsys.readouterr().err.removeprefix("ERROR: ").strip().split("; ")
    hint = " (YAML keeps \\n as written in single quotes: write the value in double quotes)"
    assert problems == ["two lines: `old` occurs 0 times in src/window.py" + hint,
                        "one line: `old` occurs 0 times in src/window.py",
                        "two wrong lines: `old` occurs 0 times in src/window.py"]
    assert not (tmp_path / "runs").exists()


# --base: run every list a change touches, and sum them up


def _base_repo(tmp_path: Path) -> Path:
    """_git_repo with two more tests of window.py, a door module and its test, and three lists that load, committed and
    tagged `base`: a-window.yaml (two mutations of window.py: one caught where its caught_by does not name the catching
    test, one caught by a failure with no traceback), b-door.yaml (one mutation of door.py its test misses; the test
    leaves stray.txt each run) and c-wall.yaml (a mutation of wall.py)."""
    root = _git_repo(tmp_path)
    (root / "tests" / "test_window.py").write_text(
        "import pytest\nfrom window import limit\n\n\ndef test_limit():\n    assert limit() != 5\n\n\n"
        "def test_not_two():\n    if limit() == 2:\n        pytest.fail('two', pytrace=False)\n", encoding="utf-8")
    (root / "src" / "door.py").write_text("DOOR = 1\n", encoding="utf-8")
    (root / "tests" / "test_door.py").write_text("import door\n\n\ndef test_door():\n    open('stray.txt', 'w').close()\n",
                                                 encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1\n", encoding="utf-8")
    (root / "tests" / "test_wall.py").write_text("from wall import WALL\n\n\ndef test_wall():\n    assert WALL == 1\n",
                                                 encoding="utf-8")
    lists = {"a-window": ("tests/test_window.py",
                          [("a wider window", "src/window.py", "return 3", "return 5", "tests/test_wall.py::test_wall"),
                           ("a narrower window", "src/window.py", "return 3", "return 2", "tests/test_window.py::test_not_two")]),
             "b-door": ("tests/test_door.py", [("another door", "src/door.py", "DOOR = 1", "DOOR = 2", "tests/test_door.py::test_door")]),
             "c-wall": ("tests/test_wall.py", [("another wall", "src/wall.py", "WALL = 1", "WALL = 2", "tests/test_wall.py::test_wall")])}
    (root / "tests" / "mutations").mkdir()
    for name, (focused, made) in lists.items():
        mutations = [{"name": n, "file": f, "old": o, "new": w, "caught_by": c} for n, f, o, w, c in made]
        (root / "tests" / "mutations" / f"{name}.yaml").write_text(json.dumps({"focused": [focused], "mutations": mutations}),
                                                                    encoding="utf-8")
    (root / ".gitignore").write_text("out/\nscratch/\n.mara-tools/\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "lists")
    _git(root, "tag", "base")
    return root


def _commit(root: Path, msg: str = "change") -> None:
    _git(root, "add", ".")
    _git(root, "commit", "-qm", msg)


def test_base_runs_each_list_the_change_touches_focused_and_sums_up_their_lines_and_marks(tmp_path, capsys):
    """The lists are those --lists-for names; each runs as it does alone with --focused-only, and the summary gives each
    list's result line, then the marked catches, the catches with no `at:` and the left paths of all of them, then
    their totals."""
    root = _base_repo(tmp_path)
    (root / "src" / "window.py").write_text(SOURCE + "# a change\n", encoding="utf-8")
    (root / "tests" / "test_door.py").write_text(
        (root / "tests" / "test_door.py").read_text(encoding="utf-8") + "# a change\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--lists-for", "base", "--root", str(root)]) == 0
    listed = capsys.readouterr().out.splitlines()
    code = mutate.main(["--base", "base", "--root", str(root)])
    out = capsys.readouterr().out
    assert [line.removeprefix("== ") for line in out.splitlines() if line.startswith("== ")] == listed, "as --lists-for names"
    runs = sorted((root / "out" / "mutations").iterdir())
    assert len(runs) == 2 and all((run / "results.json").is_file() for run in runs)
    assert not any((run / "baseline.suite.log").exists() for run in runs), "focused: the whole suite never runs"
    summary = out[out.index("\nsummary\n") + 1:].splitlines()
    a, b = (f"tests/mutations/{name}.yaml" for name in ("a-window", "b-door"))
    assert summary[1].startswith(f"{a}: 2 of 2 caught; ") and summary[2].startswith(f"{b}: 0 of 1 caught; ")
    assert summary[3] == "marked:" and summary[4].startswith(f"{a}: CAUGHT a wider window  <- tests/test_window.py::test_limit")
    assert summary[4].endswith("  (expected tests/test_wall.py::test_wall, alone: passes)")
    assert summary[5:7] == ["caught with no at:",
                            f"{a}: CAUGHT a narrower window  <- tests/test_window.py::test_not_two"]
    assert summary[7:] == ["left:", f"{b}: LEFT stray.txt  (baseline)",
                           "2 lists, 0 skipped, 2 of 3 caught, 1 marked, 1 with no at:, 1 left"]
    assert code == 1, "b-door.yaml missed its mutation"


def test_base_exits_1_on_a_marked_catch_of_one_list_runs_and_sums_up_the_other_and_exits_2_on_a_failing_baseline(tmp_path, capsys):
    """a-window.yaml catches all, one catch marked; c-wall.yaml catches all, none marked. A baseline that fails as well
    (b-door.yaml's) makes it 2."""
    root = _base_repo(tmp_path)
    (root / "src" / "window.py").write_text(SOURCE + "# a change\n", encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1  # a change\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 1
    summary = capsys.readouterr().out.split("\nsummary\n")[1].splitlines()
    a, c = (f"tests/mutations/{name}.yaml" for name in ("a-window", "c-wall"))
    assert summary[0].startswith(f"{a}: 2 of 2 caught; ") and summary[1].startswith(f"{c}: 1 of 1 caught; ")
    assert summary[2] == "marked:" and summary[3].startswith(f"{a}: CAUGHT a wider window  <- tests/test_window.py::test_limit")
    assert summary[-1] == "2 lists, 0 skipped, 3 of 3 caught, 1 marked, 1 with no at:, 0 left"
    (root / "tests" / "test_door.py").write_text("import door\n\n\ndef test_door():\n    assert door.DOOR == 2\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2, "b-door.yaml's baseline fails"


def test_base_reprints_where_a_marked_catch_was_raised(tmp_path, capsys):
    root = _git_repo(tmp_path)
    (root / "src" / "window.py").write_text(SIZES_SOURCE, encoding="utf-8")
    (root / "tests" / "test_window.py").write_text(SIZES_TEST, encoding="utf-8")
    (root / "tests" / "mutations").mkdir()
    mutations = [{"name": "a plural size", "file": "src/window.py", "old": "SIZES[name]", "new": 'SIZES[name + "s"]',
                  "caught_by": "tests/test_window.py::test_limit"}]
    (root / "tests" / "mutations" / "sizes.yaml").write_text(json.dumps({"focused": ["tests/test_window.py"], "mutations": mutations}),
                                                             encoding="utf-8")
    (root / ".gitignore").write_text("out/\nscratch/\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "sizes")
    _git(root, "tag", "base")
    (root / "src" / "window.py").write_text(SIZES_SOURCE + "# a change\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 1
    out = capsys.readouterr().out
    summary = out[out.index("\nsummary\n") + 1:].splitlines()
    assert summary[2:] == ["marked:", "tests/mutations/sizes.yaml: CAUGHT a plural size  <- tests/test_window.py::test_limit  "
                                      "at: if limit() == 2:  raised: src/window.py:5  (KeyError)",
                           "1 lists, 0 skipped, 1 of 1 caught, 1 marked, 0 with no at:, 0 left"]


def test_base_refuses_a_list_that_does_not_load_before_any_file_is_touched(tmp_path, capsys):
    root = _base_repo(tmp_path)
    (root / "src" / "door.py").write_text("DOOR = 3\n", encoding="utf-8")  # b-door.yaml's old is now stale
    (root / "src" / "window.py").write_text(SOURCE + "# a change\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    err = capsys.readouterr().err
    assert "ERROR: tests/mutations/b-door.yaml: another door: `old` occurs 0 times in src/door.py" in err
    assert not (root / "out").exists(), "no list runs"
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE + "# a change\n"


def test_base_says_so_when_the_change_touches_no_list(tmp_path, capsys):
    root = _base_repo(tmp_path)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 0
    assert capsys.readouterr().out == "the change since base touches no mutation list\n"
    assert not (root / "out").exists()


def test_base_goes_on_past_a_list_whose_baseline_fails_and_exits_2(tmp_path, capsys):
    root = _base_repo(tmp_path)
    (root / "tests" / "test_door.py").write_text("def test_door():\n    assert False\n", encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1  # a change\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    summary = capsys.readouterr().out.split("\nsummary\n")[1].splitlines()
    assert summary[0].startswith("tests/mutations/b-door.yaml: ERROR: the focused tests exit 1 without a mutation")
    assert summary[1].startswith("tests/mutations/c-wall.yaml: 1 of 1 caught; ")
    assert summary[2:] == ["2 lists, 0 skipped, 1 of 1 caught, 0 marked, 0 with no at:, 0 left"], "b-door.yaml ran none"


def test_base_skips_a_list_this_python_does_not_satisfy_says_so_in_the_summary_and_the_skip_fails_nothing(tmp_path, capsys):
    root = _base_repo(tmp_path)
    path = root / "tests" / "mutations" / "b-door.yaml"
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "requires-python": "<3"}), encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1  # a change\n", encoding="utf-8")
    _commit(root)
    code = mutate.main(["--base", "base", "--root", str(root)])
    out = capsys.readouterr().out
    assert [line for line in out.splitlines() if line.startswith("== ")] == ["== tests/mutations/c-wall.yaml"]
    assert len(list((root / "out" / "mutations").iterdir())) == 1, "the skipped list made no run directory"
    summary = out.split("\nsummary\n")[1].splitlines()
    assert summary[0] == f"SKIP tests/mutations/b-door.yaml: needs Python <3, this is {sys.version.split()[0]}"
    assert summary[1].startswith("tests/mutations/c-wall.yaml: 1 of 1 caught; ")
    assert summary[2:] == ["1 lists, 1 skipped, 1 of 1 caught, 0 marked, 0 with no at:, 0 left"]
    assert code == 0, "b-door.yaml, which misses its mutation, did not run, and a skip fails nothing"


@pytest.mark.skipif(sys.platform == "win32", reason="a stand-in interpreter is a shell script")
def test_base_runs_a_list_this_python_does_not_satisfy_under_the_python_given_and_skips_none(tmp_path, capsys):
    root = _base_repo(tmp_path)
    path = root / "tests" / "mutations" / "b-door.yaml"
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "requires-python": ">=99"}), encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1  # a change\n", encoding="utf-8")
    _commit(root)
    python, log = _stand_in_python(tmp_path, "99.0.0")
    mutate.main(["--base", "base", "--root", str(root), "--python", str(python)])
    out = capsys.readouterr().out
    assert [line for line in out.splitlines() if line.startswith("== ")] == ["== tests/mutations/b-door.yaml",
                                                                          "== tests/mutations/c-wall.yaml"]
    assert not [line for line in out.split("\nsummary\n")[1].splitlines() if line.startswith("SKIP ")]
    assert log.exists() and "-m pytest" in log.read_text(encoding="utf-8"), "b-door.yaml's pytest ran under the interpreter given"


def test_base_gathers_a_catch_marked_for_another_error_than_its_mutation_names_and_not_one_that_ends_in_it(tmp_path, capsys):
    root = _base_repo(tmp_path)
    (root / "src" / "wall.py").write_text("WALL = {'w': 1}\n", encoding="utf-8")
    (root / "tests" / "test_wall.py").write_text("from wall import WALL\n\n\ndef test_wall():\n    assert WALL['w'] == 1\n", encoding="utf-8")
    made = [("another wall", "{'v': 1}"), ("a wider wall", "{'w': 2}")]
    mutations = [{"name": n, "file": "src/wall.py", "old": "{'w': 1}", "new": w, "error": "KeyError"} for n, w in made]
    (root / "tests" / "mutations" / "c-wall.yaml").write_text(json.dumps({"focused": ["tests/test_wall.py"], "mutations": mutations}),
                                                               encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 1
    summary = capsys.readouterr().out.split("\nsummary\n")[1].splitlines()
    assert summary[0].startswith("tests/mutations/c-wall.yaml: 2 of 2 caught; ")
    assert summary[1:] == ["marked:", "tests/mutations/c-wall.yaml: CAUGHT a wider wall  <- tests/test_wall.py::test_wall  "
                                      "at: assert WALL['w'] == 1  (AssertionError, not KeyError)",
                           "1 lists, 0 skipped, 2 of 2 caught, 1 marked, 0 with no at:, 0 left"]


def test_base_takes_no_list_and_neither_lists_for_nor_only_nor_focused_only(tmp_path, capsys):
    root = _base_repo(tmp_path)
    for argv in (["tests/mutations/a-window.yaml", "--base", "base"], ["--base", "base", "--lists-for", "base"],
                 ["--base", "base", "--only", "a wider window"], ["--base", "base", "--focused-only"]):
        with pytest.raises(SystemExit) as stop:
            mutate.main([*argv, "--root", str(root)])
        assert stop.value.code == 2 and "--base runs every list the change touches" in capsys.readouterr().err, argv
    assert not (root / "out").exists()


def test_all_runs_every_list_as_base_runs_the_lists_a_change_touches_even_one_no_change_touches(tmp_path, capsys):
    """With no change since `base`, --base runs no list; --all runs all three, sorted, focused, and sums them up as
    --base does: a-window.yaml's marked catch and catch with no at:, b-door.yaml's miss and left path, c-wall.yaml's
    catch."""
    root = _base_repo(tmp_path)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 0
    assert capsys.readouterr().out == "the change since base touches no mutation list\n"
    code = mutate.main(["--all", "--root", str(root)])
    out = capsys.readouterr().out
    a, b, c = (f"tests/mutations/{name}.yaml" for name in ("a-window", "b-door", "c-wall"))
    assert [line.removeprefix("== ") for line in out.splitlines() if line.startswith("== ")] == [a, b, c]
    assert not any((run / "baseline.suite.log").exists() for run in (root / "out" / "mutations").iterdir()), "focused"
    summary = out.split("\nsummary\n")[1].splitlines()
    assert summary[0].startswith(f"{a}: 2 of 2 caught; ")
    assert summary[1].startswith(f"{b}: 0 of 1 caught; ") and summary[2].startswith(f"{c}: 1 of 1 caught; ")
    assert summary[-1] == "3 lists, 0 skipped, 3 of 4 caught, 1 marked, 1 with no at:, 1 left"
    assert code == 1, "b-door.yaml missed its mutation"
    assert not mutate.git_status(root), "the worktree is gone and nothing is left"


def test_all_takes_no_list_and_neither_base_nor_lists_for_nor_only_nor_focused_only(tmp_path, capsys):
    root = _base_repo(tmp_path)
    for argv in (["tests/mutations/a-window.yaml", "--all"], ["--all", "--base", "base"], ["--all", "--lists-for", "base"],
                 ["--all", "--only", "a wider window"], ["--all", "--focused-only"]):
        with pytest.raises(SystemExit) as stop:
            mutate.main([*argv, "--root", str(root)])
        assert stop.value.code == 2 and "--all runs every list, focused" in capsys.readouterr().err, argv
    assert not (root / "out").exists()


def test_base_refuses_a_list_with_no_focused_tests_before_any_file_is_touched(tmp_path, capsys):
    root = _base_repo(tmp_path)
    path = root / "tests" / "mutations" / "c-wall.yaml"
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "focused": []}), encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    assert "ERROR: tests/mutations/c-wall.yaml: --base runs the focused tests alone, and the list names none" in capsys.readouterr().err
    assert not (root / "out").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="mutate._alive takes every run for alive on Windows, where os.kill ends it")
def test_base_restores_what_a_killed_run_left_before_it_reads_the_change(tmp_path, capsys):
    """A mutant a killed run left in src/window.py is not part of the change: a-window.yaml is not run."""
    root = _base_repo(tmp_path)
    (root / "tests" / "test_door.py").write_text(
        (root / "tests" / "test_door.py").read_text(encoding="utf-8") + "# a change\n", encoding="utf-8")
    _commit(root)
    _left(tmp_path, root, SOURCE.replace("return 3", "return 4"), _gone_pid())
    code = mutate.main(["--base", "base", "--root", str(root), "--runs", str(tmp_path / "runs")])
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE
    out = capsys.readouterr().out
    assert "== tests/mutations/b-door.yaml" in out and "a-window" not in out
    assert code == 1  # b-door.yaml misses its mutation


def _worktrees(root: Path) -> list[str]:
    return [line for line in subprocess.run(["git", "worktree", "list", "--porcelain"], cwd=root, capture_output=True,
                                            text=True, check=True).stdout.splitlines() if line.startswith("worktree ")]


def test_base_refuses_uncommitted_and_untracked_work_but_allows_ignored_files(tmp_path, capsys):
    root = _base_repo(tmp_path)
    (root / "src" / "wall.py").write_text("WALL = 1  # dirty\n", encoding="utf-8")
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    assert "src/wall.py" in capsys.readouterr().err and len(_worktrees(root)) == 1
    _git(root, "checkout", "--", "src/wall.py")
    (root / "tests" / "mutations" / "new.yaml").write_text("focused: []\nmutations: []\n", encoding="utf-8")
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    assert "tests/mutations/new.yaml" in capsys.readouterr().err and len(_worktrees(root)) == 1
    (root / "tests" / "mutations" / "new.yaml").unlink()
    (root / "out").mkdir()
    (root / "out" / "ignored.txt").write_text("ok\n", encoding="utf-8")
    assert mutate.main(["--base", "base", "--root", str(root)]) == 0
    assert len(_worktrees(root)) == 1


def test_base_runs_in_a_throwaway_worktree_leaving_root_untouched_and_removing_it_afterwards(tmp_path, monkeypatch):
    root = _base_repo(tmp_path)
    seen = tmp_path / "seen.txt"
    wall_text = "WALL = 1  # committed\n"
    (root / "src" / "wall.py").write_text(wall_text, encoding="utf-8")
    (root / "tests" / "test_wall.py").write_text(
        "import os\nfrom pathlib import Path\nfrom wall import WALL\n\n\ndef test_wall():\n"
        "    if Path(os.environ['ORIG_WALL']).read_text(encoding='utf-8') != 'WALL = 1  # committed\\n':\n"
        "        Path(os.environ['SEEN_MUTATED']).write_text('mutated', encoding='utf-8')\n"
        "    assert WALL == 1\n", encoding="utf-8")
    _commit(root)
    monkeypatch.setenv("ORIG_WALL", str(root / "src" / "wall.py"))
    monkeypatch.setenv("SEEN_MUTATED", str(seen))
    assert mutate.main(["--base", "base", "--root", str(root)]) == 0
    assert not seen.exists(), "root/src/wall.py was mutated in place during --base"
    assert len(_worktrees(root)) == 1
    assert not list((root / "scratch").glob("mutate-base-*"))
    assert len(list((root / "out" / "mutations").glob("*/results.json"))) == 1


def test_base_puts_worktree_src_first_on_pythonpath_for_child_processes(tmp_path, monkeypatch):
    root = _base_repo(tmp_path)
    poison = tmp_path / "poison"
    poison.mkdir()
    (poison / "wall.py").write_text("raise RuntimeError('imported poison package')\n", encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1\nif __name__ == '__main__':\n    print(WALL)\n", encoding="utf-8")
    (root / "tests" / "test_wall.py").write_text(
        "import subprocess, sys\n\n\ndef test_wall():\n"
        "    cp = subprocess.run([sys.executable, '-m', 'wall'], capture_output=True, text=True, check=True)\n"
        "    assert cp.stdout.strip() == '1'\n", encoding="utf-8")
    _commit(root)
    monkeypatch.setenv("PYTHONPATH", str(poison))
    assert mutate.main(["--base", "base", "--root", str(root)]) == 0


def test_base_links_mara_tools_into_the_worktree_and_leaves_roots_unchanged(tmp_path):
    root = _base_repo(tmp_path)
    (root / ".mara-tools").mkdir()
    marker = root / ".mara-tools" / "marker.txt"
    marker.write_text("locked-tools\n", encoding="utf-8")
    (root / "src" / "wall.py").write_text("WALL = 1  # tools\n", encoding="utf-8")
    (root / "tests" / "test_wall.py").write_text(
        "from pathlib import Path\nfrom wall import WALL\n\n\ndef test_wall():\n"
        "    assert (Path(__file__).resolve().parents[1] / '.mara-tools' / 'marker.txt').read_text() == 'locked-tools\\n'\n"
        "    assert WALL == 1\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 0
    assert marker.read_text(encoding="utf-8") == "locked-tools\n"
    assert len(_worktrees(root)) == 1


def test_base_removes_worktree_on_baseline_failure_exception_and_keyboard_interrupt(tmp_path, monkeypatch):
    root = _base_repo(tmp_path)
    (root / "tests" / "test_wall.py").write_text("def test_wall():\n    assert False\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    assert len(_worktrees(root)) == 1 and not list((root / "scratch").glob("mutate-base-*"))

    def boom(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(mutate, "run_mutation_list", boom)
    with pytest.raises(RuntimeError, match="boom"):
        mutate.main(["--base", "base", "--root", str(root)])
    assert len(_worktrees(root)) == 1 and not list((root / "scratch").glob("mutate-base-*"))

    def stop(*a, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(mutate, "run_mutation_list", stop)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 130
    assert len(_worktrees(root)) == 1 and not list((root / "scratch").glob("mutate-base-*"))


# --realign: a stale mutation's file moved to where its old now is


def test_a_stale_mutation_says_why_and_one_that_is_not_says_nothing(tmp_path):
    """A mutation is stale when its `old` does not occur exactly once in its file, or the file is gone; stale says why
    in the words load gives, the hint for single quotes included."""
    root = _repo(tmp_path)
    (root / "src" / "twice.py").write_text("A = 1\nB = 1\n", encoding="utf-8")
    (root / "src" / "lines.py").write_text("A = 1\nB = 2\n", encoding="utf-8")
    assert mutate.stale(root, {"file": "src/window.py", "old": "return 3"}) == ""
    assert mutate.stale(root, {"file": "src/window.py", "old": "return 4"}) == "`old` occurs 0 times in src/window.py"
    assert mutate.stale(root, {"file": "src/twice.py", "old": " = 1"}) == "`old` occurs 2 times in src/twice.py"
    assert mutate.stale(root, {"file": "src/gone.py", "old": "return 3"}) == "no file src/gone.py"
    assert mutate.stale(root, {"file": "src/lines.py", "old": "A = 1\\nB = 2"}) == (
        "`old` occurs 0 times in src/lines.py (YAML keeps \\n as written in single quotes: write the value in double quotes)")


MOVED_LIST = """\
# window mutations
focused: [tests/test_window.py]
mutations:
  - name: 'a wider window'   # single quotes
    file: src/window.py  # where it was
    caught_by: tests/test_window.py::test_limit
    old: 'return 3'
    new: 'return 4'
  - name: "a pane of two"
    file: "src/pane.py"
    old: "PANE = 1"
    new: "PANE = 2"
  - name: a block
    file: src/pane.py
    old: |-
      def frame():
          return 1
    new: |-
      def frame():
          return 0
"""


def _realign_repo(tmp_path: Path, mutations: str = MOVED_LIST) -> tuple[Path, Path]:
    """_git_repo with src/pane.py, and a list of it under tests/mutations/, committed; (the root, the list)."""
    root = _git_repo(tmp_path)
    (root / "src" / "pane.py").write_text("PANE = 1\n\n\ndef frame():\n    return 1\n", encoding="utf-8")
    (root / "tests" / "mutations").mkdir()
    path = root / "tests" / "mutations" / "window.yaml"
    path.write_text(mutations, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "a list")
    return root, path


def test_realign_moves_an_old_that_moved_unchanged_to_another_file_and_changes_only_its_file_line(tmp_path, capsys):
    """Every other byte of the list stays as it was: single and double quotes, a block, the comments."""
    root, path = _realign_repo(tmp_path)
    (root / "src" / "window.py").write_text("from sash import limit\n", encoding="utf-8")
    (root / "src" / "sash.py").write_text(SOURCE, encoding="utf-8")  # untracked, as it is before a commit
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == ["a wider window: src/window.py -> src/sash.py"]
    assert path.read_text(encoding="utf-8") == MOVED_LIST.replace("file: src/window.py  #", "file: src/sash.py  #")
    assert (root / "src" / "sash.py").read_text(encoding="utf-8") == SOURCE
    assert not (root / "out").exists(), "no run starts"


def test_realign_leaves_an_old_found_nowhere_twice_in_another_file_or_in_two_files_and_says_what_it_found(tmp_path, capsys):
    """Each is listed for a human with why it is stale, the hint for single quotes included, and what the search
    found; the list is left as it was, exit 1."""
    listed = MOVED_LIST.replace("old: 'return 3'", "old: 'return 3  # the window\\n'")
    root, path = _realign_repo(tmp_path, listed)
    (root / "src" / "pane.py").write_text("", encoding="utf-8")
    (root / "src" / "glass.py").write_text("PANE = 1\nPANE = 1\n", encoding="utf-8")
    for name in ("frames", "sash"):
        (root / "src" / f"{name}.py").write_text("def frame():\n    return 1\n", encoding="utf-8")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "a wider window: left: `old` occurs 0 times in src/window.py (YAML keeps \\n as written in single quotes: write the value in "
        "double quotes); found nowhere",
        "a pane of two: left: `old` occurs 0 times in src/pane.py; found 2 times in src/glass.py",
        "a block: left: `old` occurs 0 times in src/pane.py; found in src/frames.py, src/sash.py"]
    assert path.read_text(encoding="utf-8") == listed


def test_realign_leaves_a_move_that_would_make_the_same_mutant_as_another_mutation_and_names_it(tmp_path, capsys):
    """The other mutation may be of another list under tests/mutations/ or of this one; exit 1, the list as it was."""
    listed = MOVED_LIST + '  - name: the glass\n    file: src/glass.py\n    old: "PANE = 1"\n    new: "PANE = 2"\n'
    root, path = _realign_repo(tmp_path, listed)
    (root / "src" / "window.py").write_text("from sash import limit\n", encoding="utf-8")
    (root / "src" / "sash.py").write_text(SOURCE, encoding="utf-8")
    (root / "src" / "pane.py").write_text("def frame():\n    return 1\n", encoding="utf-8")
    (root / "src" / "glass.py").write_text("PANE = 1\n", encoding="utf-8")
    (root / "tests" / "mutations" / "sash.yaml").write_text(
        json.dumps({"mutations": [{"name": "the sash", "file": "src/sash.py", "old": "return 3", "new": "return 4"}]}),
        encoding="utf-8")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "a wider window: left: `old` occurs 0 times in src/window.py; moved to src/sash.py it makes the same mutant as "
        "tests/mutations/sash.yaml: the sash",
        "a pane of two: left: `old` occurs 0 times in src/pane.py; moved to src/glass.py it makes the same mutant as "
        "tests/mutations/window.yaml: the glass"]
    assert path.read_text(encoding="utf-8") == listed


def test_realign_moves_a_mutation_whose_file_was_deleted_and_leaves_the_lists_other_problems(tmp_path, capsys):
    """After a run that exits 0 no `old` of the list is stale; a caught_by that names no test is not --realign's."""
    listed = MOVED_LIST.replace("caught_by: tests/test_window.py::test_limit", "caught_by: tests/test_window.py::test_gone")
    root, path = _realign_repo(tmp_path, listed)
    _git(root, "mv", "src/window.py", "src/sash.py")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == ["a wider window: src/window.py -> src/sash.py"]
    assert path.read_text(encoding="utf-8") == listed.replace("file: src/window.py  #", "file: src/sash.py  #")
    with pytest.raises(ValueError) as refused:
        mutate.load(path, root)
    assert str(refused.value) == "a wider window: caught_by: no tests/test_window.py::test_gone"


def test_realign_with_only_moves_the_named_mutations_alone_and_runs_with_no_other_mode(tmp_path, capsys):
    root, path = _realign_repo(tmp_path)
    (root / "src" / "window.py").write_text("from sash import limit\n", encoding="utf-8")
    (root / "src" / "sash.py").write_text(SOURCE, encoding="utf-8")
    (root / "src" / "pane.py").write_text("def frame():\n    return 1\n", encoding="utf-8")
    (root / "src" / "glass.py").write_text("PANE = 1\n", encoding="utf-8")
    assert mutate.main([str(path), "--realign", "--only", "a pane of two", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == ["a pane of two: src/pane.py -> src/glass.py"]
    assert path.read_text(encoding="utf-8") == MOVED_LIST.replace('file: "src/pane.py"', 'file: "src/glass.py"')
    for argv in (["--base", "main"], ["--lists-for", "main"], ["--focused-only"], ["--runs", str(tmp_path / "runs")]):
        with pytest.raises(SystemExit) as stop:
            mutate.main([str(path), "--realign", *argv, "--root", str(root)])
        assert stop.value.code == 2 and "--realign runs no mutation" in capsys.readouterr().err, argv
    with pytest.raises(SystemExit) as stop:
        mutate.main(["--realign", "--root", str(root)])
    assert stop.value.code == 2 and "--realign needs a list" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == MOVED_LIST.replace('file: "src/pane.py"', 'file: "src/glass.py"')
    assert not (root / "out").exists() and not (tmp_path / "runs").exists(), "no run starts"


def test_realign_with_only_a_name_the_list_does_not_have_is_refused_and_moves_nothing(tmp_path, capsys):
    root, path = _realign_repo(tmp_path)
    (root / "src" / "window.py").write_text("from sash import limit\n", encoding="utf-8")
    (root / "src" / "sash.py").write_text(SOURCE, encoding="utf-8")
    assert mutate.main([str(path), "--realign", "--only", "a wider window", "--only", "no such", "--root", str(root)]) == 2
    out = capsys.readouterr()
    assert out.err == "ERROR: no mutation named no such\n" and out.out == ""
    assert path.read_text(encoding="utf-8") == MOVED_LIST


def test_realign_leaves_a_second_move_that_would_make_the_mutant_a_first_move_made(tmp_path, capsys):
    listed = ("mutations:\n"
              "  - {name: first, file: src/window.py, old: return 3, new: return 4}\n"
              "  - {name: second, file: src/door.py, old: return 3, new: return 4}\n")
    root, path = _realign_repo(tmp_path, listed)
    _git(root, "mv", "src/window.py", "src/sash.py")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "first: src/window.py -> src/sash.py",
        "second: left: no file src/door.py; moved to src/sash.py it makes the same mutant as tests/mutations/window.yaml: first"]
    assert path.read_text(encoding="utf-8") == listed.replace("file: src/window.py", "file: src/sash.py")


def test_realign_restores_a_mutant_a_killed_run_left_before_it_reads_the_code(tmp_path, capsys):
    """Left in place, the mutant would make the `old` it replaced look stale, and found nowhere."""
    root, path = _realign_repo(tmp_path)
    run = root / "out" / "mutations" / "20261022T000000000000Z"
    for kind, text in (("original", SOURCE), ("mutant", SOURCE.replace("return 3", "return 4"))):
        (run / kind / "src").mkdir(parents=True)
        (run / kind / "src" / "window.py").write_text(text, encoding="utf-8")
    (run / "pid").write_text(str(_gone_pid()), encoding="utf-8")
    (root / "src" / "window.py").write_text(SOURCE.replace("return 3", "return 4"), encoding="utf-8")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 0
    assert capsys.readouterr().out.splitlines() == [f"restored src/window.py, left mutated by the run {run}"]
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE
    assert path.read_text(encoding="utf-8") == MOVED_LIST


def test_realign_refuses_a_list_that_is_not_yaml_and_says_why(tmp_path, capsys):
    root, path = _realign_repo(tmp_path, "focused: [unclosed\n")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"ERROR: {path} is not YAML: ") and "line 2" in err, err
    assert path.read_text(encoding="utf-8") == "focused: [unclosed\n"


def test_realign_leaves_a_mutation_whose_file_is_written_as_a_block(tmp_path, capsys):
    """Only a plain or quoted `file:` value is rewritten in place; a block one is listed for a human, exit 1."""
    listed = MOVED_LIST.replace("file: src/window.py  # where it was", "file: >-\n      src/window.py")
    root, path = _realign_repo(tmp_path, listed)
    _git(root, "mv", "src/window.py", "src/sash.py")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "a wider window: left: no file src/window.py; found in src/sash.py, but its file: is a block, not plain or in quotes"]
    assert path.read_text(encoding="utf-8") == listed


@pytest.mark.parametrize("listed, key, lines", [
    (MOVED_LIST + "mutations: []\n", "mutations", (3, 21)),
    (MOVED_LIST.replace("    caught_by: tests/test_window.py::test_limit\n", "    file: src/sash.py\n"), "file", (5, 6))])
def test_realign_refuses_a_list_that_gives_a_key_twice(tmp_path, capsys, listed, key, lines):
    """YAML takes the last of two; the place of the value to rewrite would be read from the first."""
    root, path = _realign_repo(tmp_path, listed)
    _git(root, "mv", "src/window.py", "src/sash.py")
    assert mutate.main([str(path), "--realign", "--root", str(root)]) == 2
    assert capsys.readouterr().err == f"ERROR: {path}: `{key}` is given twice, on lines {lines[0]} and {lines[1]}\n"
    assert path.read_text(encoding="utf-8") == listed


def test_a_list_that_is_not_yaml_or_not_a_mapping_is_refused_naming_where(tmp_path, capsys):
    """A list whose YAML does not parse (an entry indented as its neighbours are not) is refused with the line and
    column the parser stopped at, or, for an error that names none, its message on one line; one that is not UTF-8,
    whose top level is no mapping (a list of mutations alone, a number), or whose focused or mutations is no list or a
    mutation no mapping, with what it is. All before any file is touched."""
    root = _repo(tmp_path)
    path = tmp_path / "mutations.yaml"
    path.write_text("mutations:\n  - name: a\n    file: src/window.py\n- name: b\n", encoding="utf-8")
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: not YAML: line 4, column 1: "), err
    assert "Traceback" not in err
    refused = []
    for text in ("- name: a\n  file: src/window.py\n", "[]\n", "0\n", "focused: tests\n", "mutations: {a: 1}\n",
                 "mutations: [a]\n", "a: \x07\n", "mutations: 5\n"):
        path.write_text(text, encoding="utf-8")
        assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2, text
        refused.append(capsys.readouterr().err)
    path.write_bytes(b"mutations: [\xff]\n")
    assert mutate.main([str(path), "--root", str(root), "--runs", str(tmp_path / "runs")]) == 2
    refused.append(capsys.readouterr().err)
    shape = "not a mapping of focused, mutations and requires-python\n"
    assert refused[:6] == [f"ERROR: the list's top level is a list, {shape}", f"ERROR: the list's top level is a list, {shape}",
                           f"ERROR: the list's top level is a int, {shape}", "ERROR: focused: a str, not a list\n",
                           "ERROR: mutations: a dict, not a list\n", "ERROR: mutations: 'a' is not a mapping\n"]
    assert refused[6].startswith("ERROR: not YAML: unacceptable character #x0007") and refused[6].count("\n") == 1, \
        "a reader's error, with no line to name, on one line"
    assert refused[7] == "ERROR: mutations: a int, not a list\n"
    assert refused[8] == "ERROR: not UTF-8: byte 12: invalid start byte\n"
    assert not (tmp_path / "runs").exists()
    assert (root / "src" / "window.py").read_text(encoding="utf-8") == SOURCE


def test_base_names_the_list_that_is_not_yaml(tmp_path, capsys):
    root = _base_repo(tmp_path)
    (root / "tests" / "mutations" / "b-door.yaml").write_text("mutations:\n  - name: a\n- name: b\n", encoding="utf-8")
    (root / "src" / "door.py").write_text("DOOR = 2\n", encoding="utf-8")
    _commit(root)
    assert mutate.main(["--base", "base", "--root", str(root)]) == 2
    assert "ERROR: tests/mutations/b-door.yaml: not YAML: line 3, column 1: " in capsys.readouterr().err
