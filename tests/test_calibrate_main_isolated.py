"""Every test that runs scripts/calibrate.py gives it a MARA workspace (GLOSSARY.md) and a report path of its own, so
that a mutant of one of its main's refusals cannot write calib/ or docs/calibration-<date>.md into this checkout (#767).

A function of a test file (a test, a helper, or a def nested in either, each read alone) runs calibrate.py when its body
calls calibrate.main(), or makes a call named one of SUBPROCESS (run, Popen, check_output, check_call) one of whose
positional arguments holds a string constant ending in "calibrate.py". Such a function, in its own body:
  - has a workspace of its own: it makes a call named setenv whose first argument is "MARA_HOME" (monkeypatch's sets
    os.environ, which a subprocess given no env= inherits), a call named chdir, or a call of tests/live_reports.py's
    calibrate_live; or, for a subprocess, gives it an env= that holds the string "MARA_HOME";
  - gives a report path: the string "--report" occurs in it, or it calls calibrate_live.
The scan does not read the values given (a MARA_HOME of this checkout passes), a subprocess's env= and cwd= other than
the above, a workspace set by a fixture or by a helper other than calibrate_live, nor an async def. Nor does it see
calibrate.py run another way: main called other than as calibrate.main() (another name for the module, a dotted name, or
main imported by name), a subprocess call of another name (subprocess.call), or another script that starts calibrate.py.
It reads each test file's syntax tree, not the tests as they run. Pure, except that
test_every_test_that_runs_calibrate_py_gives_it_a_workspace_and_a_report_of_its_own reads the files of tests/."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _calls(node: ast.AST) -> list[ast.Call]:
    return [n for n in ast.walk(node) if isinstance(n, ast.Call)]


def _strings(node: ast.AST) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _callee_in(call: ast.Call, *names: str) -> bool:
    """Whether the last part of the name `call` calls (`f` of `f(…)`, `attr` of `x.attr(…)`) is one of `names`."""
    f = call.func
    return (f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else "") in names


def _is_main(call: ast.Call) -> bool:
    f = call.func
    return isinstance(f, ast.Attribute) and f.attr == "main" and isinstance(f.value, ast.Name) and f.value.id == "calibrate"


SUBPROCESS = ("run", "Popen", "check_output", "check_call")


def _is_script(call: ast.Call) -> bool:
    return _callee_in(call, *SUBPROCESS) and any(s.endswith("calibrate.py") for arg in call.args for s in _strings(arg))


def _own_workspace(call: ast.Call) -> bool:
    if _callee_in(call, "calibrate_live", "chdir"):
        return True
    if _is_script(call) and any(k.arg == "env" and "MARA_HOME" in _strings(k.value) for k in call.keywords):
        return True
    return (_callee_in(call, "setenv") and bool(call.args) and isinstance(call.args[0], ast.Constant)
            and call.args[0].value == "MARA_HOME")


def _unisolated(source: str, name: str = "<source>") -> list[str]:
    """Each function of `source` that runs calibrate.py with no workspace or no report path of its own, as
    `<name>:<line> <function>: lacks <what>`, in the order of the source; the module's docstring gives the rule."""
    found = []
    for fn in ast.walk(ast.parse(source)):
        if not isinstance(fn, ast.FunctionDef):
            continue
        calls = _calls(fn)
        if not any(_is_main(c) or _is_script(c) for c in calls):
            continue
        lacks = [what for what, held in (("a workspace", any(_own_workspace(c) for c in calls)),
                                         ("a report path", "--report" in _strings(fn) or any(_callee_in(c, "calibrate_live") for c in calls)))
                 if not held]
        if lacks:
            found.append(f"{name}:{fn.lineno} {fn.name}: lacks {' and '.join(lacks)}")
    return found


ISOLATED = '''
def test_a(tmp_path, monkeypatch):
    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["calibrate", "--report", str(tmp_path / "r.md")])
    calibrate.main()

def test_b(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["calibrate", "--report", "r.md"])
    calibrate.main()

def test_c(tmp_path, monkeypatch):
    calibrate_live(tmp_path, monkeypatch, [])
    calibrate.main()

def test_d(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "calibrate.py"), "--report", "r.md"],
                   env={**os.environ, "MARA_HOME": str(tmp_path)})

def test_e():
    calibrate.render(runs=[])
'''


@pytest.mark.parametrize(("source", "found"), [
    (ISOLATED, []),
    ('def test_x(tmp_path, monkeypatch):\n    monkeypatch.setattr(sys, "argv", ["calibrate", "--report", "r.md"])\n'
     "    calibrate.main()\n", ["<source>:1 test_x: lacks a workspace"]),
    ('def test_y(tmp_path, monkeypatch):\n    monkeypatch.setenv("MARA_HOME", str(tmp_path))\n    calibrate.main()\n',
     ["<source>:1 test_y: lacks a report path"]),
    ('def test_z(monkeypatch):\n    monkeypatch.setenv("OTHER", "x")\n    calibrate.main()\n',
     ["<source>:1 test_z: lacks a workspace and a report path"]),
    ('def test_s(tmp_path):\n    subprocess.run([sys.executable, str(ROOT / "scripts" / "calibrate.py"), "--report", "r.md"],'
     ' cwd=ROOT)\n', ["<source>:1 test_s: lacks a workspace"]),
], ids=["isolated", "no workspace", "no report", "neither", "a subprocess with no workspace"])
def test_the_scan_names_each_test_that_runs_calibrate_py_without_a_workspace_or_a_report_of_its_own(source, found):
    assert _unisolated(source) == found


def test_every_test_that_runs_calibrate_py_gives_it_a_workspace_and_a_report_of_its_own():
    found = [problem for path in sorted((ROOT / "tests").glob("**/*.py"))
             for problem in _unisolated(path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix())]
    assert found == [], ("a mutant of one of calibrate.py main's refusals would write into this checkout (the rule is "
                         "tests/test_calibrate_main_isolated.py's docstring):\n  " + "\n  ".join(found))
