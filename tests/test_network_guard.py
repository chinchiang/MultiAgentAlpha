"""The network guard (GLOSSARY.md, tests/conftest.py, tests/network_guard.py): whoever starts pytest, a test that
connects to a host other than the loopback, or looks up a name other than localhost, fails at the guard, which names
the host; so does a Python child that inherits the test's environment. The outer test runs pytest as a child, with the
suite's conftest loaded as a plugin, over a test of its own, and reads what that test wrote (tests/SEAMS.md, "The
network guard"). The addresses it reaches for are reserved for documentation (192.0.2.0/24, RFC 5737; 2001:db8::/32,
RFC 3849) and the names are under .invalid (RFC 6761): with the guard on, nothing is sent; a mutant that lets one
through sends it where nothing answers, and gives up after a short timeout."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

INNER = '''
import json, os, socket, subprocess, sys
from pathlib import Path

TIMEOUT = 2  # what a let-through connection waits for before it gives up


def _outcome(call):
    """What `call` ended in: the guard's refusal by its message, a connection, or the error of one let through."""
    try:
        call()
    except Exception as e:
        return f"{type(e).__name__}: {e}"
    return "connected"


def _connect(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT)
        s.connect(address)


def _connect_ex(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT)
        if code := s.connect_ex(address):
            raise OSError(code, os.strerror(code))


def test_what_a_test_reaches(tmp_path):
    seen = {}
    seen["an address"] = _outcome(lambda: _connect(socket.AF_INET, ("192.0.2.1", 80)))
    seen["an IPv6 address, by connect_ex"] = _outcome(lambda: _connect_ex(socket.AF_INET6, ("2001:db8::1", 80, 0, 0)))
    seen["a name, looked up"] = _outcome(lambda: socket.create_connection(("mara-test.invalid", 80), timeout=TIMEOUT).close())
    seen["a name, connected to"] = _outcome(lambda: _connect(socket.AF_INET, ("mara-test.invalid", 80)))
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        seen["the loopback"] = _outcome(lambda: socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT).close())
        seen["localhost"] = _outcome(lambda: socket.create_connection(("localhost", port), timeout=TIMEOUT).close())
    if hasattr(socket, "AF_UNIX"):
        path = str(tmp_path / "s")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(path)
            server.listen()
            seen["a Unix socket"] = _outcome(lambda: _connect(socket.AF_UNIX, path))
    child = subprocess.run([sys.executable, "-c", "import socket; s = socket.socket(); s.settimeout(2); "
                            "s.connect(('192.0.2.1', 80))"], capture_output=True, text=True, timeout=60)
    seen["a Python child"] = [child.returncode, (child.stderr.strip().splitlines() or [""])[-1]]
    Path(os.environ["GUARD_TEST_OUT"]).write_text(json.dumps(seen))
'''


def _what_a_test_reaches(tmp_path: Path) -> dict:
    """Run INNER as a test of its own under the suite's conftest, in the environment of this process but for
    PYTHONPATH, which holds this checkout's src/ and root alone (so the child pytest's guard is its conftest's, not one
    it inherits from this process); what the test wrote it reached."""
    (tmp_path / "test_inner.py").write_text(INNER, encoding="utf-8")
    out = tmp_path / "reached.json"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT)]), "GUARD_TEST_OUT": str(out)}
    cp = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.conftest",
                         "--rootdir", str(tmp_path), str(tmp_path / "test_inner.py")],
                        cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    assert cp.returncode == 0, cp.stdout[-2000:] + cp.stderr[-2000:]
    return json.loads(out.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def reached(tmp_path_factory):
    return _what_a_test_reaches(tmp_path_factory.mktemp("network-guard"))


REFUSED = "NetworkGuardError: a test reached the network: "


def test_a_test_that_connects_to_an_address_other_than_the_loopback_fails_at_the_guard_naming_it(reached):
    assert (reached["an address"], reached["an IPv6 address, by connect_ex"]) == (REFUSED + "192.0.2.1", REFUSED + "2001:db8::1")


def test_a_test_that_looks_up_or_connects_to_a_name_other_than_localhost_fails_at_the_guard_naming_it(reached):
    assert (reached["a name, looked up"], reached["a name, connected to"]) == (REFUSED + "mara-test.invalid",
                                                                               REFUSED + "mara-test.invalid")


def test_a_test_connects_to_the_loopback_by_address_and_by_localhost(reached):
    assert (reached["the loopback"], reached["localhost"]) == ("connected", "connected")


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="no Unix-domain sockets here")
def test_a_test_connects_to_a_unix_socket(reached):
    assert reached["a Unix socket"] == "connected"


def test_a_python_child_that_inherits_the_environment_of_a_test_is_refused_the_same_way(reached):
    code, last_line = reached["a Python child"]
    name, _, message = last_line.partition(": ")  # the exception's qualified name: the child imports the guard by path
    assert (code, name.rpartition(".")[2] + ": " + message) == (1, REFUSED + "192.0.2.1")
