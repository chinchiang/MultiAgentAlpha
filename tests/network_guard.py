"""The network guard (GLOSSARY.md): in the process that installs it, a connection to a host other than the loopback
(IPv4 127.0.0.0/8, IPv6 ::1 and an IPv4-mapped address of the first, the name localhost), and a lookup by
socket.getaddrinfo (as create_connection and urllib make it) of a name other than localhost, fail with
NetworkGuardError, whose message says a test reached the network and names the host. Unix-domain sockets pass; so does
a lookup by another function (gethostbyname), which no code here makes.

tests/conftest.py installs it in the pytest process and writes the sitecustomize that installs it in the Python children
that inherit PYTHONPATH (tests/SEAMS.md, "The network guard"). The standard library alone, as such a child imports this
file by its path, with nothing of tests/ on sys.path. Not pure: install() replaces socket.socket.connect and connect_ex,
and socket.getaddrinfo."""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path

# the functions the guard stands in front of, as they were before install()
_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_getaddrinfo = socket.getaddrinfo


class NetworkGuardError(OSError):
    """An OSError, as a failed connection or lookup is: code that handles a host it cannot reach (urllib's URLError
    wraps it) goes on as it would offline, with nothing sent."""


def _host_text(host: object) -> str | None:
    """`host` as text: a str as it is, bytes decoded (a byte that is not ASCII replaced); None for anything else."""
    if isinstance(host, (bytes, bytearray)):
        return bytes(host).decode("ascii", "replace")
    return host if isinstance(host, str) else None


def is_loopback(host: object) -> bool:
    """Whether `host` (a name or an address, str or bytes) is the loopback: localhost, an IPv4 address in 127.0.0.0/8,
    ::1, or an IPv4-mapped IPv6 address of the first (a trailing dot, a case and an IPv6 zone aside)."""
    text = _host_text(host)
    if text is None:
        return False
    name = text.rstrip(".").lower()
    if name == "localhost":
        return True
    try:
        address = ipaddress.ip_address(name.partition("%")[0])
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or (mapped is not None and mapped.is_loopback)


def _refuse(host: object) -> NetworkGuardError:
    text = _host_text(host)
    return NetworkGuardError(f"a test reached the network: {repr(host) if text is None else text}")


def _check(sock: socket.socket, address: object) -> None:
    if sock.family in (socket.AF_INET, socket.AF_INET6):
        host = address[0] if isinstance(address, tuple) and address else address
        if not is_loopback(host):
            raise _refuse(host)


def connect(self, address):
    _check(self, address)
    return _connect(self, address)


def connect_ex(self, address):
    _check(self, address)
    return _connect_ex(self, address)


def getaddrinfo(host, *args, **kwargs):
    if host is not None and not is_loopback(host):
        raise _refuse(host)
    return _getaddrinfo(host, *args, **kwargs)


for _guarded in (connect, connect_ex, getaddrinfo):
    _guarded.network_guard = True  # type: ignore[attr-defined]


def install() -> None:
    """Put the guard in front of socket.socket.connect, connect_ex and socket.getaddrinfo, once: a second install, of
    this module or of another copy of this file (a pytest child's conftest after its sitecustomize), changes nothing."""
    if getattr(socket.socket.connect, "network_guard", False):
        return
    socket.socket.connect = connect  # type: ignore[method-assign]
    socket.socket.connect_ex = connect_ex  # type: ignore[method-assign]
    socket.getaddrinfo = getaddrinfo


def write_sitecustomize(directory: Path) -> Path:
    """Make `directory` and write there a sitecustomize.py that imports this file by its path and installs the guard: a
    Python started with `directory` on PYTHONPATH runs it before its own code. `directory`."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "sitecustomize.py").write_text(
        "import importlib.util\n"
        f"_spec = importlib.util.spec_from_file_location('mara_network_guard', {str(Path(__file__).resolve())!r})\n"
        "_guard = importlib.util.module_from_spec(_spec)\n"
        "_spec.loader.exec_module(_guard)\n"
        "_guard.install()\n", encoding="utf-8")
    return directory
