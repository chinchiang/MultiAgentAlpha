"""Recovery journal and exchange reservations. Local filesystem and clock access, no network."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

DAY = 86400


def private_file(path: Path) -> None:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077)):
        raise ValueError("unsafe recovery file")


def create(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def connect(path: Path) -> sqlite3.Connection:
    private_file(path)
    for suffix in ("-journal", "-wal", "-shm"):
        side = path.with_name(path.name + suffix)
        if side.is_symlink() or side.exists():
            private_file(side)
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA secure_delete=ON")
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 16 << 20)
    return db


def key_for(path: Path, existing: bool) -> bytes:
    local = path.with_name("review.key")
    external = os.environ.get("MARA_RECOVERY_KEY_FILE")
    key = Path(external) if external else local
    if external and (not key.is_absolute() or key.resolve().is_relative_to(path.parent.resolve())):
        raise ValueError("use an absolute external recovery key")
    if not existing:
        if not external:
            create(local, secrets.token_bytes(32))
        create(path.with_name("started"), str(time.time()).encode())
        create(path, b"")
    private_file(path.with_name("started"))
    private_file(key)
    if key.stat().st_size != 32:
        raise ValueError("invalid recovery key")
    from .safe_input import read

    return read(key, 32, private=True)


def tag(key: bytes, value: str) -> str:
    return hmac.digest(key, value.encode(), "sha256").hex()


def inventory(db: sqlite3.Connection) -> str:
    rows = db.execute("SELECT key, checksum FROM journal WHERE key != 'usage' ORDER BY key")
    return hashlib.sha256(repr(list(rows)).encode()).hexdigest()


def reserve(path: Path, maximum: int, amount: int) -> bool:
    """Reserve estimated use across local workers."""
    return account(path, maximum, amount, 0)


def account(path: Path, maximum: int, amount: int, credit: int, *, day: int | None = None) -> bool:
    """Charge an attempt or settle one reservation, retaining failed attempts."""
    from .report.publication import _lock

    path = path.absolute()
    if path.resolve() != path or min(maximum, amount, credit) < 0:
        raise ValueError("unsafe budget path or charge")
    head = anchor(path, local=True)
    assert head is not None
    with _lock(head.parent):
        existing = path.exists()
        if not existing:
            if head.exists() or credit:
                raise ValueError("missing daily ledger")
            create(path, b"")
        with closing(connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS daily (day INTEGER PRIMARY KEY, amount INTEGER NOT NULL)")
            now = int(time.time() // DAY)
            day = now if day is None else day
            rows = dict(db.execute("SELECT day, amount FROM daily ORDER BY day"))
            if existing:
                require_head(head, hashlib.sha256(repr((maximum, rows)).encode()).hexdigest())
            if day > now or any(d > now or n < 0 for d, n in rows.items()) or credit > rows.get(day, 0):
                raise ValueError("invalid ledger or clock rollback")
            total = amount + rows.get(day, 0) - credit
            allowed = True
            if total > maximum:
                allowed = False
            if allowed or credit:
                rows[day] = total
                db.execute("INSERT OR REPLACE INTO daily VALUES (?, ?)", (day, total))
        checkpoint(head, hashlib.sha256(repr((maximum, rows)).encode()).hexdigest())
        return allowed


def anchor(path: Path, *, local: bool = False) -> Path | None:
    """Place a durable head in an independent directory, or beside a development ledger."""
    root = os.environ.get("MARA_STATE_DIR")
    if not root:
        return path.with_suffix(path.suffix + ".head") if local else None
    directory = Path(root)
    if not directory.is_absolute() or directory.resolve() != directory or directory == path.parent or not directory.is_dir():
        raise ValueError("unsafe state directory")
    st = directory.stat()
    if os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077):
        raise ValueError("unsafe state directory permissions")
    return directory / (hashlib.sha256(str(path.absolute()).encode()).hexdigest() + ".head")


def checkpoint(head: Path, value: str) -> None:
    stage = head.with_name(secrets.token_hex(16))
    create(stage, value.encode())
    stage.replace(head)
    if os.name == "posix":
        fd = os.open(head.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def require_head(head: Path, value: str) -> None:
    from .safe_input import read

    if not head.exists() or not hmac.compare_digest(read(head, 256, private=True), value.encode()):
        raise ValueError("state rollback or missing trusted head")


def cipher(key: bytes):
    from importlib import import_module

    try:
        aes = import_module("cryptography.hazmat.primitives.ciphers.aead").AESGCM
    except ImportError as exc:
        raise ValueError("encrypted recovery requires the security extra") from exc
    return aes(hmac.digest(key, b"MARA recovery AEAD v1", "sha256"))


def seal(key: bytes, context: str, data: str) -> str:
    import base64

    nonce = secrets.token_bytes(12)
    return base64.b64encode(nonce + cipher(key).encrypt(nonce, data.encode(), context.encode())).decode()


def unseal(key: bytes, context: str, data: str) -> str:
    import base64

    blob = base64.b64decode(data, validate=True)
    return cipher(key).decrypt(blob[:12], blob[12:], context.encode()).decode()


def validate_storage(directory: Path | None, target: Path, out: Path, daily: int | None, *, strict: bool) -> None:
    if directory is None and daily is None:
        return
    state = os.environ.get("MARA_STATE_DIR")
    if strict and not state:
        raise ValueError("blocking reviews require independent MARA_STATE_DIR")
    forbidden = [target.resolve(), out.resolve()]
    if directory:
        forbidden.append(directory.resolve())
    for name in ("MARA_STATE_DIR", "MARA_DAILY_LEDGER", "MARA_RECOVERY_KEY_FILE"):
        raw = os.environ.get(name)
        if raw:
            path = Path(raw)
            if path.resolve() != path or any(path.is_relative_to(base) for base in forbidden):
                raise ValueError(f"unsafe storage location for {name}")
