"""Verify an offline wheelhouse against a single-platform lock and installation. Reads files, never imports wheels."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath


def inventory(folder: Path, locked: dict, roots: list[str]) -> dict:
    from mara.safe_input import read

    pending = {digest: name for name, (_, hashes) in locked.items() for digest in hashes}
    checked: dict[str, dict] = {}
    for wheel in sorted(folder.glob("*.whl")):
        if wheel.is_symlink() or not wheel.is_file() or wheel.stat().st_size > 256 << 20:
            raise ValueError("unsafe wheel path or size")
        raw = read(wheel, 256 << 20)
        digest = hashlib.sha256(raw).hexdigest()
        name = pending.get(digest)
        if not name or name in checked:
            raise ValueError("unknown or duplicate wheel")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            if len(members) > 50000 or sum(m.file_size for m in members) > 1 << 30 or any(m.file_size > 128 << 20 for m in members):
                raise ValueError("wheel resource limit exceeded")
            names = {m.filename for m in members}
            records = [n for n in names if n.endswith(".dist-info/RECORD")]
            if len(records) != 1 or len(names) != len(members):
                raise ValueError("ambiguous wheel RECORD")
            record = records[0]
            package = record.split(".dist-info/")[0]
            identity = re.sub(r"[-_.]+", "-", name).lower() + "-" + locked[name][0]
            if package.lower().replace("_", "-") != identity:
                raise ValueError("wheel identity mismatch")
            rows = list(csv.reader(io.StringIO(archive.read(record).decode())))
            if len(rows) != len(names) or {r[0] for r in rows if len(r) == 3} != names:
                raise ValueError("incomplete wheel RECORD")
            for rel, sha, size in rows:
                if rel == record:
                    continue
                path = PurePosixPath(rel)
                if path.is_absolute() or ".." in path.parts or "\\" in rel or ":" in rel or str(path) != rel:
                    raise ValueError("unsafe member path")
                data = archive.read(rel)
                expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
                if sha != "sha256=" + expected or size != str(len(data)):
                    raise ValueError("wheel RECORD hash mismatch")
                paths = [Path(root) / rel for root in roots]
                if path.parts[0].endswith(".data"):
                    if len(path.parts) < 3 or path.parts[1] != "scripts":
                        raise ValueError("unsupported relocated wheel file")
                    paths = [Path(sys.executable).parent.joinpath(*path.parts[2:])]
                    if data.startswith(b"#!python\n"):
                        data = b"#!" + sys.executable.encode() + data[8:]
                found = [p for p in paths if p.is_file() and not p.is_symlink() and p.resolve() == p.absolute()]
                if len(found) != 1 or found[0].stat().st_size != len(data) or read(found[0], len(data)) != data:
                    raise ValueError(f"installed wheel payload differs: {rel}")
            checked[name] = dict(sha256=digest, files=len(rows) - 1)
    if set(checked) != set(locked):
        raise ValueError("wheelhouse does not cover lock")
    return checked
