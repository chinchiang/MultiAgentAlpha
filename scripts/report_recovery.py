"""Copy one verified report publication to a fresh backup or recovery directory."""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.report.publication import PUBLICATION_FILE, REPORT_FILES, read_publication  # noqa: E402


def copy_publication(source: Path, destination: Path, expected: str | None) -> str:
    if source.is_symlink() or destination.resolve().is_relative_to(source.resolve()):
        raise ValueError("use independent directories")
    names = (*REPORT_FILES, PUBLICATION_FILE)
    if any((source / name).is_symlink() for name in names):
        raise ValueError("symlink in publication")
    record = read_publication(source)
    if record is None:
        raise ValueError("incomplete publication")
    manifest = (source / PUBLICATION_FILE).read_bytes()
    digest = hashlib.sha256(manifest).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("unexpected publication digest")
    destination.mkdir(mode=0o700)
    with TemporaryDirectory(dir=destination) as tmp:
        stage = Path(tmp)
        for name in names:
            path = source / name
            if path.is_file():
                (stage / name).write_bytes(path.read_bytes())
        if ((stage / PUBLICATION_FILE).read_bytes() != manifest or (source / PUBLICATION_FILE).read_bytes() != manifest
                or read_publication(stage) != record or read_publication(source) != record):
            raise ValueError("publication changed while copying")
        for name in names:
            if (stage / name).exists():
                os.replace(stage / name, destination / name)
    if read_publication(destination) != record:
        raise ValueError("copy failed validation")
    return digest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="operation", required=True)
    for operation in ("backup", "restore"):
        sub = actions.add_parser(operation)
        sub.add_argument("source", type=Path)
        sub.add_argument("destination", type=Path)
        if operation == "restore":
            sub.add_argument("--sha256", required=True)
    args = parser.parse_args()
    print(copy_publication(args.source, args.destination, getattr(args, "sha256", None)))


if __name__ == "__main__":
    main()
