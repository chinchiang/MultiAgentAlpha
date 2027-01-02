"""Bounded evidence reads and strict JSON decoding. Reading an ordinary file touches the filesystem."""

from __future__ import annotations

import json
import math
import os
import stat
from pathlib import Path
from typing import Any

from .bounded_json import check_depth


def read(path: Path, limit: int, *, private: bool = False) -> bytes:
    path = path.absolute()
    if path.resolve() != path:
        raise ValueError("unsafe file path")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("unsafe or oversized file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not os.path.samestat(st, before) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("file replaced or linked")
        if private and os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077):
            raise ValueError("unsafe private file")
        data = stream.read(limit + 1)
        end = os.fstat(stream.fileno())
    if len(data) > limit or len(data) != st.st_size or end.st_ctime_ns != st.st_ctime_ns or not os.path.samestat(st, path.lstat()):
        raise ValueError("file changed during read")
    return data


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON field")
        result[k] = v
    return result


def _finite(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite JSON value")
    return number


def loads(data: bytes | str) -> Any:
    raw = data.encode() if isinstance(data, str) else data
    check_depth(raw)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_float=_finite, parse_constant=_finite)


def configuration(text: str) -> Any:
    """Limit nesting before constructing configuration data. Reject aliases and duplicate fields."""
    import yaml

    class Unique(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            fields = super().construct_mapping(node, deep)
            if len(fields) != len(node.value):
                raise ValueError("duplicate YAML field")
            return fields

    if len(text) > 2 << 20:
        raise ValueError("configuration too large")
    depth = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.events.AliasEvent):
            raise ValueError("configuration aliases are disabled")
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
            if depth > 64:
                raise ValueError("excessive YAML nesting")
        if isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
    loader = Unique(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()
