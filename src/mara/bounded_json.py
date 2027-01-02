"""Pure nesting bound before parsing untrusted repository and model JSON."""

from __future__ import annotations

import re

_MARKS = re.compile(rb'["\\{}\[\]]')


def check_depth(data: bytes) -> None:
    depth = 0
    quoted = False
    skip = -1
    for match in _MARKS.finditer(data):
        if match.start() == skip:
            continue
        token = match[0]
        if token == b'"':
            quoted = not quoted
        elif quoted:
            if token == b"\\":
                skip = match.end()
        elif token in (b"[", b"{"):
            depth += 1
            if depth > 128:
                raise ValueError("excessive JSON nesting")
        elif token in (b"]", b"}"):
            depth -= 1
            if depth < 0:
                return  # the decoder rejects the stray closing delimiter
