"""Pure checks for counterevidence in a verified quote (docs/adr/0011-claim-identity.md)."""

from __future__ import annotations

import ast
import re

INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def visible(text: str) -> str:
    return INVISIBLE.sub(lambda m: ascii(m[0])[1:-1], text)


def contradicts(file: str, line: str, title: str, cwe: str) -> bool:
    """Flag a narrow set of explicit contradictions for human review, without inferring safety."""
    if not file.endswith(".py") or len(line) > 8192:
        return False
    try:
        nodes = list(ast.walk(ast.parse(line.strip())))
    except (SyntaxError, ValueError, RecursionError):
        return False
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", "")
        if cwe == "CWE-78" and re.search(r"shell\s*=\s*true", title, re.I) and any(
                k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
            return True
        if cwe == "CWE-89" and name in {"execute", "executemany"} and len(node.args) > 1:
            query = node.args[0]
            if isinstance(query, ast.Constant) and isinstance(query.value, str) and ("?" in query.value or "%s" in query.value):
                return True
        if cwe == "CWE-502" and name == "safe_load" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            return node.func.value.id == "yaml"
    return False
