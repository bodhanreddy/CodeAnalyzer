"""Resolve local names back to what they were imported as.

``import os as o`` and ``from os import system as s`` both end up calling
``os.system``; rules that look at call names must see that, or a rename hides the
call.  Matching is by name only: the resolver does not know which scope a name
lives in, and an import anywhere in the file counts.
"""
from __future__ import annotations

import ast
from typing import Dict, Tuple


def import_aliases(tree: ast.AST) -> Dict[str, str]:
    """Map each name an import binds to the dotted name it stands for.

    ``import os`` and ``import os.path`` bind ``os`` to itself and are not listed.
    Relative imports map to a dotted name that starts with ``.``, so they can
    never be mistaken for a library function of the same name.
    """
    aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            for item in node.names:
                if item.name != "*":
                    joiner = "" if module.endswith(".") else "."
                    aliases[item.asname or item.name] = f"{module}{joiner}{item.name}"
    return aliases


def resolve_name(name: str, aliases: Dict[str, str]) -> str:
    """``o.system`` -> ``os.system`` when ``o`` was imported as an alias of ``os``."""
    head, dot, rest = name.partition(".")
    target = aliases.get(head)
    if target is None:
        return name
    if target.startswith("builtins."):
        target = target[len("builtins."):]
    return f"{target}{dot}{rest}"


def name_variants(name: str, aliases: Dict[str, str]) -> Tuple[str, ...]:
    """The name as written, then as imported (when different).

    Tables of known names (sinks, sources, sanitizers) are checked against both, so
    ``from flask import request`` still matches ``request.args``.
    """
    resolved = resolve_name(name, aliases)
    return (name,) if resolved == name else (name, resolved)
