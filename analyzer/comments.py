"""Keep comments when a function is rewritten.

``ast.unparse`` drops every comment.  This puts back the ones whose line survived the
rewrite unchanged: a full-line comment goes above the statement that followed it, a
trailing comment goes back on its statement.  Anything that cannot be placed with
certainty (its statement was rewritten, it sat inside a multi-line expression, it
closed the function) is returned, so the caller can say so instead of losing it silently.
"""
from __future__ import annotations

import ast
import io
import tokenize
from typing import List, Optional, Tuple


def _first_line(stmt: ast.stmt) -> str:
    return ast.unparse(stmt).splitlines()[0].strip()


def carry_over_comments(original: str, candidate: str) -> Tuple[str, List[str]]:
    """Return ``(candidate with comments restored, comments that could not be)``."""
    try:
        comments: List[Tuple[int, str, bool]] = []  # (row, text, on a line of its own)
        for tok in tokenize.generate_tokens(io.StringIO(original).readline):
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.string, not tok.line[: tok.start[1]].strip()))
        if not comments:
            return candidate, []
        stmts = sorted((n for n in ast.walk(ast.parse(original)) if isinstance(n, ast.stmt)),
                       key=lambda n: (n.lineno, n.col_offset))
        ast.parse(candidate)
    except (tokenize.TokenError, SyntaxError, ValueError):
        return candidate, []

    texts = [_first_line(s) for s in stmts]
    lines = candidate.splitlines()
    where = {}  # statement text -> line indexes in the candidate
    for i, line in enumerate(lines):
        where.setdefault(line.strip(), []).append(i)

    def candidate_line(stmt_index: int) -> Optional[int]:
        """Line of the candidate holding the same statement, if that is certain."""
        text = texts[stmt_index]
        occurrences = [j for j, t in enumerate(texts) if t == text]
        found = where.get(text, [])
        if len(found) != len(occurrences):
            return None
        return found[occurrences.index(stmt_index)]

    above: dict = {}  # candidate line -> comments to put above it
    trailing: dict = {}  # candidate line -> comment to append to it
    lost: List[str] = []
    for row, text, own_line in comments:
        if own_line:
            following = next((i for i, s in enumerate(stmts) if s.lineno > row), None)
            target = candidate_line(following) if following is not None else None
            if target is None:
                lost.append(text)
            else:
                above.setdefault(target, []).append(text)
        else:
            on_row = [i for i, s in enumerate(stmts) if s.lineno == row]
            if len(on_row) != 1:
                lost.append(text)
                continue
            stmt = stmts[on_row[0]]
            one_line = stmt.end_lineno == stmt.lineno or hasattr(stmt, "body")  # a header line like ``for x in y:``
            target = candidate_line(on_row[0]) if one_line else None
            if target is None or target in trailing:
                lost.append(text)
            else:
                trailing[target] = text

    out: List[str] = []
    for i, line in enumerate(lines):
        indent = line[: len(line) - len(line.lstrip())]
        out.extend(f"{indent}{c}" for c in above.get(i, []))
        out.append(f"{line}  {trailing[i]}" if i in trailing else line)
    restored = "\n".join(out) + ("\n" if candidate.endswith("\n") else "")
    return restored, lost
