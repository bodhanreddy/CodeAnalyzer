"""Dependence-guided context retrieval with explanations and a budget.

``retrieve_context`` answers "what must a reader see to understand this value (or line) of
this function?".  It runs the interprocedural slicer (``interprocedural_analyzer.py``) and
returns, instead of whole functions, the statements on a dependence path, grouped by function,
each with the reason it is there.  Everything that was considered and left out is listed with
its reason (``excluded``), and everything that could not be decided is listed too
(``uncertain``).

What this deliberately is not: there is no similarity search, embedding, or learned retrieval
(DraCo/GraphCoder-style retrieval and DyRetriever are not implemented), and it does not try to
find callers that depend on the target.  It only follows what the target's value depends on.
``slice --retrieval slice`` uses it to narrow the callee code of the prompt (opt-in); the
default ``slice`` and ``--prompt`` output is unchanged.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from .context_reducer import _estimate_tokens, resolve_symbol
from .dependency_graph import DependencyGraph
from .models import ContextSlice
from .interprocedural_analyzer import InterproceduralAnalyzer, InterproceduralSlice, Note
from .procedure_summaries import SummaryTable, compute_summaries


@dataclass
class IncludedFunction:
    key: str
    qualname: str
    file_path: str
    lines: List[int]
    reasons: List[str]
    depth: int
    code: str
    tokens: int


@dataclass
class ExcludedFunction:
    key: str
    qualname: str
    reason: str


@dataclass
class RetrievalResult:
    target: str
    criterion: str
    included: List[IncludedFunction] = field(default_factory=list)
    excluded: List[ExcludedFunction] = field(default_factory=list)
    uncertain: List[Note] = field(default_factory=list)
    dropped_args: List[Note] = field(default_factory=list)
    tokens: int = 0
    token_budget: Optional[int] = None

    @property
    def included_keys(self) -> List[str]:
        return [f.key for f in self.included]

    def render(self) -> str:
        parts: List[str] = []
        for f in self.included:
            parts.append(f"# {f.qualname}  ({Path(f.file_path).name}) - {'; '.join(dict.fromkeys(f.reasons))}\n{f.code}")
        return "\n\n".join(parts)

    def to_dict(self) -> dict:
        return {
            "target": self.target, "criterion": self.criterion, "tokens": self.tokens,
            "token_budget": self.token_budget,
            "included": [{"function": f.qualname, "file": f.file_path, "lines": f.lines,
                          "reasons": list(dict.fromkeys(f.reasons)), "depth": f.depth, "tokens": f.tokens}
                         for f in self.included],
            "excluded": [{"function": e.qualname, "reason": e.reason} for e in self.excluded],
            "uncertain": [{"site": n.site_id, "callee": n.callee, "reason": n.reason} for n in self.uncertain],
            "dropped_args": [{"site": n.site_id, "reason": n.reason} for n in self.dropped_args],
        }


def _render_lines(path: str, def_line: int, lines: List[int]) -> str:
    try:
        src = re.split(r"\r\n|\r|\n", Path(path).read_text(encoding="utf-8"))  # not str.splitlines(): U+2028 etc.
    except (OSError, UnicodeDecodeError):
        return ""
    wanted = sorted(set(lines) | {def_line})
    out: List[str] = []
    prev: Optional[int] = None
    for n in wanted:
        if not 1 <= n <= len(src):
            continue
        if prev is not None and n > prev + 1:
            indent = len(src[n - 1]) - len(src[n - 1].lstrip())
            out.append(" " * indent + "...")
        out.append(src[n - 1])
        prev = n
    return "\n".join(out)


def retrieve_context(graph: DependencyGraph, symbol: str, line: Optional[int] = None,
                     variables: Optional[Set[str]] = None, max_depth: int = 3,
                     token_budget: Optional[int] = None, table: Optional[SummaryTable] = None
                     ) -> RetrievalResult:
    """Context for ``symbol`` (its return value, or ``line``), with reasons and a token budget."""
    key = resolve_symbol(graph, symbol)
    analyzer = InterproceduralAnalyzer(graph, table or compute_summaries(graph))
    sl: InterproceduralSlice = analyzer.slice(key, line=line, variables=variables, max_depth=max_depth)

    def build(fs) -> IncludedFunction:
        fn = graph.symbols[fs.key]
        code = _render_lines(fn.file_path, fn.start_line, fs.lines)
        return IncludedFunction(fs.key, fn.qualname, fn.file_path, fs.lines, fs.reasons, fs.depth,
                                code, _estimate_tokens(code))

    included = sorted((build(f) for f in sl.functions.values()), key=lambda f: (f.depth, f.qualname))
    excluded: List[ExcludedFunction] = []
    skipped_reason: Dict[str, str] = {}
    for n in sl.skipped:
        if n.callee:
            skipped_reason.setdefault(n.callee, n.reason)

    if token_budget is not None:
        total = sum(f.tokens for f in included)
        while total > token_budget and len(included) > 1:
            victim = max((f for f in included if f.key != key), key=lambda f: (f.depth, f.tokens), default=None)
            if victim is None:
                break
            included.remove(victim)
            total -= victim.tokens
            excluded.append(ExcludedFunction(victim.key, victim.qualname,
                                             f"dropped to fit the {token_budget}-token budget (depth {victim.depth})"))
        if total > token_budget:
            sl.uncertain.append(Note(key, None, f"the target alone (~{total} tokens) is larger than the "
                                                f"{token_budget}-token budget; nothing more could be dropped"))
    kept = {f.key for f in included}
    callees, _ = graph.get_transitive_dependencies(key, max_depth=max_depth)
    for c in callees:
        if c in kept or any(e.key == c for e in excluded):
            continue
        excluded.append(ExcludedFunction(
            c, graph.symbols[c].qualname,
            skipped_reason.get(c, "not on a dependence path to the requested value")))
    return RetrievalResult(
        key, f"line {line}" if line is not None else "return value", included, excluded,
        sl.uncertain, sl.dropped_args, sum(f.tokens for f in included), token_budget)


_DEPS_HEADING = "# Dependencies (functions called by the target)"


def apply_retrieval(ctx: ContextSlice, graph: DependencyGraph, max_depth: int = 2) -> ContextSlice:
    """Replace the whole-function dependency block of ``ctx`` with dependence-guided excerpts.

    The target function stays complete (a fix or review task must see all of it); only the
    code it calls is narrowed to what the target's return value depends on.  Callees that were
    left out are listed under ``excluded["not_on_dependence_path"]`` so the prompt says so.
    """
    target_key = f"{ctx.target_file}::{ctx.target_symbol}"
    res = retrieve_context(graph, target_key, max_depth=max_depth)
    deps = [f for f in res.included if f.key != target_key]
    blocks = [
        f"# [DEPENDENCY] {f.qualname}  {Path(f.file_path).name}:{f.lines[0] if f.lines else ''}"
        f" - {'; '.join(dict.fromkeys(f.reasons))}\n{f.code}" for f in deps
    ]
    old_text = ctx.sections.get("dependencies")
    if old_text is not None:
        old_block = f"{_DEPS_HEADING}\n{old_text}"
        new_block = f"{_DEPS_HEADING}\n" + "\n\n".join(blocks) if blocks else ""
        code = ctx.sliced_code.replace(old_block + "\n\n", new_block + ("\n\n" if blocks else ""), 1)
        if code == ctx.sliced_code:
            code = ctx.sliced_code.replace(old_block, new_block, 1)
        ctx.sliced_code = code
        if blocks:
            ctx.sections["dependencies"] = "\n\n".join(blocks)
        else:
            ctx.sections.pop("dependencies", None)
    kept_names = {ctx.target_symbol} | {f.qualname for f in deps}
    dropped_names = sorted(n for n in ctx.included_symbols if n not in kept_names)
    ctx.included_symbols = [n for n in ctx.included_symbols if n in kept_names]
    ctx.issues = [i for i in ctx.issues if i.symbol not in dropped_names]
    ctx.excluded = dict(ctx.excluded)
    ctx.excluded["not_on_dependence_path"] = dropped_names
    ctx.sliced_chars = len(ctx.sliced_code)
    ctx.sliced_lines = ctx.sliced_code.count("\n") + 1
    ctx.sliced_est_tokens = _estimate_tokens(ctx.sliced_code)
    if ctx.original_chars:
        ctx.reduction_pct = round(100 * (1 - ctx.sliced_chars / ctx.original_chars), 1)
    return ctx
