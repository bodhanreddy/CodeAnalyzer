from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple


@dataclass
class BasicBlock:
    block_id: int
    label: str
    lines: List[int] = field(default_factory=list)
    successors: List[int] = field(default_factory=list)
    reachable: bool = True


@dataclass
class ControlFlowGraph:
    function_name: str
    blocks: Dict[int, BasicBlock] = field(default_factory=dict)
    unreachable_lines: List[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "function_name": self.function_name,
            "block_count": len(self.blocks),
            "unreachable_lines": sorted(set(self.unreachable_lines)),
            "blocks": [
                {
                    "id": b.block_id,
                    "label": b.label,
                    "lines": b.lines,
                    "successors": b.successors,
                    "reachable": b.reachable,
                }
                for b in self.blocks.values()
            ],
        }


def build_cfg(func_node: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str) -> ControlFlowGraph:
    """Build a conservative structured CFG for common Python statements.

    Branches, loops, break/continue, return/raise, try handlers, context
    managers and match cases are represented. Dynamic conditions remain
    conservative; only literal truth values are pruned.
    """
    cfg = ControlFlowGraph(function_name=qualname)
    counter = 0

    def new_block(label: str) -> BasicBlock:
        nonlocal counter
        block = BasicBlock(block_id=counter, label=label)
        cfg.blocks[counter] = block
        counter += 1
        return block

    def edge(source: BasicBlock, target: BasicBlock) -> None:
        if target.block_id not in source.successors:
            source.successors.append(target.block_id)

    entry = new_block("entry")
    exit_block = new_block("exit")

    # Each loop context is (continue target, break target).
    LoopTarget = Tuple[BasicBlock, BasicBlock]

    def mark_orphan(stmt: ast.stmt) -> None:
        # Preserve unreachable statements nested inside an unreachable if/loop/
        # try block as well. Do not descend into nested scopes: their bodies
        # are not executed merely by reaching the nested definition statement.
        stack = [stmt]
        while stack:
            current_stmt = stack.pop()
            orphan = new_block("unreachable")
            orphan.reachable = False
            line = getattr(current_stmt, "lineno", 0)
            if line:
                orphan.lines.append(line)
                cfg.unreachable_lines.append(line)
            if isinstance(current_stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for child in ast.iter_child_nodes(current_stmt):
                if isinstance(child, ast.stmt):
                    stack.append(child)

    def process_sequence(
        statements: Iterable[ast.stmt],
        current: Optional[BasicBlock],
        loops: Tuple[LoopTarget, ...] = (),
    ) -> Optional[BasicBlock]:
        curr = current
        for stmt in statements:
            if curr is None:
                mark_orphan(stmt)
                continue
            curr = process_statement(stmt, curr, loops)
        return curr

    def process_statement(
        stmt: ast.stmt,
        current: BasicBlock,
        loops: Tuple[LoopTarget, ...],
    ) -> Optional[BasicBlock]:
        if isinstance(stmt, (ast.Return, ast.Raise)):
            current.lines.append(stmt.lineno)
            edge(current, exit_block)
            return None

        if isinstance(stmt, ast.Break):
            current.lines.append(stmt.lineno)
            if loops:
                edge(current, loops[-1][1])
            return None

        if isinstance(stmt, ast.Continue):
            current.lines.append(stmt.lineno)
            if loops:
                edge(current, loops[-1][0])
            return None

        if isinstance(stmt, ast.If):
            current.lines.append(stmt.lineno)
            then_block = new_block("if_then")
            else_block = new_block("if_else")
            merge = new_block("if_merge")
            literal = isinstance(stmt.test, ast.Constant)
            truth = bool(stmt.test.value) if literal else None
            if truth is not False:
                edge(current, then_block)
            if truth is not True:
                edge(current, else_block)
            # Build both arms even for literal conditions so dead code is
            # represented in the graph; disconnected arms remain unreachable.
            then_end = process_sequence(stmt.body, then_block, loops)
            else_end = process_sequence(stmt.orelse, else_block, loops) if stmt.orelse else else_block
            if then_end is not None:
                edge(then_end, merge)
            if else_end is not None:
                edge(else_end, merge)
            return merge if then_end is not None or else_end is not None else None

        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            current.lines.append(stmt.lineno)
            header = new_block("loop_header")
            body = new_block("loop_body")
            natural_exit = new_block("loop_natural_exit")
            after = new_block("loop_exit")
            edge(current, header)

            is_while = isinstance(stmt, ast.While)
            literal = is_while and isinstance(stmt.test, ast.Constant)
            truth = bool(stmt.test.value) if literal else None
            if truth is not False:
                edge(header, body)
            if truth is not True:
                edge(header, natural_exit)

            body_end = process_sequence(stmt.body, body, loops + ((header, after),))
            if body_end is not None:
                edge(body_end, header)

            if stmt.orelse:
                else_end = process_sequence(stmt.orelse, natural_exit, loops)
                if else_end is not None:
                    edge(else_end, after)
            else:
                edge(natural_exit, after)
            return after

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            current.lines.append(stmt.lineno)
            body = new_block("with_body")
            after = new_block("with_exit")
            edge(current, body)
            body_end = process_sequence(stmt.body, body, loops)
            if body_end is not None:
                edge(body_end, after)
            return after

        if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            current.lines.append(stmt.lineno)
            body = new_block("try_body")
            merge = new_block("try_merge")
            edge(current, body)
            body_end = process_sequence(stmt.body, body, loops)
            if body_end is not None:
                if stmt.orelse:
                    else_block = new_block("try_else")
                    edge(body_end, else_block)
                    else_end = process_sequence(stmt.orelse, else_block, loops)
                    if else_end is not None:
                        edge(else_end, merge)
                else:
                    edge(body_end, merge)
            for handler in stmt.handlers:
                handler_block = new_block("except_handler")
                edge(current, handler_block)
                handler_end = process_sequence(handler.body, handler_block, loops)
                if handler_end is not None:
                    edge(handler_end, merge)
            merge_reached = any(merge.block_id in b.successors for b in cfg.blocks.values())
            if stmt.finalbody:
                final_block = new_block("finally")
                edge(current, final_block)  # a finally block runs even if every path returns or raises
                if merge_reached:
                    edge(merge, final_block)
                final_end = process_sequence(stmt.finalbody, final_block, loops)
                return final_end if merge_reached else None
            return merge if merge_reached else None

        if isinstance(stmt, ast.Match):
            current.lines.append(stmt.lineno)
            merge = new_block("match_merge")
            case_blocks: List[BasicBlock] = []
            for case in stmt.cases:
                block = new_block("match_case")
                case_blocks.append(block)
                edge(current, block)
                end = process_sequence(case.body, block, loops)
                if end is not None:
                    edge(end, merge)
            exhaustive = any(
                isinstance(c.pattern, ast.MatchAs)
                and c.pattern.name is None
                and c.pattern.pattern is None
                and c.guard is None
                for c in stmt.cases
            )
            if not exhaustive:
                edge(current, merge)
            return merge

        current.lines.append(getattr(stmt, "lineno", 0))
        return current

    end_block = process_sequence(func_node.body, entry)
    if end_block is not None:
        edge(end_block, exit_block)

    reachable: Set[int] = set()
    stack = [entry.block_id]
    while stack:
        block_id = stack.pop()
        if block_id in reachable:
            continue
        reachable.add(block_id)
        stack.extend(cfg.blocks[block_id].successors)

    for block_id, block in cfg.blocks.items():
        block.reachable = block_id in reachable
        if not block.reachable:
            for line in block.lines:
                if line and line not in cfg.unreachable_lines:
                    cfg.unreachable_lines.append(line)

    cfg.unreachable_lines = sorted(set(cfg.unreachable_lines))
    return cfg


# The taint engine lives in taint.py; re-exported here for backwards compatibility.
from .taint import TaintFinding, analyze_taint_in_file

__all__ = ["BasicBlock", "ControlFlowGraph", "TaintFinding", "analyze_taint_in_file", "build_cfg"]
