from __future__ import annotations

import dis
import types
from dataclasses import dataclass
from typing import Dict, Optional


@dataclass
class BytecodeProfile:
    function_name: str
    instruction_count: int
    global_loads: int
    calls: int
    list_allocs: int

    def to_dict(self) -> Dict[str, int | str]:
        return {
            "function_name": self.function_name,
            "instruction_count": self.instruction_count,
            "global_loads": self.global_loads,
            "calls": self.calls,
            "list_allocs": self.list_allocs,
        }


def _find_code_object(code: types.CodeType, name: str) -> Optional[types.CodeType]:
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            if const.co_name == name:
                return const
            nested = _find_code_object(const, name)
            if nested is not None:
                return nested
    return None


def profile_bytecode(code_str: str, func_name: str) -> BytecodeProfile:
    """Profile compiled bytecode without executing module-level project code."""
    short_name = func_name.split(".")[-1]
    try:
        module_code = compile(code_str, "<bytecode_prof>", "exec")
        function_code = _find_code_object(module_code, short_name)
    except (SyntaxError, ValueError, TypeError):
        function_code = None

    if function_code is None:
        return BytecodeProfile(short_name, 0, 0, 0, 0)

    instrs = list(dis.get_instructions(function_code))
    global_loads = sum(1 for item in instrs if item.opname in {"LOAD_GLOBAL", "LOAD_DEREF"})
    calls = sum(1 for item in instrs if "CALL" in item.opname)
    list_allocs = sum(1 for item in instrs if item.opname in {"BUILD_LIST", "LIST_APPEND"})
    return BytecodeProfile(short_name, len(instrs), global_loads, calls, list_allocs)
