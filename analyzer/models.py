from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Category(str, Enum):
    DEFECT = "defect"
    SECURITY = "security"
    OPTIMIZATION = "optimization"
    COMPLEXITY = "complexity"


# A function is a complexity hotspot when it crosses ANY of these limits.  Shared
# by the rule engine and the summary metrics so the two can never disagree.
HOTSPOT_CYCLOMATIC = 10
HOTSPOT_COGNITIVE = 25
HOTSPOT_NESTING = 5
HOTSPOT_LINES = 100


@dataclass
class Issue:
    rule_id: str
    title: str
    description: str
    category: Category
    severity: Severity
    file_path: str
    line: int
    end_line: Optional[int] = None
    symbol: Optional[str] = None
    suggestion: Optional[str] = None
    requires_ai: bool = False
    evidence: Dict[str, Any] = field(default_factory=dict)
    snippet: Optional[str] = None  # the flagged source line, so a reader need not open the file
    confidence: str = "medium"  # low | medium | high - see confidence.py

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line": self.line,
            "end_line": self.end_line,
            "symbol": self.symbol,
            "suggestion": self.suggestion,
            "requires_ai": self.requires_ai,
            "evidence": self.evidence,
            "snippet": self.snippet,
            "confidence": self.confidence,
        }


@dataclass
class FunctionInfo:
    name: str
    qualname: str
    file_path: str
    start_line: int
    end_line: int
    args: List[str] = field(default_factory=list)
    calls: Set[str] = field(default_factory=set)
    assigned_vars: Set[str] = field(default_factory=set)
    used_vars: Set[str] = field(default_factory=set)
    loop_vars: Set[str] = field(default_factory=set)  # for/comprehension targets (not dead stores)
    cyclomatic_complexity: int = 1
    cognitive_complexity: int = 0
    max_nesting_depth: int = 0
    is_async: bool = False
    decorators: List[str] = field(default_factory=list)
    source: str = ""  # def..end, WITHOUT decorators (what the verifier executes)
    full_source: str = ""  # decorators included (what a reader/AI needs)
    source_start_line: int = 0  # file line on which full_source starts


@dataclass
class ClassInfo:
    name: str
    file_path: str
    start_line: int
    end_line: int
    bases: List[str] = field(default_factory=list)
    methods: List[str] = field(default_factory=list)
    source: str = ""


@dataclass
class GlobalInfo:
    """A module-level assignment (constant, config dict, compiled regex, ...)."""

    name: str
    file_path: str
    line: int
    end_line: int
    source: str
    refs: Set[str] = field(default_factory=set)  # other names its value reads


@dataclass
class ImportInfo:
    module: str
    names: List[str] = field(default_factory=list)
    alias: Optional[str] = None
    bound_names: List[str] = field(default_factory=list)
    line: int = 0
    is_from: bool = False
    explicit_reexports: List[str] = field(default_factory=list)  # `import x as x` / `from m import y as y`
    level: int = 0  # leading dots of a relative import (``from ..a import b`` is 2)


@dataclass
class FileASTInfo:
    file_path: str
    module_name: str
    source: str
    lines_of_code: int
    imports: List[ImportInfo] = field(default_factory=list)
    functions: Dict[str, FunctionInfo] = field(default_factory=dict)
    classes: Dict[str, ClassInfo] = field(default_factory=dict)
    global_vars: Set[str] = field(default_factory=set)
    global_defs: Dict[str, GlobalInfo] = field(default_factory=dict)
    parse_error: Optional[str] = None


@dataclass
class ContextSlice:
    target_symbol: str
    target_file: str
    included_symbols: List[str]
    included_files: List[str]
    relevant_imports: List[str]
    issues: List[Issue]
    sliced_code: str
    original_chars: int
    sliced_chars: int
    original_lines: int
    sliced_lines: int
    original_est_tokens: int
    sliced_est_tokens: int
    reduction_pct: float
    # --- completeness / transparency (all optional so older callers still work)
    included_globals: List[str] = field(default_factory=list)
    included_classes: List[str] = field(default_factory=list)
    call_sites: List[Dict[str, Any]] = field(default_factory=list)
    excluded: Dict[str, Any] = field(default_factory=dict)
    sections: Dict[str, str] = field(default_factory=dict)  # name -> text, for prompt building
    contract: Dict[str, Any] = field(default_factory=dict)  # observable behavior of the target

    def to_dict(self) -> Dict[str, Any]:
        return {
            "included_globals": self.included_globals,
            "included_classes": self.included_classes,
            "call_sites": self.call_sites,
            "excluded": self.excluded,
            "contract": self.contract,
            "target_symbol": self.target_symbol,
            "target_file": self.target_file,
            "included_symbols": self.included_symbols,
            "included_files": self.included_files,
            "relevant_imports": self.relevant_imports,
            "issues": [i.to_dict() for i in self.issues],
            "original_chars": self.original_chars,
            "sliced_chars": self.sliced_chars,
            "original_lines": self.original_lines,
            "sliced_lines": self.sliced_lines,
            "original_est_tokens": self.original_est_tokens,
            "sliced_est_tokens": self.sliced_est_tokens,
            "reduction_pct": round(self.reduction_pct, 2),
        }


@dataclass
class OptimizationProposal:
    target_symbol: str
    file_path: str
    strategy: str  # "deterministic" or "ai_assisted"
    rationale: str
    original_code: str
    proposed_code: str
    expected_impact: str


@dataclass
class VerificationResult:
    target_symbol: str
    syntax_valid: bool
    tests_passed: bool
    tests_run: int
    tests_failed: int
    baseline_time_ms: float
    optimized_time_ms: float
    speedup_factor: float
    baseline_peak_kb: float
    optimized_peak_kb: float
    memory_delta_kb: float
    verified: bool
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_symbol": self.target_symbol,
            "syntax_valid": self.syntax_valid,
            "tests_passed": self.tests_passed,
            "tests_run": self.tests_run,
            "tests_failed": self.tests_failed,
            "baseline_time_ms": round(self.baseline_time_ms, 4),
            "optimized_time_ms": round(self.optimized_time_ms, 4),
            "speedup_factor": round(self.speedup_factor, 2),
            "baseline_peak_kb": round(self.baseline_peak_kb, 2),
            "optimized_peak_kb": round(self.optimized_peak_kb, 2),
            "memory_delta_kb": round(self.memory_delta_kb, 2),
            "verified": self.verified,
            "notes": self.notes,
        }
