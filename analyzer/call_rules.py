"""Rules that inspect a single function/method call (``foo(...)``).

Adding a rule
-------------
1. Write a small function taking a :class:`CallContext` and returning a
   :class:`RuleHit` when the call is a problem (or ``None`` when it is fine).
2. Decorate it with ``@call_rule``.
3. Add one row to ``tests/test_call_rules.py`` (a snippet that triggers it and
   one that must not).

Nothing else needs to change: ``rules._RuleVisitor.visit_Call`` runs every
registered rule against every call.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .models import Category, Severity


@dataclass(frozen=True)
class CallContext:
    node: ast.Call
    name: str  # dotted name of the callee, e.g. "os.system"; "" if not resolvable
    loop_depth: int  # how many loops enclose this call within the current function

    @property
    def short_name(self) -> str:
        return self.name.split(".")[-1]


@dataclass
class RuleHit:
    rule_id: str
    title: str
    description: str
    category: Category
    severity: Severity
    suggestion: str
    requires_ai: bool = False
    evidence: Dict[str, Any] = field(default_factory=dict)


CallRule = Callable[[CallContext], Optional[RuleHit]]
CALL_RULES: List[CallRule] = []


def call_rule(fn: CallRule) -> CallRule:
    """Register ``fn`` so it runs on every call expression."""
    CALL_RULES.append(fn)
    return fn


def dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _kw(call: ast.Call, name: str) -> Optional[ast.expr]:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_const(node: Optional[ast.expr], value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


# --------------------------------------------------------------------- security


@call_rule
def sec_001_dynamic_exec(c: CallContext) -> Optional[RuleHit]:
    if c.name not in {"eval", "exec"}:
        return None
    return RuleHit(
        "SEC-001", f"Dangerous dynamic execution via {c.name}()",
        f"Calling {c.name}() on untrusted input allows arbitrary code execution.",
        Category.SECURITY, Severity.CRITICAL,
        "Use ast.literal_eval() for data parsing or explicit dispatch tables.",
    )


@call_rule
def sec_002_shell_injection(c: CallContext) -> Optional[RuleHit]:
    if not (c.name.startswith("subprocess.") or c.name == "os.system"):
        return None
    if not (_is_const(_kw(c.node, "shell"), True) or c.name == "os.system"):
        return None
    return RuleHit(
        "SEC-002", "Shell command injection risk",
        f"'{c.name}' with shell execution enabled risks command injection.",
        Category.SECURITY, Severity.HIGH,
        "Pass argument lists to subprocess.run([...], shell=False).",
    )


@call_rule
def sec_004_sql_string_building(c: CallContext) -> Optional[RuleHit]:
    if not (c.name.endswith(".execute") and c.node.args):
        return None
    arg0 = c.node.args[0]
    built = isinstance(arg0, ast.JoinedStr) or (
        isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Mod, ast.Add))
    )
    if not built:
        return None
    return RuleHit(
        "SEC-004", "Potential SQL injection via string formatting",
        "SQL query appears to be constructed using string formatting/concatenation.",
        Category.SECURITY, Severity.CRITICAL,
        "Use parameterized queries (e.g., cursor.execute(sql, params)).",
    )


@call_rule
def sec_005_pickle(c: CallContext) -> Optional[RuleHit]:
    if c.name not in {"pickle.loads", "pickle.load"}:
        return None
    return RuleHit(
        "SEC-005", "Unsafe pickle deserialization",
        "pickle deserialization of untrusted data can execute arbitrary code.",
        Category.SECURITY, Severity.HIGH,
        "Use JSON or another safe serialization format for untrusted inputs.",
    )


@call_rule
def sec_006_weak_hash(c: CallContext) -> Optional[RuleHit]:
    if c.name not in {"hashlib.md5", "hashlib.sha1"}:
        return None
    if any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False
           for k in c.node.keywords):
        return None  # explicitly declared non-security use (checksums, protocol-mandated digests)
    return RuleHit(
        "SEC-006", f"Weak cryptographic hash ({c.name})",
        f"{c.name} is vulnerable to collision attacks.",
        Category.SECURITY, Severity.HIGH,
        "Use hashlib.sha256() or bcrypt/argon2 for password hashing.",
    )


@call_rule
def sec_007_unsafe_yaml(c: CallContext) -> Optional[RuleHit]:
    if c.name != "yaml.load":
        return None
    safe = {"SafeLoader", "CSafeLoader", "yaml.SafeLoader", "yaml.CSafeLoader"}
    if any(k.arg == "Loader" and dotted_name(k.value) in safe for k in c.node.keywords):
        return None
    return RuleHit(
        "SEC-007", "Unsafe yaml.load() without SafeLoader",
        "yaml.load() without Loader=yaml.SafeLoader can execute arbitrary Python objects.",
        Category.SECURITY, Severity.HIGH,
        "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
    )


@call_rule
def sec_008_tls_verification_disabled(c: CallContext) -> Optional[RuleHit]:
    if not c.name.startswith(("requests.", "httpx.")):
        return None
    if c.short_name not in {"get", "post", "put", "patch", "delete", "request"}:
        return None
    if not _is_const(_kw(c.node, "verify"), False):
        return None
    return RuleHit(
        "SEC-008", "TLS certificate verification disabled",
        "The request disables TLS certificate verification, allowing man-in-the-middle attacks against the connection.",
        Category.SECURITY, Severity.HIGH,
        "Remove verify=False and configure a trusted CA bundle when custom certificates are required.",
    )


@call_rule
def sec_009_mktemp(c: CallContext) -> Optional[RuleHit]:
    if c.name != "tempfile.mktemp":
        return None
    return RuleHit(
        "SEC-009", "Race-prone temporary filename",
        "tempfile.mktemp() returns an unused path without creating the file, leaving a race window for symlink or file-creation attacks.",
        Category.SECURITY, Severity.HIGH,
        "Use tempfile.NamedTemporaryFile(), TemporaryDirectory(), or another API that atomically creates the resource.",
    )


# ----------------------------------------------------------------- optimization


@call_rule
def opt_004_listcomp_in_aggregate(c: CallContext) -> Optional[RuleHit]:
    if c.name not in {"sum", "any", "all", "min", "max"}:
        return None
    if not (c.node.args and isinstance(c.node.args[0], ast.ListComp)):
        return None
    return RuleHit(
        "OPT-004", f"Unnecessary list allocation inside {c.name}()",
        f"Passing a list comprehension to {c.name}() materializes the full list in memory.",
        Category.OPTIMIZATION, Severity.MEDIUM,
        f"Replace '[...]' with a generator expression inside {c.name}(...).",
    )


@call_rule
def opt_009_readlines(c: CallContext) -> Optional[RuleHit]:
    if not c.name.endswith(".readlines"):
        return None
    return RuleHit(
        "OPT-009", "Full-file readlines() memory allocation",
        "Calling .readlines() loads all lines into a list in memory at once.",
        Category.OPTIMIZATION, Severity.LOW,
        "Iterate directly over the file object ('for line in f:') for streaming O(1) memory.",
    )


@call_rule
def opt_006_quadratic_lookup_in_loop(c: CallContext) -> Optional[RuleHit]:
    # append() is amortized O(1); index()/count() scan the whole sequence each call.
    if c.loop_depth < 2 or c.short_name not in {"index", "count"}:
        return None
    return RuleHit(
        "OPT-006", "Nested loop algorithmic hotspot",
        f"Calling '{c.name}' inside a depth-{c.loop_depth} loop may indicate O(n^2) behavior.",
        Category.OPTIMIZATION, Severity.MEDIUM,
        "Consider indexing with a dict/set or single-pass aggregation.",
        requires_ai=True,
        evidence={"loop_depth": c.loop_depth, "call": c.name},
    )
