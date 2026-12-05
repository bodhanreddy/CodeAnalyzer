"""How much should a reader trust a finding?

Confidence answers: *"if I act on this, is it probably right?"*  It is separate
from severity (how bad it would be) and from category (what kind of problem).

high    The pattern is definitely present and is almost always worth fixing
        (mutable default argument, ``== None``, unreachable code, ``verify=False``,
        untrusted data traced from a real source to a dangerous call).
medium  The pattern is definitely present, but whether it is a real problem depends
        on context (``eval`` of a trusted string, ``md5`` for a checksum, a swallowed
        exception that is intentional) - or it is an advisory improvement.
low     A heuristic or an advisory hint: a parameter that *might* be untrusted,
        possible nested-loop cost, a complexity hotspot.

Every rule ID must be listed here; ``tests/test_confidence.py`` enforces that.
"""
from __future__ import annotations

from typing import Dict

from .models import Issue

CONFIDENCE_LEVELS = ("low", "medium", "high")
_RANK = {name: i for i, name in enumerate(CONFIDENCE_LEVELS)}

RULE_CONFIDENCE: Dict[str, str] = {
    # defects
    "DEF-001": "high",    # mutable default argument
    "DEF-002": "medium",  # bare except
    "DEF-003": "high",    # comparison to None with ==
    "DEF-004": "high",    # unreachable code
    "DEF-005": "high",    # unused import
    "DEF-006": "medium",  # unused local variable (dead store)
    "DEF-007": "high",    # duplicate dictionary key
    "DEF-008": "medium",  # exception silently discarded (may be intentional)
    "SYN-001": "high",    # file does not parse
    # security patterns
    "SEC-001": "medium",  # eval/exec (high when taint is traced, see below)
    "SEC-002": "medium",  # shell command execution
    "SEC-003": "medium",  # hardcoded secret (name-based heuristic)
    "SEC-004": "medium",  # SQL built with string formatting
    "SEC-005": "medium",  # pickle deserialization
    "SEC-006": "medium",  # md5/sha1 (fine for checksums)
    "SEC-007": "high",    # yaml.load without SafeLoader
    "SEC-008": "high",    # TLS verification disabled
    "SEC-009": "high",    # tempfile.mktemp
    # taint (overridden by origin, see assign_confidence)
    "TAINT-001": "high",
    "TAINT-002": "high",
    "TAINT-003": "high",
    "TAINT-004": "high",
    # optimization
    "OPT-001": "medium",  # string concatenation in a loop
    "OPT-002": "low",     # membership test in nested loop (needs size knowledge)
    "OPT-003": "medium",  # range(len(...))
    "OPT-004": "medium",  # list comprehension inside sum/any/all
    "OPT-006": "low",     # index()/count() in nested loop
    "OPT-008": "medium",  # .keys() in iteration
    "OPT-009": "low",     # readlines()
    # maintainability
    "CMP-001": "low",     # complexity hotspot
}


def assign_confidence(issue: Issue) -> str:
    """Set and return ``issue.confidence`` from its rule and evidence."""
    level = RULE_CONFIDENCE.get(issue.rule_id, "medium")
    if issue.rule_id.startswith("TAINT-"):
        level = "low" if issue.evidence.get("origin") == "parameter" else "high"
    elif issue.evidence.get("taint_trace") and issue.evidence.get("origin") in {"source", "caller"}:
        level = "high"  # a pattern finding that taint analysis also traced to a real source
    issue.confidence = level
    return level


def at_least(level: str, minimum: str) -> bool:
    return _RANK.get(level, 1) >= _RANK.get(minimum, 0)
