from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .pipeline import AnalysisSummary

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"


def to_sarif(summary: AnalysisSummary) -> Dict[str, Any]:
    """Convert analyzer findings to SARIF 2.1.0 for code-scanning tools."""
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    level_map = {
        "critical": "error", "high": "error", "medium": "warning",
        "low": "note", "info": "note",
    }
    for issue in summary.issues:
        source_path = Path(issue.file_path)
        try:
            artifact_uri = source_path.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except (ValueError, OSError):
            artifact_uri = source_path.resolve().as_uri() if source_path.is_absolute() else source_path.as_posix()
        rules.setdefault(
            issue.rule_id,
            {
                "id": issue.rule_id,
                "name": issue.rule_id,
                "shortDescription": {"text": issue.title},
                "help": {"text": issue.suggestion or issue.description},
                "properties": {"category": issue.category.value},
            },
        )
        result: Dict[str, Any] = {
            "ruleId": issue.rule_id,
            "level": level_map.get(issue.severity.value, "warning"),
            "message": {"text": issue.description},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {
                            "startLine": max(1, issue.line),
                            **({"endLine": issue.end_line} if issue.end_line else {}),
                        },
                    }
                }
            ],
            "properties": {
                "severity": issue.severity.value,
                "confidence": issue.confidence,
                "category": issue.category.value,
                "symbol": issue.symbol,
                "requiresAI": issue.requires_ai,
                "suggestion": issue.suggestion,
                "evidence": issue.evidence,
            },
        }
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Rule-Driven Intelligent Code Analyzer",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(summary: AnalysisSummary, out_path: str) -> str:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_sarif(summary), indent=2), encoding="utf-8")
    return str(path.resolve())
