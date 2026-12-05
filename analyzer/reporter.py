from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Optional

from .models import ContextSlice, OptimizationProposal, VerificationResult
from .patcher import generate_unified_diff
from .pipeline import AnalysisSummary


def render_html_report(
    summary: AnalysisSummary,
    out_path: str,
    ctx_slice: Optional[ContextSlice] = None,
    proposal: Optional[OptimizationProposal] = None,
    verification: Optional[VerificationResult] = None,
) -> str:
    """Render a self-contained HTML analysis & verification report."""
    data = summary.to_dict()
    rows_html = []
    for iss in summary.issues:
        sev = iss.severity.value
        badge_color = {
            "critical": "#dc2626",
            "high": "#ea580c",
            "medium": "#d97706",
            "low": "#2563eb",
            "info": "#64748b",
        }.get(sev, "#64748b")
        trace_html = ""
        if "taint_trace" in iss.evidence:
            trace_str = " &rarr; ".join(html.escape(t) for t in iss.evidence["taint_trace"])
            trace_html = f"<div class='trace'>Trace: {trace_str}</div>"

        evidence = html.escape(json.dumps(iss.evidence, ensure_ascii=False, sort_keys=True)) if iss.evidence else ""
        evidence_html = f"<details><summary>Evidence</summary><pre>{evidence}</pre></details>" if evidence else ""
        suggestion_html = html.escape(iss.suggestion or "No automated suggestion available.")
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(iss.rule_id)}</code></td>"
            f"<td><span class='badge' style='background:{badge_color}'>{sev.upper()}</span></td>"
            f"<td>{html.escape(iss.category.value)}<div class='desc'>{html.escape(iss.confidence)} confidence</div></td>"
            f"<td><code>{html.escape(Path(iss.file_path).name)}:{iss.line}</code></td>"
            f"<td><code>{html.escape(iss.symbol or 'module')}</code></td>"
            f"<td><strong>{html.escape(iss.title)}</strong><div class='desc'>{html.escape(iss.description)}</div>{trace_html}{evidence_html}</td>"
            f"<td>{suggestion_html}</td>"
            f"</tr>"
        )

    qm = data.get("quality_metrics", {})
    quality_html = (
        "<h2>Maintainability Metrics</h2><div class='kpis'>"
        f"<div class='kpi'><span>Avg. Cyclomatic</span><strong>{qm.get('average_cyclomatic_complexity', 0)}</strong></div>"
        f"<div class='kpi'><span>Max Cyclomatic</span><strong>{qm.get('maximum_cyclomatic_complexity', 0)}</strong></div>"
        f"<div class='kpi'><span>Avg. Cognitive</span><strong>{qm.get('average_cognitive_complexity', 0)}</strong></div>"
        f"<div class='kpi'><span>Max Cognitive</span><strong>{qm.get('maximum_cognitive_complexity', 0)}</strong></div>"
        f"<div class='kpi'><span>Functions &gt;50 LOC</span><strong>{qm.get('functions_over_50_lines', 0)}</strong></div>"
        f"<div class='kpi'><span>Parse Errors</span><strong>{qm.get('files_with_parse_errors', 0)}</strong></div>"
        "</div><p class='desc'>Cyclomatic complexity estimates independent decision paths. Cognitive complexity is a heuristic that adds weight for nested control flow; neither metric alone proves maintainability.</p>"
    )

    opt_section = ""
    if ctx_slice:
        diff_html = ""
        if proposal:
            diff_text = generate_unified_diff(proposal)
            diff_html = f"<h3>Unified Diff ({html.escape(proposal.strategy)})</h3><pre>{html.escape(diff_text)}</pre>"
        ver_html = ""
        if verification:
            notes_li = "".join(f"<li>{html.escape(n)}</li>" for n in verification.notes)
            ver_html = (
                f"<div class='card'>"
                f"<strong>Verification:</strong> {'PASSED' if verification.verified else 'FAILED'} | "
                f"<strong>Timing:</strong> {verification.baseline_time_ms:.3f} ms &rarr; {verification.optimized_time_ms:.3f} ms "
                f"({verification.speedup_factor:.2f}x)<ul>{notes_li}</ul></div>"
            )
        opt_section = (
            f"<h2>Context Reduction &amp; Verification: <code>{html.escape(ctx_slice.target_symbol)}</code></h2>"
            f"<div class='kpis'>"
            f"<div class='kpi'><span>Reduction</span><strong>{ctx_slice.reduction_pct:.1f}%</strong></div>"
            f"<div class='kpi'><span>Original Tokens</span><strong>{ctx_slice.original_est_tokens}</strong></div>"
            f"<div class='kpi'><span>Sliced Tokens</span><strong>{ctx_slice.sliced_est_tokens}</strong></div>"
            f"</div>{ver_html}{diff_html}"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Code Analysis &amp; Optimization Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1100px; color: #0f172a; background: #f8fafc; line-height: 1.5; }}
  h1, h2, h3 {{ color: #0f172a; }}
  .kpis {{ display: flex; gap: 1rem; margin: 1rem 0 1.5rem; flex-wrap: wrap; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.9rem 1.2rem; min-width: 140px; }}
  .kpi span {{ display: block; font-size: 0.8rem; color: #64748b; text-transform: uppercase; }}
  .kpi strong {{ font-size: 1.4rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 0.65rem 0.8rem; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; font-size: 0.9rem; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .badge {{ color: #fff; padding: 0.15rem 0.45rem; border-radius: 4px; font-size: 0.72rem; font-weight: 700; }}
  .desc {{ color: #475569; font-size: 0.85rem; margin-top: 0.2rem; }}
  .trace {{ color: #991b1b; font-size: 0.8rem; margin-top: 0.25rem; font-family: monospace; }}
  details {{ margin-top: 0.35rem; color: #475569; font-size: 0.8rem; }}
  details pre {{ font-size: 0.75rem; max-width: 480px; }}
  .card {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; margin: 1rem 0; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.85rem; }}
</style>
</head>
<body>
  <h1>Intelligent Code Analysis &amp; Optimization Report</h1>
  <div class="kpis">
    <div class="kpi"><span>Files</span><strong>{data['files_analyzed']}</strong></div>
    <div class="kpi"><span>Lines of Code</span><strong>{data['total_loc']}</strong></div>
    <div class="kpi"><span>Functions</span><strong>{data['total_functions']}</strong></div>
    <div class="kpi"><span>Total Issues</span><strong>{data['total_issues']}</strong></div>
    <div class="kpi"><span>AI Hotspots</span><strong>{data['ai_escalation_issues']}</strong></div>
  </div>
  {quality_html}
  <h2>Static, Security &amp; Taint Findings</h2>
  <table>
    <thead><tr><th>Rule</th><th>Severity</th><th>Category</th><th>Location</th><th>Symbol</th><th>Details &amp; Evidence</th><th>Suggested Action</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
  {opt_section}
</body>
</html>"""

    Path(out_path).write_text(html_doc, encoding="utf-8")
    return str(Path(out_path).resolve())
