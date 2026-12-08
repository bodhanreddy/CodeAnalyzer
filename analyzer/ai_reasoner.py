from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import urllib.request
from typing import List, Optional

from .comments import carry_over_comments
from .contract import contract_lines
from .models import ContextSlice, Issue, OptimizationProposal


_VERIFY_HINTS = (
    ("DEF-005", "confirm the name is not re-exported or used dynamically (getattr, __all__)."),
    ("DEF-006", "confirm the variable is never read, including inside nested functions."),
    ("DEF-008", "confirm the exception is not meant to be handled or logged."),
    ("DEF-002", "confirm which exceptions can occur here before narrowing the clause."),
    ("SEC-", "check whether this value can come from outside the program; if it is a trusted constant it is not exploitable."),
    ("TAINT-", "a traced flow is likely real; confirm no sanitizer exists that the analyzer does not know."),
    ("OPT-", "only worth changing if the inputs can be large; do not trade readability for a guess."),
)
_GROUP_ORDER = {"defect": 0, "security": 0, "optimization": 1, "complexity": 2}
_CONF_ORDER = {"high": 0, "medium": 1, "low": 2}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TASKS = ("auto", "fix", "optimize", "review")


def _verify_hint(issue: Issue) -> str:
    if issue.rule_id.startswith("TAINT-") and issue.evidence.get("origin") == "parameter":
        return "the analyzer could not see any caller; check whether outside code passes untrusted data here."
    return next((hint for prefix, hint in _VERIFY_HINTS if issue.rule_id.startswith(prefix)), "check it against the code before acting.")


def _finding_sort_key(issue: Issue) -> tuple:
    return (
        _GROUP_ORDER.get(issue.category.value, 3),
        _CONF_ORDER.get(issue.confidence, 1),
        _SEV_ORDER.get(issue.severity.value, 5),
        issue.line,
    )


def _format_finding(issue: Issue, target: str) -> str:
    where = "" if issue.symbol == target or issue.symbol is None else f" [in dependency `{issue.symbol}` - do not edit it, but account for it]"
    text = (
        f"- [{issue.rule_id}] {issue.severity.value} severity, line {issue.line}{where}: {issue.title}. {issue.description}"
    )
    if issue.snippet:
        text += f"\n    code: `{issue.snippet}`"
    return text + f"\n    verify: {_verify_hint(issue)}"


def _choose_task(task: str, findings: List[Issue], target: str) -> str:
    if task != "auto":
        return task
    real = [i for i in findings if i.symbol == target and i.category.value in {"defect", "security"}]
    return "fix" if real else "optimize"


_TASK_TEXT = {
    "fix": "Fix the real defects and vulnerabilities listed below with the smallest change that removes them. "
           "Do not refactor unrelated code.",
    "optimize": "Improve the target's performance or clarity without changing what it does. "
                "If nothing is worth changing, say so instead of making cosmetic edits.",
    "review": "Review only. Do NOT rewrite the function. For each finding say whether it is real, and why.",
}


def build_compact_ai_prompt(context_slice: ContextSlice, task: str = "auto") -> str:
    """Build an evidence-based prompt: behavior to keep, how it is called, findings by trust, then code."""
    target = context_slice.target_symbol
    findings = sorted(context_slice.issues, key=_finding_sort_key)
    mode = _choose_task(task, findings, target)

    shown_high = [i for i in findings if i.confidence == "high"]
    shown_medium = [i for i in findings if i.confidence == "medium"]
    shown_low = [i for i in findings if i.confidence == "low"]
    evidence_parts = []
    if shown_high:
        evidence_parts.append("### Probably real (high confidence)\n" + "\n".join(_format_finding(i, target) for i in shown_high))
    if shown_medium:
        evidence_parts.append("### Check before acting (medium confidence)\n" + "\n".join(_format_finding(i, target) for i in shown_medium))
    if shown_low:
        evidence_parts.append("### Weak signals (low confidence, may be false positives)\n" + "\n".join(_format_finding(i, target) for i in shown_low))
    if not evidence_parts:
        evidence_parts.append("- The analyzer found nothing at or above medium confidence in the included code.")
    omitted = (context_slice.excluded or {}).get("findings_omitted", {})
    if omitted.get("low_confidence") or omitted.get("dependency_suggestions"):
        evidence_parts.append(
            f"({omitted.get('low_confidence', 0)} low-confidence hints and "
            f"{omitted.get('dependency_suggestions', 0)} suggestions about dependencies were left out as noise.)"
        )

    contract = contract_lines(context_slice.contract)
    behavior_block = "\n".join(f"- {line}" for line in contract) or "- (could not read the function's contract)"

    sites = context_slice.call_sites
    if sites:
        calls = "\n".join(f"- `{s['code']}`  ({s['caller']})" for s in sites)
        observed = (context_slice.contract or {}).get("observed_arguments") or {}
        if observed:
            calls += "\n\nArguments seen at those call sites (inputs that must keep working):\n" + "\n".join(
                f"- `{p}`: " + ", ".join(f"`{v}`" for v in vals) for p, vals in observed.items()
            )
    else:
        calls = (
            "- No callers were found in the analyzed code (it may be public API, a callback, or called dynamically).\n"
            "- UNKNOWN input ranges: treat every parameter as unconstrained; do not assume types, sizes or non-null "
            "values beyond what the signature states."
        )

    excluded = context_slice.excluded or {}
    not_included = []
    if excluded.get("depth_limited_callees"):
        not_included.append("functions beyond the dependency depth: " + ", ".join(excluded["depth_limited_callees"]))
    if excluded.get("not_on_dependence_path"):
        not_included.append("functions the target calls whose result its return value does not depend on: "
                            + ", ".join(excluded["not_on_dependence_path"]))
    if excluded.get("external_calls"):
        not_included.append("library calls: " + ", ".join(excluded["external_calls"]))
    if excluded.get("unrelated_functions_in_included_files"):
        not_included.append(f"{excluded['unrelated_functions_in_included_files']} other functions in the same files")
    not_included_block = "\n".join(f"- {line}" for line in not_included) or "- Nothing relevant was omitted."

    return (
        "You are a senior software engineer working on ONE function. "
        f"{_TASK_TEXT.get(mode, _TASK_TEXT['optimize'])}\n\n"
        f"## Target\n{target}  ({Path(context_slice.target_file).name})\n\n"
        "## Behavior that must not change\n"
        "Read from the code, not guessed. Anything outside the target function must stay untouched.\n"
        f"{behavior_block}\n\n"
        "## How it is called today\n"
        f"{calls}\n\n"
        "## Static analysis findings (leads, not facts)\n"
        "An automated analyzer produced these. None has been verified. Some may be false positives: check each "
        "against the code and say so explicitly if one is wrong instead of acting on it.\n"
        + "\n".join(evidence_parts) + "\n\n"
        "## Code (imports, globals, classes, dependencies, target)\n"
        f"```python\n{context_slice.sliced_code}\n```\n\n"
        "## Not included\n"
        "Assume these behave as their names suggest; do not modify them.\n"
        f"{not_included_block}\n\n"
        f"(Context: ~{context_slice.sliced_est_tokens} estimated tokens vs ~{context_slice.original_est_tokens} "
        "for the whole codebase; estimates use ~4 characters per token and are not model-counted.)\n\n"
        "## Response format\n"
        "1. The complete updated target function as valid Python (or 'no change' with the reason).\n"
        "2. For each finding above: acted on / rejected as a false positive / not applicable, with one line why.\n"
        "3. For each item under 'Behavior that must not change': how your version preserves it.\n"
        "4. Anything you could not verify because it was not in the context."
    )


class _DeterministicASTOptimizer(ast.NodeTransformer):
    """
    Applies safe, behavior-preserving AST transformations for common
    deterministic optimization and defect patterns.
    """

    def __init__(self) -> None:
        self.applied: List[str] = []

    def visit_Call(self, node: ast.Call) -> ast.AST:
        self.generic_visit(node)
        # OPT-004: sum([...]) / any([...]) / all([...]) -> generator expression
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in {"sum", "any", "all", "min", "max"}
            and len(node.args) == 1
            and isinstance(node.args[0], ast.ListComp)
        ):
            lc = node.args[0]
            node.args[0] = ast.GeneratorExp(elt=lc.elt, generators=lc.generators)
            self.applied.append(f"Converted list comprehension inside {node.func.id}() to generator expression")
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        self.generic_visit(node)
        # DEF-001: Mutable default argument -> default=None + guard at top of body
        num_args = len(node.args.args)
        num_defaults = len(node.args.defaults)
        offset = num_args - num_defaults
        guards: List[ast.stmt] = []

        for idx, default in enumerate(node.args.defaults):
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                arg_name = node.args.args[offset + idx].arg
                empty_ctor: ast.expr
                if isinstance(default, ast.List):
                    empty_ctor = ast.List(elts=[], ctx=ast.Load())
                elif isinstance(default, ast.Dict):
                    empty_ctor = ast.Dict(keys=[], values=[])
                else:
                    empty_ctor = ast.Call(func=ast.Name(id="set", ctx=ast.Load()), args=[], keywords=[])

                node.args.defaults[idx] = ast.Constant(value=None)
                guard = ast.If(
                    test=ast.Compare(
                        left=ast.Name(id=arg_name, ctx=ast.Load()),
                        ops=[ast.Is()],
                        comparators=[ast.Constant(value=None)],
                    ),
                    body=[
                        ast.Assign(
                            targets=[ast.Name(id=arg_name, ctx=ast.Store())],
                            value=empty_ctor,
                        )
                    ],
                    orelse=[],
                )
                guards.append(guard)
                self.applied.append(f"Replaced mutable default argument for '{arg_name}' with None guard")

        if guards:
            # Keep docstring first if present
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                node.body = [node.body[0]] + guards + node.body[1:]
            else:
                node.body = guards + node.body
        return node


def _try_string_join_rewrite(source: str) -> Optional[str]:
    """
    Heuristic AST rewrite for simple loop string concatenation:
        out = ""
        for x in items:
            out += expr
        return out
    Converts to list accumulation + ''.join(...)
    """
    tree = ast.parse(source)
    if not tree.body or not isinstance(tree.body[0], ast.FunctionDef):
        return None
    fn = tree.body[0]

    # Look for `<var> = ""` followed by a For loop doing `<var> += ...`
    str_vars = set()
    for stmt in fn.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value == ""
        ):
            str_vars.add(stmt.targets[0].id)

    if not str_vars:
        return None

    changed = False
    new_body: List[ast.stmt] = []
    converted_vars = set()

    for stmt in fn.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id in str_vars
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value == ""
        ):
            vname = stmt.targets[0].id
            new_body.append(
                ast.Assign(
                    targets=[ast.Name(id=f"_{vname}_parts", ctx=ast.Store())],
                    value=ast.List(elts=[], ctx=ast.Load()),
                )
            )
            converted_vars.add(vname)
            changed = True
            continue

        if isinstance(stmt, ast.For) and converted_vars:
            for idx, inner in enumerate(stmt.body):
                if (
                    isinstance(inner, ast.AugAssign)
                    and isinstance(inner.op, ast.Add)
                    and isinstance(inner.target, ast.Name)
                    and inner.target.id in converted_vars
                ):
                    vname = inner.target.id
                    stmt.body[idx] = ast.Expr(
                        value=ast.Call(
                            func=ast.Attribute(
                                value=ast.Name(id=f"_{vname}_parts", ctx=ast.Load()),
                                attr="append",
                                ctx=ast.Load(),
                            ),
                            args=[inner.value],
                            keywords=[],
                        )
                    )
                    changed = True

        if (
            isinstance(stmt, ast.Return)
            and isinstance(stmt.value, ast.Name)
            and stmt.value.id in converted_vars
        ):
            vname = stmt.value.id
            stmt = ast.Return(
                value=ast.Call(
                    func=ast.Attribute(
                        value=ast.Constant(value=""),
                        attr="join",
                        ctx=ast.Load(),
                    ),
                    args=[ast.Name(id=f"_{vname}_parts", ctx=ast.Load())],
                    keywords=[],
                )
            )
            changed = True

        new_body.append(stmt)

    if not changed:
        return None
    fn.body = new_body
    ast.fix_missing_locations(tree)
    return ast.unparse(tree)


def _try_external_llm(prompt: str) -> Optional[str]:
    """Optional external LLM call if OPENAI_API_KEY is configured in environment."""
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        return None
    try:
        payload = json.dumps(
            {
                "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.1,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"]
    except Exception:
        return None


def propose_optimization(
    original_code: str,
    target_symbol: str,
    file_path: str,
    issues: List[Issue],
    context_slice: Optional[ContextSlice] = None,
    use_external_ai: bool = False,
) -> Optional[OptimizationProposal]:
    """
    Generate an optimization or defect fix proposal.
    Uses deterministic AST transformations first, and escalates to AI
    (external LLM if enabled & configured, otherwise local heuristic synthesizer)
    for complex hotspots.
    """
    tree = ast.parse(original_code)
    transformer = _DeterministicASTOptimizer()
    new_tree = transformer.visit(tree)
    ast.fix_missing_locations(new_tree)

    candidate_code = ast.unparse(new_tree)
    reasons = list(transformer.applied)

    # Try string join rewrite if OPT-001 is present
    if any(i.rule_id == "OPT-001" for i in issues):
        joined = _try_string_join_rewrite(candidate_code)
        if joined:
            candidate_code = joined
            reasons.append("Replaced loop string concatenation (+=) with list accumulation and ''.join()")

    if reasons and candidate_code != original_code:
        candidate_code, lost_comments = carry_over_comments(original_code, candidate_code)
        if lost_comments:
            reasons.append(
                f"{len(lost_comments)} comment(s) from the original are not carried over because their code was "
                f"rewritten or they could not be placed safely: {'; '.join(lost_comments)}"
            )
        return OptimizationProposal(
            target_symbol=target_symbol,
            file_path=file_path,
            strategy="deterministic",
            rationale="; ".join(reasons),
            original_code=original_code,
            proposed_code=candidate_code,
            expected_impact="Eliminates redundant allocations or fixes deterministic defect",
        )

    # Escalate complex issues to AI with reduced context
    if context_slice and any(i.requires_ai for i in issues):
        prompt = build_compact_ai_prompt(context_slice)
        if use_external_ai:
            llm_reply = _try_external_llm(prompt)
            if llm_reply and "def " in llm_reply:
                return OptimizationProposal(
                    target_symbol=target_symbol,
                    file_path=file_path,
                    strategy="ai_assisted",
                    rationale="External AI optimization using reduced dependency slice",
                    original_code=original_code,
                    proposed_code=llm_reply,
                    expected_impact="AI-recommended algorithmic/structural improvement",
                )

    return None
