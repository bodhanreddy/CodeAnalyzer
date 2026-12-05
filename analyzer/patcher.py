from __future__ import annotations

import difflib
from pathlib import Path
from typing import Optional

from .models import OptimizationProposal, VerificationResult


def generate_unified_diff(proposal: OptimizationProposal) -> str:
    """Generate a unified diff between original and proposed function code."""
    # ast.get_source_segment() often omits the final newline.  difflib needs
    # explicit line terminators so the final old line cannot run into the
    # first added line in terminal output or saved patch files.
    original = proposal.original_code
    proposed = proposal.proposed_code
    if original and not original.endswith("\n"):
        original += "\n"
    if proposed and not proposed.endswith("\n"):
        proposed += "\n"
    orig_lines = original.splitlines(keepends=True)
    prop_lines = proposed.splitlines(keepends=True)
    fname = Path(proposal.file_path).name
    diff = difflib.unified_diff(
        orig_lines,
        prop_lines,
        fromfile=f"a/{fname}::{proposal.target_symbol}",
        tofile=f"b/{fname}::{proposal.target_symbol}",
    )
    return "".join(diff)


def apply_verified_patch(
    proposal: OptimizationProposal,
    verification: VerificationResult,
    dry_run: bool = True,
) -> Optional[str]:
    """
    Safely apply a verified optimization proposal to its source file.
    Refuses to patch if verification failed. Returns the unified diff.
    """
    if not verification.verified:
        raise ValueError(
            f"Refusing to apply unverified optimization for '{proposal.target_symbol}'."
        )

    diff_text = generate_unified_diff(proposal)
    if dry_run:
        return diff_text

    path = Path(proposal.file_path)
    content = path.read_text(encoding="utf-8")
    if proposal.original_code not in content:
        raise ValueError(
            f"Original code segment for '{proposal.target_symbol}' no longer matches {path}."
        )

    updated = content.replace(proposal.original_code, proposal.proposed_code, 1)
    path.write_text(updated, encoding="utf-8")
    return diff_text
