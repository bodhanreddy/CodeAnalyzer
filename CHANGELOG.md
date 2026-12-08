# Changelog

## Unreleased — Execution safety and robustness

- **Call-site model (Phase 1):** `DependencyGraph.call_sites` records every call expression (`analyzer/call_sites.py`) with arguments bound to the callee's formal parameters, whether the result is assigned/returned, and a `resolved` / `possible` / `unresolved` status. `call_sites_from(key)` and `call_sites_to(key)` query it. The existing `callees`/`callers` sets are unchanged.

- **Program dependence graph (Phase 2):** `analyzer/program_dependence_graph.py` builds a statement-level PDG for one function: a statement CFG, reaching-definition data dependences, and control dependences from postdominators. `backward_slice` / `forward_slice` answer "what can influence this line?" and "what does it influence?". New CLI command `pdg FILE FUNCTION --line N [--var V] [--forward] [--json]`. Intra-procedural only; no alias analysis (subscript/attribute stores and mutating method calls are weak definitions). Nothing in existing analysis or retrieval changes yet.

- **Interprocedural slicing (Phase 3):** `analyzer/procedure_summaries.py` summarizes each function (parameters that reach the return value, parameters it mutates, global writes, opaque calls) and carries mutations and global writes up through calls. `analyzer/interprocedural_analyzer.py` slices backward across call sites: it asks a callee only for what the call needs (return value, or side effects for a bare call statement) and drops arguments bound to parameters the callee does not need. Skipped and uncertain calls are reported with reasons. Summary-based approximation, not the Horwitz-Reps-Binkley SDG; no alias analysis. Not wired into `slice` / `--prompt` yet. `build_pdg` gains `extra_weak_defs`, `backward_slice` gains `node_variables`.

- **Dependence-guided retrieval (Phase 4):** new `retrieve PATH SYMBOL [--line N] [--var V] [--depth N] [--budget TOKENS] [--json]` command (`analyzer/slice_retrieval.py`). Returns only the statements a value depends on, across calls, with the reason each function is included, a list of functions left out and why, uncertain calls, and an optional token budget (deepest functions dropped first). Separate path: `slice` and `--prompt` are unchanged. No similarity search or learned retrieval. Benchmark: `python -m benchmarks.retrieval_run --config B`; three new `shop` cases, one of them a documented gap (mutation through an alias).

- **`slice --retrieval slice`:** opt-in. The callee code in the context and `--prompt` is narrowed to the statements the target's return value depends on (Phase 4 retrieval); the target stays complete, and callees left out are listed under "Not included". Default (`--retrieval callees`) is unchanged.

- **Fixes to the new slicing code (review findings):** a recursive function that passes a mutated argument in another position no longer crashes `retrieve`; `g(*xs, y)` no longer binds `y` to the wrong parameter; a call whose result is used but which also mutates an argument (or writes a global) keeps its inputs; arguments that contain a call or walrus are never dropped; slices keep `break` / `continue` / `raise` / `return` under a kept branch and the `except` / `case` header of a kept body; lambda and comprehension variables only hide names inside their own scope; `del d[k]` counts as a change to `d`; a `try` node covers only its header line; methods whose multi-line strings start at column 0 get a dependence graph; the parser, `pdg` and `retrieve` no longer miscount lines around U+2028 and similar characters; a function with no `return` and a budget smaller than the target are reported instead of silent. The benchmark now runs A and B at the same depth.
- **Tests:** differential fuzz tests (`tests/test_slice_fuzz.py`) cut random programs down to their slice and check that both versions give the same result, with and without calls between functions; `tests/test_adversarial.py` holds hand-written awkward cases, with known gaps kept as expected failures.

- **Behavior change:** `slice` no longer executes anything unless you pass `--verify`. Previously every mode, including `--prompt`, could run project code.
- Verification runs in a separate process with a time limit (`--timeout`, default 60s). Hangs, `sys.exit`, crashes and printed output in analyzed code no longer affect the analyzer. This is not a security sandbox.
- Only dependencies reached through the call graph (matched by file and qualified name) are loaded; a same-named function in an unrelated file is no longer executed.
- Import aliases no longer hide dangerous calls: `import os as o; o.system(x)`, `from os import system as s`, `from hashlib import md5`, aliased sources (`from sys import argv`) and sanitizers (`from shlex import quote as q`) are resolved for both the SEC-* rules and taint analysis.
- Taint analysis iterates until nothing changes (was capped at 4 rounds), so flows through long call chains are no longer missed depending on definition order.
- Call graph: a top-level function is listed once (the "unique match" fallback worked only by accident before); calls like `d.get(k)` no longer link to an unrelated `S.get`; a bare call no longer links to a method; `lib.func()` and `from m import f as g` resolve through the import.
- A broken symlink, unreadable file, or very deeply nested expression no longer aborts a scan: the file is skipped and reported (`SYN-001`, titled "File could not be analyzed"). Internal errors exit with code 3 instead of looking like `--fail-on` (1).
- Verifier: results must match in type (`1` vs `1.0` vs `True`, also inside lists and dicts; `NaN` matches `NaN`); the function's module imports and constants are loaded; methods get a stand-in `self`; a name/import error shared by both versions is reported as inconclusive instead of "same behavior".
- Parser and slicer: an `elif` no longer counts as deeper nesting; DEF-005 re-exports are matched by module path, not file name; methods of nested classes and classes defined inside functions are included in slices.
- Automatic rewrites keep comments whose line survives and list the ones that cannot be carried over.
- `cfg`, `taint`, and `--html`/`--sarif` report a missing, unreadable, unparsable or unwritable file as `error: ...` (exit 2) instead of a traceback.
- Test fix: `test_cross_file_reexport_not_flagged_but_real_unused_is` split paths on `/` and failed on Windows.
- **API change:** `verify_optimization(extra_globals=...)` is now `dependency_sources=[...]`; both it and `slice_and_optimize_symbol` accept a time limit.

## 0.3.1 — False-positive reduction

- DEF-005 no longer flags explicit re-exports (`import x as x`), anything in `__init__.py`, or names other project files import from the module.
- `# noqa` understands flake8/ruff codes (F401, F841, E722, B006, E711, S324, BLE001...).
- SEC-006 ignores `hashlib.md5(..., usedforsecurity=False)`.
- Real-world check (requests, click, flask; 28k LOC): 116 DEF-005 false positives -> 4, SEC-006 false positive removed.

Self-scan: 60 issues -> 32 (all 18 bogus defect findings gone; the 2 critical `exec()` findings are real and kept).

- `DEF-005`: `from __future__ import ...` is no longer reported as an unused import.
- `DEF-006`: nested functions/classes now count as uses of the names they read, and `nonlocal`/`global` writes are no longer treated as dead stores.
- `SEC-*` + `TAINT-*` at the same sink are merged into one finding (taint trace kept in `evidence`).
- `DEF-008`: a silent broad `except` with an explanatory comment is not reported.
- `OPT-006`: `append()` in nested loops is no longer flagged (O(1)); `index()`/`count()` still are.
- `CMP-001` thresholds raised (cyclomatic >= 10, cognitive >= 25, nesting >= 5, lines >= 100) and shared between rules and summary metrics via `models.HOTSPOT_*`.
- Refactor: call-based rules moved out of the 156-line `visit_Call` into `analyzer/call_rules.py` (one registered function per rule); behavior verified identical on the sample project, the tests and the analyzer itself. Table-driven test per rule.
- Findings have a `confidence` (low/medium/high) from one table (`analyzer/confidence.py`); a traced taint flow upgrades a pattern finding to high. `analyze --min-confidence` (default medium) hides weaker findings and reports how many; `--fail-on` considers only what is shown; confidence appears in JSON, SARIF and HTML.
- Slices: findings limited to the included code and its included globals; advice about dependencies and low-confidence hints are omitted and counted (`excluded.findings_omitted`).
- New `analyzer/contract.py` reads the target's observable behavior (signature, returns, raises, mutated arguments, module state, I/O/random/time calls, generator/decorators) from the code. The AI prompt now has a "Behavior that must not change" section, observed call arguments, "unknown input ranges" when there are no callers, findings grouped by confidence with verify hints, dependency findings marked do-not-edit, and a response format that asks the AI to reject false positives explicitly. New `slice --task auto|fix|optimize|review` and `--min-confidence`.
- Taint engine rewritten (`analyzer/taint.py`): parameters are no longer assumed untrusted; flows are followed across calls and files with per-function summaries; sanitizers clear taint per sink kind; return values carry taint only when derived from arguments; module-level scripts are traced; findings carry `origin` (source / caller / parameter) and `confidence`. Parameter-only flows from uncalled functions are low severity "possible" findings (not for `open`). Qualified names now match, so taint findings merge correctly into pattern findings for methods.
- `DEF-005` honours `__all__` re-exports.
- Context slices are now complete: module-level globals (also from other project files), referenced classes, decorators/default values, real call sites with arguments, and filtered imports (aliases preserved; imports of inlined project code dropped). Findings in a slice are limited to the included code.
- `slice` reports what was included and what was left out; ambiguous symbols are listed instead of guessed (`file.py::name`); unknown symbols get "did you mean"; token figures are labelled as estimates.
- AI prompt reorganised: must-not-change rules, call sites, findings ordered by importance and labelled as unverified, then code, then omissions.
- Ground-truth benchmark (`python -m benchmarks.run`, gated by `tests/test_benchmark.py`). It exposed and we fixed: unreachable-code false positive after `try` whose body returns, unused loop variables reported as dead stores, and decorator/default-value names missing from slices.
- Added `# noqa` / `# noqa: RULE-ID` suppression, `--ignore RULES`, and a `snippet` (flagged line) on every finding.
- Robustness: undecodable files no longer crash the scan (reported as `SYN-001`); UTF-8 BOM files parse correctly; more build/cache folders skipped.
- Non-Python files are counted in `skipped_files` and shown as `Not analyzed`; scanning a folder with no Python files exits with code 2.
- Much clearer `--help` for every command; README now has a command reference and an explicit coverage section.
- CLI: issues ranked by severity then complexity; `--top N` (default 15, `0` = all); the most complex function is named in the metrics line.

## 0.3.0 — Analyzer improvements

- Corrected `DEF-003` so integers `0` and `1` are not confused with `False` and `True`.
- Added cognitive-complexity and function-size signals alongside McCabe complexity.
- Expanded CFG coverage for common structured statements, break/continue, constant loop conditions, and nested unreachable statements.
- Improved statement-ordered intraprocedural taint propagation, branch joins, assignment kills, and tainted loop-target tracking.
- Added findings for silent broad exception handlers, disabled TLS verification in `requests`/`httpx`, and `tempfile.mktemp()`.
- Added syntax-error findings, nested-function discovery, SARIF 2.1.0 export, CI severity exit codes, and richer HTML/JSON summaries.
- Strengthened behavioral verification with deterministic edge-biased generated inputs, return/exception/mutation comparisons, warm-up, median timing, and separate memory measurement.
- Changed bytecode inspection to compile and inspect function code objects without executing module-level code.
- Fixed CLI slicing output and unified-diff line endings.

Research informing the design and implementation scope is documented in `README.md`. The static-analysis and verification techniques are practical subsets; this release does not claim full abstract interpretation, IFDS, symbolic execution, or sandboxing.
