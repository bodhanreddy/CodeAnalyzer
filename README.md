# Rule-Driven Intelligent Code Analysis & Optimization System (v2.1)

A dependency-aware Python analyzer that combines deterministic AST rules, structured control-flow analysis, intraprocedural taint tracking, maintainability metrics, compact AI context extraction, candidate optimization, behavioral comparison, benchmarking, and machine-readable reporting.

The design deliberately separates **detection** from **AI-assisted reasoning**. Deterministic checks identify explainable patterns; AI escalation is reserved for findings where broader code context may help. Generated changes remain proposals until verified.

## What's improved in v2.1

### 1. More accurate defect rules

- Fixed `DEF-003`: integer literals `0` and `1` are no longer mistaken for the boolean singletons `False` and `True`. `None` comparisons and boolean-literal comparisons are handled separately with clearer recommendations.
- Expanded mutable-default detection to include list, set, and dictionary comprehensions.
- `DEF-004` now reports all sequential statements after an unconditional terminator and recognizes simple `if` statements whose two branches both terminate.
- Added `DEF-008` for broad `except Exception` / `except BaseException` handlers that silently do nothing.
- Added `SEC-008` for disabled TLS certificate verification in common `requests` / `httpx` calls and `SEC-009` for unsafe `tempfile.mktemp()` usage.
- Added `SYN-001` so files that fail parsing appear in the report instead of silently disappearing from the analysis results.
- Findings are de-duplicated by rule, location, symbol, and title.
- Import usage respects aliases such as `from package import item as local_name`.

### 2. Better maintainability measurements

Each function now has:

- **McCabe cyclomatic complexity**: an estimate of independent decision paths.
- **Cognitive complexity heuristic**: gives additional weight to nested control flow and compound conditions.
- **Maximum control-flow nesting depth**.
- **Source line count**.

Complexity hotspots consider more than a single cyclomatic threshold. The summary and HTML report include average and maximum values, long-function counts, and parse-error counts. Cognitive complexity is a heuristic inspired by understandability-oriented measurement; it is not a formal correctness metric and should not be treated as a universal quality score.

### 3. More useful control-flow graphs

The CFG builder now represents common `if`, loop, `break`, `continue`, `return`, `raise`, `with`, `try`/handlers/`finally`, and `match` structures. Literal boolean loop conditions are pruned conservatively, so a `while True` loop does not get an invented normal-exit edge. The graph still approximates Python's full runtime semantics: dynamic dispatch, generator suspension, exception propagation details, and every edge case of `finally` are not modeled completely.

### 4. Improved taint propagation

Taint analysis is now **statement ordered** and path-insensitive within each function. It supports:

- Function parameters and common input/request/environment sources.
- Assignments, annotated assignments, augmented assignments, destructuring targets, and tainted loop iterables/targets.
- Branch joins, loops, `try` handlers, context managers, and `match` cases.
- Assignment kills: overwriting a tainted local with a known-safe expression removes its taint.
- SQL query argument checks that do not flag values passed separately as parameterized query parameters.
- Duplicate sink finding suppression.

The analysis is conservative and intraprocedural. It does not yet implement a full IFDS/IDE solver, object/heap alias analysis, interprocedural value summaries, framework-specific sanitizers, or complete path-sensitive reasoning. A reported taint path is a lead for review, not a proof of exploitability; absence of a finding is not proof of safety.

### 5. Stronger behavioral verification

- Generated test inputs are deterministic and edge-biased (empty/singleton collections, negative/zero/boundary values, empty and Unicode strings, and basic mapping shapes when indicated by parameter names or annotations).
- Verification compares return values, matching exceptions, and mutations to positional/keyword arguments.
- Candidate performance is not reported as comparable when behavioral tests fail.
- Benchmarks use warm-up plus median timings across multiple samples; memory is measured separately with `tracemalloc`.
- A zero-test verification run cannot be marked verified; neither can a run where every generated/explicit case raises and no normal return path is exercised.
- When the optimization pipeline receives no explicit test inputs, it now invokes the deterministic generator automatically instead of leaving a deterministic proposal unchecked.
- Notes explicitly state that generated tests are sampling, not a proof of equivalence.

**Execution safety:** Runtime verification executes the original and proposed Python function code, and the functions it depends on, to observe behavior. On the command line this happens only with `slice --verify` (and `demo`, on the bundled sample). It runs in a separate process that is stopped after `--timeout` seconds, with its output discarded; on Windows, processes started by the analyzed code are not stopped with it. This is not a sandbox: the code has your file, network, and credential access. Only verify trusted code, or run the analyzer in a disposable container/VM with limited filesystem, network, and credential access when analyzing untrusted code. Bytecode profiling no longer executes module-level source code: it compiles the module and inspects nested function code objects directly.

### 6. New reporting capabilities

- Improved self-contained HTML report with maintainability metrics, suggested actions, taint traces, and expandable evidence.
- SARIF 2.1.0 export for compatible code-scanning and CI tools.
- `--fail-on` lets a CI job fail when findings meet a chosen severity threshold.
- Parse errors are represented as explicit findings.

## Architecture

- `analyzer/ast_parser.py`: parses Python files and extracts imports, functions, call sites, def-use names, cyclomatic complexity, cognitive complexity, and nesting depth.
- `analyzer/cfg_taint.py`: builds structured CFGs and performs statement-ordered intraprocedural taint propagation.
- `analyzer/rules.py`: tree-walking rules (defects, complexity, loops, exceptions), noqa handling, and the taint/pattern merge.
- `analyzer/call_rules.py`: one small registered function per call-based rule (`SEC-001`..`SEC-009`, `OPT-004/006/009`).
- `analyzer/dependency_graph.py` and `analyzer/context_reducer.py`: build call/dependency relationships and produce dependency-aware context slices.
- `analyzer/call_sites.py`: one record per call expression, with how each argument binds to the callee's parameters and whether the call is `resolved`, `possible` (several candidates) or `unresolved`.
- `analyzer/program_dependence_graph.py`: statement-level dependence graph of one function (control flow, reaching definitions, control dependence) with backward and forward slicing.
- `analyzer/procedure_summaries.py`: per-function summaries (parameters that reach the return value, parameters it mutates, global writes), carried up through calls.
- `analyzer/interprocedural_analyzer.py`: backward slicing across calls using the call sites and summaries; reports what it skipped and what is uncertain.
- `analyzer/slice_retrieval.py`: turns that slice into labelled context (included, left out, uncertain) with an optional token budget; used by `retrieve` and `slice --retrieval slice`.
- `analyzer/ai_reasoner.py`: runs deterministic AST rewrites first and prepares compact context for optional external AI reasoning.
- `analyzer/bytecode_analyzer.py`: inspects compiled function bytecode without executing module-level code.
- `analyzer/verifier.py`: performs syntax, behavior, exception, mutation, runtime, and memory checks.
- `analyzer/patcher.py`: generates diffs and refuses to apply a patch unless verification succeeded.
- `analyzer/reporter.py`: creates the HTML report.
- `analyzer/sarif.py`: exports SARIF 2.1.0.

## Quick start

Requires Python 3.9+ and no third-party packages. Run from the project root.

```bash
python -m analyzer.cli analyze ./your_project      # 1. scan and list the top issues
python -m analyzer.cli analyze ./your_project --json > report.json   # 2. full report for an AI/tool
python -m analyzer.cli slice ./your_project my_function --prompt     # 3. minimal context for ONE function
```

## Commands

Every command has its own `--help` (e.g. `python -m analyzer.cli analyze --help`).

| Command | What it does | Runs your code? |
|---|---|---|
| `analyze <path>` | Scans a file or folder, prints a ranked issue list | No |
| `slice <path> <function>` | Extracts the function plus the code it needs (callees, globals, classes, imports, real call sites) and says what was left out | Only with `--verify` |
| `retrieve <path> <function>` | Statements a function's return value depends on, across calls, with the reason each function is included, what was left out, and what is uncertain | No |
| `pdg <file> <function> --line N` | Statement-level slice inside one function: what influences line N (or `--forward`: what it influences) | No |
| `cfg <file> <function>` | Prints a function's control-flow graph as JSON | No |
| `taint <file>` | Traces untrusted input to dangerous calls | No |
| `demo` | Runs everything on the bundled `sample_project` | Yes (sample only) |

### `analyze` options

| Option | Meaning |
|---|---|
| `--top N` | Show the N highest-ranked issues (default 15, `0` = all) |
| `--json` | Print the full report as JSON instead of the text summary |
| `--html FILE` | Also write a browsable HTML report |
| `--sarif FILE` | Also write SARIF 2.1.0 (GitHub code scanning, CI) |
| `--min-confidence LEVEL` | Hide findings below `low`/`medium`/`high` confidence (default `medium`); the summary says how many were hidden. `--fail-on` only considers what is shown. HTML/SARIF files always contain everything |
| `--ignore RULES` | Hide rule IDs everywhere, e.g. `--ignore CMP-001,DEF-008` |
| `--include-tests` | Also scan `test_*.py` / `*_test.py` (skipped by default) |
| `--fail-on LEVEL` | Exit 1 if any issue is at least `critical`/`high`/`medium`/`low`/`info` |

Exit codes (all commands): `0` success; `1` findings at or above `--fail-on`, or the requested function was not found; `2` input the tool cannot use (nothing to analyze, a missing/unreadable/unparsable file, a report that cannot be written); `3` internal error. A file that cannot be read or is nested too deeply to analyze is skipped and reported as a `SYN-001` finding instead of stopping the scan.

### `slice` options and what a slice contains

`--depth N` (call-graph hops, default 2), `--retrieval callees|slice` (how callee code is chosen, see below; default `callees`), `--prompt` (print only the AI prompt), `--task auto|fix|optimize|review` (what the prompt asks the AI to do), `--min-confidence LEVEL` (findings to include, default `medium`), `--json` (machine-readable report), `--verify` (check the proposed optimization by running it), `--timeout SECONDS` (limit for `--verify`, default 60). The default report may include a proposed optimization, but **nothing is executed unless you pass `--verify`** - use it on trusted code only. `--verify` cannot be combined with `--prompt` or `--json`.

Python API: `slice_and_optimize_symbol(...)` still verifies by default; pass `run_verification=False` to execute nothing. `verify_optimization(...)` always executes the code it is given; its `extra_globals` argument was replaced by `dependency_sources` (a list of source strings).

The function can be named `name`, `Class.method`, or `path/file.py::name`. If a name exists in several files the command lists the candidates instead of guessing; if it does not exist it suggests close matches.

A slice contains, in this order: the imports actually used; module-level constants/config the code reads (including ones imported from other project files, inlined); classes it references; the functions it calls (up to `--depth`); the target; and the real call sites that call it today (with their arguments). Decorators and default-value expressions are included. The report also lists what was **left out**: callees beyond `--depth`, library calls, and the count of unrelated functions/files. Token figures are estimates (about 4 characters per token), not model-counted.

`--prompt` output is organised for an AI, in this order: the target; **behavior that must not change** (signature, what it returns and raises, arguments it mutates, module state it writes, I/O/random/time calls - all read from the code); **how it is called today** (real call sites and the argument values seen, or an explicit "unknown input ranges" when there are no callers); **findings grouped by confidence** (probably real / check before acting / weak signals), each with the flagged line and a "verify" hint, and findings in dependencies marked do-not-edit; the code; what was left out; and a response format that makes the AI say which findings it rejected as false positives and how each preserved behavior is kept. Advice about dependencies and low-confidence hints are left out and counted.

### Dependence-guided retrieval (`retrieve`, `slice --retrieval slice`)

The default slice pastes whole callee functions up to `--depth`. `retrieve` instead keeps only the statements the function's **return value** depends on, following calls only as far as each call needs:

```bash
python -m analyzer.cli retrieve ./your_project process_payment            # text, with "Left out" and "Uncertain" lists
python -m analyzer.cli retrieve ./your_project process_payment --budget 400 --json
python -m analyzer.cli slice ./your_project process_payment --prompt --retrieval slice
```

Options for `retrieve`: `--line N` (slice from a line instead of the return value), `--var NAME` (only follow that variable at `--line`), `--depth N` (call depth, default 3), `--budget TOKENS` (drop the deepest functions first and say so), `--json`.

What you get: for each function, the lines that matter and why it is there (for example "return value used at file.py:20"); the functions that were reachable but left out, with the reason (not on a dependence path, depth limit, budget); calls that could not be decided (unresolved, or several possible targets); and arguments dropped because the callee ignores them. Arguments that contain a call or a `:=` are never dropped.

With `slice --retrieval slice` the target function stays complete and only its callee code is narrowed. Use the default for fix and review tasks if the task may involve a callee that is called only for side effects (logging, notifications): such a callee is left out when the return value does not depend on it. The prompt names what was left out.

On the retrieval benchmark (6 small cases, same depth) this gives precision 1.0 against 0.68 and about 70% fewer tokens, but recall 0.78 against 0.95, so it can miss code the default finds. Treat it as opt-in.

## What gets analyzed (and what does not)

- **Only `.py` files.** Files in other languages (`.js`, `.ts`, `.java`, ...) are ignored, and the report lists them under `Not analyzed` / `skipped_files` so a clean result is never mistaken for full coverage. If there are no Python files at all, the command exits with code 2.
- **Skipped folders:** `.git`, `venv`, `.venv`, `env`, `node_modules`, `build`, `dist`, `site-packages`, `__pycache__`, tool caches, `*.egg-info`.
- **Test files** are skipped unless you pass `--include-tests`.
- **Encoding:** UTF-8 (with or without BOM) and `# coding:` declarations are honoured. A file that cannot be decoded or parsed is reported as a `SYN-001` finding; the rest of the scan continues, but that file gets no other checks.
- **This is pattern-based analysis, not a line-by-line proof of correctness.** Every file is parsed into a syntax tree and each node is tested against a fixed set of rules (see rule IDs in the report). Code that matches no rule produces no finding, so a clean report does not mean the code is bug-free.
- **Taint tracing** follows untrusted input (`input()`, `request.*`, `sys.argv`, environment variables) through assignments, branches, loops, return values and calls between functions and files, and stops at sanitizers (`int()`, `float()`, `shlex.quote()`, `os.path.basename()`, `secure_filename()`, `ast.literal_eval()` for the sink kinds they protect). Module-level scripts are traced too. It does not model aliasing, dynamic dispatch, callbacks or framework-specific sanitizers.
- **A function parameter is not treated as untrusted by itself.** It becomes a finding only when a caller passes untrusted data into it (reported as a traced flow with the call chain). A parameter of a function that nothing in the analyzed code calls is reported only as a *possible* flow (`Possible taint flow`, severity low) and only for code-execution, command and SQL sinks; file-path sinks (`open`) are not reported that way.

## Silencing a false positive

- One line: add `# noqa` (all rules) or `# noqa: SEC-001, DEF-006` (listed rules) to the flagged line. For function-level findings (`DEF-006`, `CMP-001`) put it on the `def` line. flake8/ruff codes such as `# noqa: F401` are understood too.
- Everywhere: `--ignore CMP-001`.
- JSON findings include a `snippet` (the flagged source line) so a reader or AI does not need to open the file.

## Adding a rule

For a rule about a function call, add a function to `analyzer/call_rules.py`: take a `CallContext`, return a `RuleHit` or `None`, decorate with `@call_rule`, then add one row to `CASES` in `tests/test_call_rules.py` (a snippet that triggers it and one that must not). A test fails if a registered rule has no row. Rules about other syntax (loops, assignments, exception handlers) live as `visit_*` methods in `analyzer/rules.py`.

## Confidence

Every finding has a confidence, separate from severity: **high** (pattern definitely present and almost always worth fixing, or untrusted data traced from a real source), **medium** (definitely present but depends on context, or advisory), **low** (heuristics: parameter-only taint, possible nested-loop cost, complexity hotspots). The grading lives in one table, `analyzer/confidence.py`, and a test fails if a rule has no entry.

## Reading the report

| Prefix | Meaning |
|---|---|
| `DEF-` | Defects (unused imports/variables, unreachable code, swallowed exceptions, ...) |
| `SEC-` / `TAINT-` | Security patterns / untrusted-input flows (merged when they hit the same line). Traced flows are critical; `Possible taint flow` entries are low severity and need a human to decide whether the function really receives outside input |
| `OPT-` | Performance patterns |
| `CMP-` | Complexity hotspots (ranked by cognitive complexity) |
| `SYN-` | File could not be parsed |

`[AI-ESCALATE]` marks findings where wider code context would help a human or AI judge them.

## Benchmark

`python -m benchmarks.run` scores the analyzer against programs whose correct answer is known:

- `benchmarks/detection/bad/` - code with annotated bugs (`# expect: SEC-001`); reports true/false positives and misses per rule.
- `benchmarks/detection/safe/` - tricky but correct code that must produce **no** findings.
- `benchmarks/context/` - small projects used to check slices: required code present, unrelated code absent, and the slice must **run on its own and return the same results** as the original function.

`tests/test_benchmark.py` fails the test suite if any of this regresses. When you fix a false positive or add a rule, add the case to the corpus first. The corpus is small and written by the analyzer's author, so a perfect score means "no known regressions", not "accurate on all code"; grow it with real-world cases.

`python -m benchmarks.retrieval_run [--config B]` scores context retrieval: precision and recall of the functions included for a target against functions a reader must see and ones known to be irrelevant, plus tokens. Configuration A is the default fixed-depth slice, B is `retrieve`. Baselines are in `benchmarks/golden/` and `tests/test_retrieval_baseline.py` fails if either gets worse. `--update` re-records them.

The slicing code is also checked by differential fuzz tests (`tests/test_slice_fuzz.py`): random programs are cut down to their slice, everything else becomes `pass`, and both versions are run on the same inputs. `tests/test_adversarial.py` holds hand-written awkward cases; known gaps are kept as expected failures so they stay visible.

Run the tests with `python -m pytest -q` or `python -m unittest discover -s tests -v`.

## Research basis and how it informs this implementation

The following research informed design choices. The implementation is intentionally a practical lightweight subset, not a reimplementation of these complete techniques.

1. **Abstract interpretation / fixed-point static analysis** — Patrick Cousot and Radhia Cousot, “Abstract Interpretation: A Unified Lattice Model for Static Analysis of Programs by Construction or Approximation of Fixpoints,” POPL 1977. DOI: [10.1145/512950.512973](https://doi.org/10.1145/512950.512973). This motivates explicit abstract program facts and conservative joins. The taint engine now processes statements in order and merges possible facts across branches/loops; it is not a general abstract interpreter.
2. **Interprocedural dataflow analysis** — Thomas Reps, Susan Horwitz, and Mooly Sagiv, “Precise Interprocedural Dataflow Analysis via Graph Reachability,” POPL 1995. DOI: [10.1145/199448.199462](https://doi.org/10.1145/199448.199462). This establishes a principled graph-reachability approach for classes of finite distributive dataflow problems. It informs the longer-term direction for interprocedural taint; the current implementation remains intraprocedural and does not claim IFDS precision.
3. **Property-based random testing** — Koen Claessen and John Hughes, “QuickCheck: A Lightweight Tool for Random Testing of Haskell Programs,” ICFP 2000. DOI: [10.1145/357766.351266](https://doi.org/10.1145/357766.351266). This motivates generated inputs for checking program properties. Our generator is much simpler and is not a QuickCheck implementation.
4. **Directed automated random testing** — Patrice Godefroid, Nils Klarlund, and Koushik Sen, “DART: Directed Automated Random Testing,” PLDI 2005. DOI: [10.1145/1065010.1065036](https://doi.org/10.1145/1065010.1065036). DART combines interface extraction, random test generation, and execution feedback to explore paths. The current analyzer adopts only the interface-aware sampling and dynamic comparison aspects; it does not implement DART's constraint solving or systematic path exploration.
5. **Cyclomatic complexity** — Thomas J. McCabe, “A Complexity Measure,” IEEE Transactions on Software Engineering, 1976. DOI: [10.1109/TSE.1976.233837](https://doi.org/10.1109/TSE.1976.233837). This underpins the McCabe decision-path metric already extracted by the parser and now included in summary-level maintainability metrics.
6. **Python-specific interprocedural analysis (preprint)** — Zinan Gu, Haoxiang Yan, and Peisen Yao, “PyFlow: An Inter-procedural Static Analysis Framework for Python,” arXiv:2608.07026 (2026). [arXiv record](https://arxiv.org/abs/2608.07026). This recent preprint discusses Python-specific challenges such as dynamic dispatch, descriptors, exceptions, and interprocedural flow. It reinforces why a lightweight AST implementation should clearly state its scope rather than claim full program coverage.

7. **Interprocedural slicing** — Susan Horwitz, Thomas Reps and David Binkley, “Interprocedural Slicing Using Dependence Graphs,” ACM TOPLAS, 1990. The `retrieve` command is a summary-based approximation that keeps call-site-specific argument binding. It does not build the system dependence graph or use the linkage grammar of the paper.
8. **Similarity-based and learned retrieval** — DraCo (dataflow-guided retrieval), GraphCoder (code context graph retrieval) and DyRetriever (partial dependency graph retrieval) were studied but are **not implemented**. Retrieval here follows dependences only; it does no similarity search or embedding.

## Current limitations

- Only Python is supported; no multi-language analysis.
- Rules are a fixed, hand-written set; absence of findings is not proof of safety.
- Module-level code is not taint-traced.

- Slicing (`retrieve`, `pdg`, `slice --retrieval slice`) has no alias or heap analysis, matches calls by name and signature, and does not model state shared through globals, `nonlocal` closures, or objects changed in another method (except through `self`). A `return` inside `try` with a `return` in `finally` is not modelled. Slices preserve return values, not exceptions. Very large single functions (thousands of statements) are slow.
- Python's dynamic features (reflection, monkey-patching, dynamic imports, descriptors, metaclasses, and runtime-generated code) limit static resolution.
- Taint analysis does not perform full interprocedural or heap/alias analysis and has no universal sanitizer model.
- CFG construction is structured and conservative, not a complete CPython control-flow semantics implementation.
- Generated inputs do not guarantee edge coverage. Add project-specific tests and invariants for important functions.
- Runtime verification executes code and is not a security sandbox.
- Import aliases (`import os as o`, `from os import system as s`) are resolved by name, from imports anywhere in the file; the resolver does not model scopes or reassignment.
- Call-graph edges for `obj.method()` with an unknown receiver type link to a project method of that name when it is the only candidate, except for names of built-in container/string/file methods (`get`, `append`, `join`, ...). Both a missing edge and a wrong one are possible.
- Verification loads the imports and module-level constants the function reads. Methods are checked against a blank stand-in for `self`, so behavior that depends on instance state shows up as not verified.
- An automatic rewrite re-prints the function, so formatting changes. Comments are put back where their line survived unchanged; the rest are listed in the proposal's rationale.
- Timing results vary by machine, interpreter, workload, and system load. Treat small differences as noise and benchmark representative inputs.
- AI suggestions can be incorrect. Review diffs and require behavioral tests before applying changes.
