from __future__ import annotations

import ast
import copy
import random
import statistics
import time
import tracemalloc
import types
from typing import Any, Callable, Dict, List, Optional, Tuple

from .bytecode_analyzer import profile_bytecode
from .isolation import DEFAULT_TIMEOUT, run_isolated
from .models import VerificationResult


def check_syntax(code: str) -> Tuple[bool, Optional[str]]:
    try:
        tree = ast.parse(code)
        compile(tree, "<verification>", "exec")
        return True, None
    except (SyntaxError, ValueError, TypeError) as exc:
        line = getattr(exc, "lineno", None)
        prefix = f" at line {line}" if line else ""
        return False, f"{type(exc).__name__}{prefix}: {exc}"


def _load_function(
    code: str, func_name: str, extra_globals: Optional[Dict[str, Any]] = None
) -> Callable[..., Any]:
    """Load a target function for behavioral verification.

    Important: `exec` executes the supplied module code, so this is only called
    inside the verification child process (see ``isolation``). Only verify code
    from a trusted project or run the analyzer in a disposable OS/container
    sandbox: a separate process is not a security sandbox.
    """
    ns: Dict[str, Any] = {"__builtins__": __builtins__}
    if extra_globals:
        ns.update(extra_globals)
    exec(compile(code, "<verify_exec>", "exec"), ns)
    short_name = func_name.split(".")[-1]
    fn = ns.get(short_name)
    if fn is None or not callable(fn):
        raise ValueError(f"Function '{short_name}' not found in code snippet.")
    return fn


def _annotation_name(annotation: Optional[ast.expr]) -> str:
    if annotation is None:
        return ""
    try:
        return ast.unparse(annotation).lower()
    except Exception:
        return ""


def _values_for_parameter(name: str, annotation: str, index: int, rng: random.Random) -> List[Any]:
    """Small deterministic, edge-biased value family for property-style tests."""
    low = name.lower()
    annotation = annotation.lower()
    if "bool" in annotation or low.startswith("is_") or low.startswith("has_"):
        return [False, True]
    # Names such as rows/records usually represent a list of mapping objects.
    if ("dict" in annotation and "list" in annotation) or any(
        token in low for token in ("rows", "records", "record_list")
    ):
        return [
            [],
            [{"id": index, "name": "sample", "score": float(index), "active": True}],
            [
                {"id": 1, "name": "alpha", "score": 2.5, "active": True},
                {"id": 2, "name": "beta", "score": -1.0, "active": False},
            ],
        ]
    if "str" in annotation or any(token in low for token in ("str", "name", "text", "tag", "msg", "path", "query")):
        return ["", "x", "line1\nline2", "ümlaut-雪"]
    if "dict" in annotation or "mapping" in annotation or any(
        token in low for token in ("row", "record", "config", "mapping", "metadata", "dict", "map")
    ):
        return [{}, {"id": index, "name": "sample", "active": index % 2 == 0}]
    if "set" in annotation or low.endswith("_set"):
        return [set(), {0, 1, -1}]
    if any(token in annotation for token in ("list", "sequence", "iterable")) or any(
        token in low for token in ("items", "values", "nums", "numbers", "scores", "ids", "list", "tags")
    ):
        element_values = ["alpha", "beta"] if "tag" in low or "str" in annotation else [0, 1, -1]
        return [[], [element_values[0]], element_values, [rng.randint(-10, 10) for _ in range(index + 1)]]
    if "float" in annotation or "decimal" in annotation or "ratio" in low:
        return [-1.0, 0.0, 1.0, rng.random() * 10.0]
    if "int" in annotation or any(token in low for token in ("num", "count", "index", "size", "limit", "age", "id")):
        return [-1, 0, 1, 2**31 - 1, rng.randint(-100, 100)]
    if "optional" in annotation or "none" in annotation:
        return [None, "sample", 0]
    return [None, 0, "", [1, 2], {"key": "value"}]


def generate_fuzz_inputs(
    code: str, func_name: str, count: int = 24, seed: int = 42
) -> List[Tuple[tuple, dict]]:
    """Generate deterministic boundary-focused inputs from function signature.

    This is lightweight property-style sampling, not symbolic execution or a
    proof of equivalence. It includes empty, singleton, negative, boundary,
    Unicode, and nested-container values where the signature suggests them.
    """
    rng = random.Random(seed)
    tree = ast.parse(code)
    short_name = func_name.split(".")[-1]
    target_node = next(
        (
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == short_name
        ),
        None,
    )
    if target_node is None:
        return []

    all_positional = target_node.args.posonlyargs + target_node.args.args
    positional = [arg for arg in all_positional if arg.arg not in {"self", "cls"}]
    kwonly = [arg for arg in target_node.args.kwonlyargs if arg.arg not in {"self", "cls"}]
    cases: List[Tuple[tuple, dict]] = []
    if not positional and not kwonly:
        return [((), {})]

    positional_defaults = len(target_node.args.defaults)
    required_count = max(0, len(all_positional) - positional_defaults)
    required_names = {arg.arg for arg in all_positional[:required_count]}
    optional_positional = [arg for arg in positional if arg.arg not in required_names]
    kw_defaults = {arg.arg: default for arg, default in zip(kwonly, target_node.args.kw_defaults)}

    for i in range(max(1, count)):
        args: List[Any] = []
        kwargs: Dict[str, Any] = {}
        optional_count = i % (len(optional_positional) + 1) if optional_positional else 0
        included_positional = [arg for arg in positional if arg.arg in required_names]
        included_positional += optional_positional[:optional_count]
        for arg in included_positional:
            candidates = _values_for_parameter(arg.arg, _annotation_name(arg.annotation), i, rng)
            args.append(candidates[i % len(candidates)])
        for arg in kwonly:
            has_default = kw_defaults.get(arg.arg) is not None
            if has_default and i % 2 == 0:
                continue
            candidates = _values_for_parameter(arg.arg, _annotation_name(arg.annotation), i, rng)
            kwargs[arg.arg] = candidates[i % len(candidates)]
        cases.append((tuple(args), kwargs))
    return cases


def _deepcopy_case(args: tuple, kwargs: dict) -> Tuple[tuple, dict]:
    try:
        return copy.deepcopy(args), copy.deepcopy(kwargs)
    except Exception:
        # Some user objects cannot be copied. Reuse them, but report the limit.
        return args, kwargs


def _same(left: Any, right: Any) -> bool:
    """Equality that also requires equal types: ``1``, ``1.0`` and ``True`` are different results."""
    if type(left) is not type(right):
        return False
    if isinstance(left, float):
        return left == right or (left != left and right != right)  # NaN matches NaN
    if isinstance(left, (list, tuple)):
        return len(left) == len(right) and all(_same(a, b) for a, b in zip(left, right))
    if isinstance(left, dict):
        keys = {k: k for k in right}  # the right-hand dict's own key objects, to compare key types too
        return len(left) == len(right) and all(
            k in keys and type(keys[k]) is type(k) and _same(v, right[k]) for k, v in left.items())
    return bool(left == right)


def _safe_equal(left: Any, right: Any) -> bool:
    if left is right:
        return True
    try:
        return _same(left, right)
    except Exception:
        try:
            return repr(left) == repr(right)
        except Exception:
            return False


def _run_case(fn: Callable[..., Any], args: tuple, kwargs: dict) -> Tuple[dict, tuple, dict]:
    call_args, call_kwargs = _deepcopy_case(args, kwargs)
    try:
        value = fn(*call_args, **call_kwargs)
        outcome = {"kind": "return", "value": value}
    except Exception as exc:  # Compare matching exceptions instead of aborting verification.
        outcome = {
            "kind": "exception",
            "exception_type": f"{type(exc).__module__}.{type(exc).__qualname__}",
            "message": str(exc),
        }
    return outcome, call_args, call_kwargs


_ENVIRONMENT_ERRORS = ("builtins.NameError", "builtins.ModuleNotFoundError", "builtins.ImportError")


def _environment_failure(outcome: dict) -> Optional[str]:
    """A failure that says the function could not run here, not how it behaves.

    Two versions that both die on an undefined name are not "behaving the same".
    """
    if outcome.get("kind") != "exception":
        return None
    kind, message = outcome.get("exception_type", ""), outcome.get("message", "")
    if kind in _ENVIRONMENT_ERRORS or (kind == "builtins.AttributeError" and "SimpleNamespace" in message):
        return f"{kind.split('.')[-1]}: {message}"
    return None


def _outcomes_equal(left: Tuple[dict, tuple, dict], right: Tuple[dict, tuple, dict]) -> bool:
    l_out, l_args, l_kwargs = left
    r_out, r_args, r_kwargs = right
    if l_out.get("kind") != r_out.get("kind"):
        return False
    if l_out["kind"] == "exception":
        same_result = (
            l_out.get("exception_type") == r_out.get("exception_type")
            and l_out.get("message") == r_out.get("message")
        )
    else:
        same_result = _safe_equal(l_out.get("value"), r_out.get("value"))
    return same_result and _safe_equal(l_args, r_args) and _safe_equal(l_kwargs, r_kwargs)


def _benchmark_callable(
    fn: Callable[..., Any],
    test_inputs: List[Tuple[tuple, dict]],
    iterations: int = 50,
    samples: int = 5,
) -> Tuple[float, float]:
    """Return median batch time and peak traced allocation.

    Each invocation receives a fresh copy so mutating functions do not benchmark
    progressively changed inputs. Copy overhead is included equally for both
    versions, so results are most meaningful for medium/large functions.
    """
    if not test_inputs:
        return 0.0, 0.0

    def run_batch() -> None:
        for args, kwargs in test_inputs:
            call_args, call_kwargs = _deepcopy_case(args, kwargs)
            try:
                fn(*call_args, **call_kwargs)
            except Exception:
                # A matching exception may be the intended behavior for an
                # edge-case input; keep measuring the remaining cases.
                continue

    # Warm-up to reduce one-time interpreter/import effects.
    try:
        run_batch()
    except Exception:
        # Warm-up failures are expected for edge-case inputs; the timed runs
        # below tolerate them the same way.
        pass

    timings: List[float] = []
    for _ in range(max(3, samples)):
        start = time.perf_counter()
        try:
            for _ in range(max(1, iterations)):
                run_batch()
        except Exception:
            # A candidate that raises still yields a timing sample; behavioral
            # correctness is judged separately by the comparison step.
            pass
        timings.append((time.perf_counter() - start) * 1000.0)

    peak_kb = 0.0
    tracemalloc.start()
    try:
        run_batch()
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kb = peak_bytes / 1024.0
    except Exception:
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kb = peak_bytes / 1024.0
    finally:
        tracemalloc.stop()

    return statistics.median(timings), peak_kb


def _first_parameter(code: str, func_name: str) -> Optional[str]:
    short = func_name.split(".")[-1]
    try:
        for node in ast.walk(ast.parse(code)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == short:
                params = node.args.posonlyargs + node.args.args
                return params[0].arg if params else None
    except SyntaxError:
        pass
    return None


def _with_stand_in(fn: Callable[..., Any]) -> Callable[..., Any]:
    def call(*args: Any, **kwargs: Any) -> Any:
        return fn(types.SimpleNamespace(), *args, **kwargs)
    return call


def _unverified(target_symbol: str, note: str, syntax_valid: bool = True, tests_failed: int = 1) -> VerificationResult:
    return VerificationResult(
        target_symbol=target_symbol, syntax_valid=syntax_valid, tests_passed=False,
        tests_run=0, tests_failed=tests_failed, baseline_time_ms=0.0,
        optimized_time_ms=0.0, speedup_factor=0.0, baseline_peak_kb=0.0,
        optimized_peak_kb=0.0, memory_delta_kb=0.0, verified=False,
        notes=[note],
    )


def verify_optimization(
    target_symbol: str,
    original_code: str,
    proposed_code: str,
    test_inputs: Optional[List[Tuple[tuple, dict]]] = None,
    iterations: int = 50,
    dependency_sources: Optional[List[str]] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> VerificationResult:
    """Check syntax, compare results/exceptions/argument mutations, and benchmark.

    This EXECUTES ``original_code``, ``proposed_code`` and ``dependency_sources``
    in a separate process that is stopped after ``timeout`` seconds.

    A zero-test run is never marked verified. Generated fuzz cases are useful
    evidence, but they do not prove semantic equivalence for all inputs.
    """
    syntax_ok, err = check_syntax(proposed_code)
    if not syntax_ok:
        return _unverified(target_symbol, err or "Syntax check failed", syntax_valid=False)

    used_fuzz = not bool(test_inputs)
    if used_fuzz:
        test_inputs = generate_fuzz_inputs(original_code, target_symbol)
    test_inputs = list(test_inputs or [])
    if not test_inputs:
        return _unverified(
            target_symbol, "No explicit or generated test inputs were available; equivalence was not verified.",
            tests_failed=0,
        )

    fields, reason = run_isolated(
        {
            "target_symbol": target_symbol, "original_code": original_code,
            "proposed_code": proposed_code, "test_inputs": test_inputs,
            "iterations": iterations, "used_fuzz": used_fuzz,
            "dependency_sources": list(dependency_sources or []),
        },
        timeout,
    )
    if fields is None:
        return _unverified(target_symbol, reason)
    return VerificationResult(**fields)


def _verify_in_process(
    target_symbol: str,
    original_code: str,
    proposed_code: str,
    test_inputs: List[Tuple[tuple, dict]],
    iterations: int,
    used_fuzz: bool,
    dependency_sources: List[str],
) -> VerificationResult:
    """The part of verification that runs analyzed code; called in the child process."""
    notes: List[str] = []
    extra_globals: Dict[str, Any] = {}
    for source in dependency_sources:  # later definitions replace earlier ones
        try:
            exec(compile(source, "<dep>", "exec"), extra_globals)
        except Exception:
            # Missing/unloadable dependencies show up as an inconclusive result.
            pass

    try:
        orig_fn = _load_function(original_code, target_symbol, extra_globals=extra_globals)
        opt_fn = _load_function(proposed_code, target_symbol, extra_globals=extra_globals)
    except Exception as exc:
        return _unverified(target_symbol, f"Could not load function for verification: {type(exc).__name__}: {exc}")

    if _first_parameter(original_code, target_symbol) in ("self", "cls"):
        orig_fn, opt_fn = _with_stand_in(orig_fn), _with_stand_in(opt_fn)
        notes.append("Method verified against a blank stand-in for `self`; behavior that depends on instance state was not exercised.")

    failed = 0
    successful_cases = 0
    environment_failures: List[str] = []
    for idx, (args, kwargs) in enumerate(test_inputs):
        baseline = _run_case(orig_fn, args, kwargs)
        optimized = _run_case(opt_fn, args, kwargs)
        for side in (baseline, optimized):
            problem = _environment_failure(side[0])
            if problem and problem not in environment_failures:
                environment_failures.append(problem)
        if baseline[0].get("kind") == "return" and optimized[0].get("kind") == "return":
            successful_cases += 1
        if not _outcomes_equal(baseline, optimized):
            failed += 1
            notes.append(
                f"Behavior mismatch on test case #{idx}: baseline={baseline[0]!r}, optimized={optimized[0]!r}, "
                f"baseline_mutation={(baseline[1], baseline[2])!r}, optimized_mutation={(optimized[1], optimized[2])!r}."
            )

    if environment_failures:
        failed = max(failed, 1)
        notes.append(
            "Some cases failed because a name or attribute the function needs was not available "
            f"({'; '.join(environment_failures[:3])}), so they say nothing about behavior; "
            "the result is inconclusive. Pass the missing context or add project-specific tests."
        )
    tests_passed = failed == 0 and successful_cases > 0 and not environment_failures
    if not successful_cases:
        failed = max(failed, 1)
        notes.append("All generated/explicit cases raised exceptions; no successful return path was exercised, so verification is inconclusive.")
    if tests_passed:
        base_ms, base_kb = _benchmark_callable(orig_fn, test_inputs, iterations=iterations)
        opt_ms, opt_kb = _benchmark_callable(opt_fn, test_inputs, iterations=iterations)
    else:
        # Performance for a behaviorally different candidate is not comparable.
        base_ms = opt_ms = base_kb = opt_kb = 0.0
        notes.append("Performance comparison skipped because behavioral equivalence failed.")
    base_bc = profile_bytecode(original_code, target_symbol)
    opt_bc = profile_bytecode(proposed_code, target_symbol)
    bc_delta = opt_bc.instruction_count - base_bc.instruction_count

    speedup = (base_ms / opt_ms) if opt_ms > 0 else 0.0
    mem_delta = opt_kb - base_kb
    if tests_passed:
        mode = "auto-generated edge-biased" if used_fuzz else "explicit"
        notes.append(f"All {len(test_inputs)} {mode} behavioral test cases passed, including argument-mutation checks.")
    if used_fuzz:
        notes.append("Fuzz testing is sampling, not a proof of equivalence; add project-specific tests for stronger confidence.")
    if bc_delta:
        notes.append(f"Bytecode instructions: {base_bc.instruction_count} -> {opt_bc.instruction_count} ({bc_delta:+d}).")
    if tests_passed and speedup > 1.05:
        notes.append(f"Median benchmark measured {speedup:.2f}x speedup over 5 samples.")
    elif tests_passed and speedup < 0.95 and opt_ms > 0:
        notes.append(f"Median benchmark measured a {1 / speedup:.2f}x slowdown.")
    elif tests_passed:
        notes.append("No material runtime change was observed in the median benchmark.")
    if tests_passed:
        notes.append("Runtime measurements include fresh-input copying and should be repeated on representative workloads.")

    return VerificationResult(
        target_symbol=target_symbol, syntax_valid=True, tests_passed=tests_passed,
        tests_run=len(test_inputs), tests_failed=failed, baseline_time_ms=base_ms,
        optimized_time_ms=opt_ms, speedup_factor=speedup, baseline_peak_kb=base_kb,
        optimized_peak_kb=opt_kb, memory_delta_kb=mem_delta,
        verified=tests_passed and len(test_inputs) > 0, notes=notes,
    )
