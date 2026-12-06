"""Run behavioral verification in a separate Python process.

This contains the ordinary ways analyzed code can disturb the analyzer: hanging,
exiting, crashing or printing.  It is NOT a security sandbox - the child runs as
the same user with the same file, network and environment access.
"""
from __future__ import annotations

import json
import os
import pickle
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

DEFAULT_TIMEOUT = 60.0

# ``sys`` is built in, so nothing can be imported from the working directory
# before the parent's search path replaces the child's.
_BOOTSTRAP = (
    "import sys; sys.path[:] = sys.argv[2:]; "
    "from analyzer.isolation import _child_main; _child_main(sys.argv[1])"
)


def _kill(proc: subprocess.Popen) -> None:
    """Stop the child and, on POSIX, everything left in its process group."""
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError):
        pass
    proc.wait()


def run_isolated(request: Dict[str, Any], timeout: float) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return ``(result_fields, "")``, or ``(None, reason)`` if there is no result.

    The reply comes back as JSON, never pickle, so the child cannot make this
    process execute anything.
    """
    try:
        payload = pickle.dumps(request)
    except Exception as exc:
        return None, f"Test inputs could not be sent to the verification process: {type(exc).__name__}: {exc}"

    search_path = [p for p in sys.path if p]
    package_root = str(Path(__file__).resolve().parent.parent)
    if package_root not in search_path:
        search_path.append(package_root)

    with tempfile.TemporaryDirectory() as tmp:
        reply = Path(tmp) / "result.json"
        try:
            proc = subprocess.Popen(
                [sys.executable, "-c", _BOOTSTRAP, str(reply), *search_path],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=os.name == "posix",
            )
        except OSError as exc:
            return None, f"Could not start the verification process: {exc}"
        try:
            proc.communicate(payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, f"Verification timed out after {timeout:g} seconds; the process was stopped."
        finally:
            _kill(proc)  # also covers Ctrl+C, which does not reach a separate session

        try:
            data = json.loads(reply.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, f"The verification process ended without a result (exit code {proc.returncode})."
    if "error" in data:
        return None, data["error"]
    return data["result"], ""


def _child_main(reply_path: str) -> None:
    try:
        from dataclasses import asdict

        from .verifier import _verify_in_process

        request = pickle.load(sys.stdin.buffer)
        data = {"result": asdict(_verify_in_process(**request))}
    except BaseException as exc:  # includes SystemExit raised by the analyzed code
        data = {"error": f"Verification stopped: {type(exc).__name__}: {exc}"}
    Path(reply_path).write_text(json.dumps(data), encoding="utf-8")
    os._exit(0)  # do not wait for threads or exit handlers the analyzed code left behind
