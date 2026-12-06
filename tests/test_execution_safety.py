"""Running analyzed code must be opt-in, contained in a child process, and
limited to the files the target really depends on."""
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Every call appends to the marker file, so its existence proves code ran.
MARKING_TARGET = """
def target(nums):
    open({marker!r}, "a").write("ran")
    return sum([n for n in nums])
"""


def _run(args, timeout=40):
    # A child interpreter: a regression here must fail the test, not hang or kill the runner.
    return subprocess.run(
        [sys.executable, *args], cwd=ROOT, capture_output=True, text=True,
        timeout=timeout, stdin=subprocess.DEVNULL,
    )


class _ProjectCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.marker = str(self.dir / "marker")

    def write(self, name, source):
        (self.dir / name).write_text(textwrap.dedent(source).format(marker=self.marker), encoding="utf-8")

    def slice(self, *flags):
        return _run(["-m", "analyzer.cli", "slice", str(self.dir), "target", *flags])


class TestExecutionIsOptIn(_ProjectCase):
    def setUp(self):
        super().setUp()
        self.write("m.py", MARKING_TARGET)

    def assert_nothing_ran(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(self.marker), "analyzed code was executed")

    def test_prompt_runs_nothing(self):
        self.assert_nothing_ran(self.slice("--prompt"))

    def test_json_runs_nothing(self):
        proc = self.slice("--json")
        self.assert_nothing_ran(proc)
        json.loads(proc.stdout)

    def test_default_report_runs_nothing_and_says_how_to_verify(self):
        proc = self.slice()
        self.assert_nothing_ran(proc)
        self.assertIn("Optimization Proposal", proc.stdout)
        self.assertIn("--verify", proc.stdout)

    def test_verify_flag_runs_the_code(self):
        proc = self.slice("--verify")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.path.exists(self.marker))
        self.assertIn("Verification: PASSED", proc.stdout)

    def test_verify_cannot_be_combined_with_prompt_or_json(self):
        for flag in ("--prompt", "--json"):
            proc = self.slice("--verify", flag)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--verify cannot be combined", proc.stderr)
        self.assertFalse(os.path.exists(self.marker))

    def test_timeout_must_be_a_positive_finite_number(self):
        for value in ("0", "-1", "inf", "nan", "soon"):
            proc = self.slice("--verify", "--timeout", value)
            self.assertEqual(proc.returncode, 2, value)
            self.assertIn("positive number of seconds", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
        self.assertFalse(os.path.exists(self.marker))

    def test_library_run_verification_false_runs_nothing(self):
        proc = _run(["-c", textwrap.dedent(f"""
            from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol
            s = analyze_codebase({str(self.dir)!r})
            _, _, proposal, verification = slice_and_optimize_symbol(s, "target", run_verification=False)
            print(proposal is not None, verification)
        """)])
        self.assertEqual(proc.stdout.strip(), "True None", proc.stderr)
        self.assertFalse(os.path.exists(self.marker))


class TestExecutionIsContained(_ProjectCase):
    def verify(self, body):
        self.write("m.py", "def target(nums):\n" + body + "    return sum([n for n in nums])\n")
        return self.slice("--verify", "--timeout", "3")

    def assert_unverified(self, proc, reason):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Verification: NOT VERIFIED", proc.stdout)
        self.assertIn(reason, proc.stdout)

    def test_infinite_loop_times_out(self):
        self.assert_unverified(self.verify("    while True:\n        pass\n"), "timed out after 3")

    def test_sys_exit_is_reported(self):
        self.assert_unverified(self.verify("    import sys\n    sys.exit(0)\n"), "SystemExit")

    def test_hard_process_exit_is_reported(self):
        self.assert_unverified(self.verify("    import os\n    os._exit(7)\n"), "exit code 7")

    def test_target_output_does_not_reach_our_stdout_or_stderr(self):
        proc = self.verify(
            "    import os, sys\n    print('NOISE-A')\n    os.write(1, b'NOISE-B')\n"
            "    sys.stderr.write('NOISE-C')\n"
        )
        self.assertIn("Verification: PASSED", proc.stdout, proc.stderr)
        # The source listing and diff quote the literals once each; execution would add more.
        report = proc.stdout.split("\nVerification:")[1]
        self.assertNotIn("NOISE", report)
        self.assertFalse(proc.stdout.startswith("NOISE"))
        self.assertNotIn("NOISE", proc.stderr)

    @unittest.skipIf(os.name == "nt", "only the direct worker is killed on Windows")
    def test_timeout_also_kills_processes_the_target_started(self):
        late = self.dir / "late"
        child = f"import time; time.sleep(5); open({str(late)!r}, 'w')"
        self.assert_unverified(
            self.verify(
                "    import subprocess, sys\n"
                f"    subprocess.Popen([sys.executable, '-c', {child!r}])\n"
                "    while True:\n        pass\n"
            ),
            "timed out after 3",
        )
        time.sleep(4)
        self.assertFalse(late.exists(), "a process started by the target outlived the timeout")

    def test_unpicklable_inputs_give_a_clear_unverified_result(self):
        proc = _run(["-c", textwrap.dedent("""
            from analyzer.verifier import verify_optimization
            code = "def f(a):\\n    return 1\\n"
            r = verify_optimization("f", code, code, test_inputs=[((lambda: 0,), {})])
            print(r.verified, r.notes[0])
        """)])
        self.assertTrue(proc.stdout.startswith("False "), proc.stderr)
        self.assertIn("could not be sent", proc.stdout)

    def test_modules_planted_in_the_working_directory_are_not_imported_by_the_worker(self):
        self.write("pickle.py", "open({marker!r}, 'w').write('planted')\n")
        proc = _run(["-c", textwrap.dedent(f"""
            import os, sys
            sys.path.insert(0, {str(ROOT)!r})
            from analyzer.verifier import verify_optimization
            os.chdir({str(self.dir)!r})
            sys.path[:] = [p for p in sys.path if p]
            code = "def f(a):\\n    return 1\\n"
            print(verify_optimization("f", code, code, test_inputs=[((1,), {{}})], iterations=1).verified)
        """)])
        self.assertEqual(proc.stdout.strip(), "True", proc.stderr)
        self.assertFalse(os.path.exists(self.marker))


class TestOnlyRealDependenciesAreLoaded(_ProjectCase):
    def test_same_named_function_in_unrelated_file_is_not_executed(self):
        self.write("a.py", """
            def helper(n):
                return n

            def target(nums):
                return sum([helper(n) for n in nums])
        """)
        self.write("z.py", """
            def helper(n, log=open({marker!r}, "w").write("unrelated")):
                return -999
        """)
        proc = self.slice("--verify")
        self.assertIn("Verification: PASSED", proc.stdout, proc.stderr)
        self.assertFalse(os.path.exists(self.marker), "unrelated z.py code was executed")

    def test_duplicate_dependency_names_prefer_the_closest_and_are_reported(self):
        self.write("m.py", """
            from z import other

            def helper(n=0):
                return n

            def target(nums):
                return sum([helper(n) for n in nums]) + other()
        """)
        # other() never reaches z.helper at run time, so only a wrong pick for target() can run it.
        self.write("z.py", """
            def helper(n=0):
                open({marker!r}, "w").write("deeper helper used")
                return 0

            def other():
                return 0 if True else helper()
        """)
        proc = self.slice("--verify")
        self.assertIn("Verification: PASSED", proc.stdout, proc.stderr)
        self.assertFalse(os.path.exists(self.marker), "the deeper same-named function replaced the direct one")
        self.assertIn("share a name", proc.stdout)

    def test_imported_dependency_chain_is_loaded(self):
        self.write("base.py", """
            def double(n):
                return n * 2
        """)
        self.write("mid.py", """
            from base import double

            def helper(n):
                return double(n) + 1
        """)
        self.write("m.py", """
            from mid import helper

            def target(nums):
                return sum([helper(n) for n in nums])
        """)
        proc = self.slice("--verify")
        self.assertIn("Verification: PASSED", proc.stdout, proc.stderr)


if __name__ == "__main__":
    unittest.main()
