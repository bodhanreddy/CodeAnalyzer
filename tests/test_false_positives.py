import tempfile
import unittest
from pathlib import Path

from analyzer.pipeline import analyze_codebase


def _issues(code: str, rule: str):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "mod.py"
        f.write_text(code, encoding="utf-8")
        summary = analyze_codebase(str(f))
        return [i for i in summary.issues if i.rule_id == rule]


class TestFalsePositiveRegressions(unittest.TestCase):
    def test_future_import_not_reported_unused(self):
        self.assertEqual(_issues("from __future__ import annotations\n\nx = 1\n", "DEF-005"), [])

    def test_real_unused_import_still_reported(self):
        self.assertEqual(len(_issues("import os\n\nx = 1\n", "DEF-005")), 1)

    def test_nonlocal_write_is_not_dead_store(self):
        code = (
            "def outer():\n"
            "    count = 0\n"
            "    def bump():\n"
            "        nonlocal count\n"
            "        count += 1\n"
            "    bump()\n"
            "    return count\n"
        )
        self.assertEqual(_issues(code, "DEF-006"), [])

    def test_closure_read_and_nested_def_are_uses(self):
        code = (
            "def outer(items):\n"
            "    limit = 3\n"
            "    def helper(x):\n"
            "        return x < limit\n"
            "    def other(y):\n"
            "        return helper(y)\n"
            "    return [other(i) for i in items]\n"
        )
        self.assertEqual(_issues(code, "DEF-006"), [])

    def test_real_dead_store_still_reported(self):
        self.assertEqual(len(_issues("def f():\n    unused = 1\n    return 2\n", "DEF-006")), 1)

    def test_exec_reported_once_with_taint_merged(self):
        code = "def run(user_code):\n    exec(user_code)\n"
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "mod.py"
            f.write_text(code, encoding="utf-8")
            issues = analyze_codebase(str(f)).issues
        at_exec = [i for i in issues if i.line == 2]
        self.assertEqual([i.rule_id for i in at_exec], ["SEC-001"])
        self.assertEqual(at_exec[0].evidence.get("also_reported_as"), "TAINT-003")

    def test_commented_silent_except_is_not_reported(self):
        code = "def f():\n    try:\n        g()\n    except Exception:\n        # best effort cleanup\n        pass\n"
        self.assertEqual(_issues(code, "DEF-008"), [])

    def test_uncommented_silent_except_still_reported(self):
        code = "def f():\n    try:\n        g()\n    except Exception:\n        pass\n"
        self.assertEqual(len(_issues(code, "DEF-008")), 1)

    def test_append_in_nested_loop_not_flagged_but_index_is(self):
        base = "def f(a, b):\n    out = []\n    for x in a:\n        for y in b:\n            {}\n    return out\n"
        self.assertEqual(_issues(base.format("out.append(y)"), "OPT-006"), [])
        self.assertGreaterEqual(len(_issues(base.format("out.index(y)"), "OPT-006")), 1)


if __name__ == "__main__":
    unittest.main()


class TestRobustness(unittest.TestCase):
    def _scan(self, files):
        from analyzer.pipeline import analyze_codebase
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in files.items():
                (Path(tmp) / name).write_bytes(data)
            return analyze_codebase(tmp)

    def test_non_utf8_file_does_not_abort_scan(self):
        s = self._scan({"ok.py": b"x = 1\n", "latin.py": b'x = "caf\xe9"\n'})
        self.assertEqual(s.files_analyzed, 2)
        self.assertTrue(any(i.rule_id == "SYN-001" for i in s.issues))

    def test_bom_file_is_parsed(self):
        s = self._scan({"bom.py": b"\xef\xbb\xbfx = 1\n"})
        self.assertEqual([i for i in s.issues if i.rule_id == "SYN-001"], [])

    def test_other_languages_are_counted_not_silently_dropped(self):
        s = self._scan({"ok.py": b"x = 1\n", "a.js": b"1\n", "b.js": b"2\n", "c.ts": b"3\n"})
        self.assertEqual(s.to_dict()["skipped_files"], {".js": 2, ".ts": 1})
        self.assertEqual(s.files_analyzed, 1)

    def test_cli_exit_code_2_when_no_python_files(self):
        import contextlib, io
        from analyzer.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.js").write_text("1", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["analyze", tmp]), 2)


class RealWorldReexportTests(unittest.TestCase):
    def _scan(self, files):
        import tempfile, pathlib
        from analyzer.pipeline import analyze_codebase
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                p = pathlib.Path(d, name); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
            return analyze_codebase(d).issues

    def test_explicit_reexport_and_init_not_flagged(self):
        issues = self._scan({"pkg/__init__.py": "from .a import X\n", "pkg/a.py": "import os as os\nX = 1\n"})
        self.assertEqual([i for i in issues if i.rule_id == "DEF-005"], [])

    def test_cross_file_reexport_not_flagged_but_real_unused_is(self):
        issues = self._scan({"a.py": "import dep\n", "b.py": "from a import dep\nimport zzz\n"})
        flagged = [(i.file_path.split("/")[-1], i.line) for i in issues if i.rule_id == "DEF-005"]
        self.assertEqual(flagged, [("b.py", 1), ("b.py", 2)])  # a.py is clean
        self.assertNotIn("a.py", [f for f, _ in flagged])

    def test_flake8_noqa_code_and_usedforsecurity(self):
        issues = self._scan({"m.py": "import os  # noqa: F401\nimport hashlib\nh = hashlib.md5(b'', usedforsecurity=False)\n"})
        self.assertEqual([i.rule_id for i in issues if i.rule_id in ("DEF-005", "SEC-006")], [])
