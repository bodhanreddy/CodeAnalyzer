import tempfile
import unittest
from pathlib import Path

from analyzer.contract import build_contract, contract_lines
from analyzer.pipeline import analyze_codebase, slice_and_optimize_symbol


class TestContract(unittest.TestCase):
    def test_reads_behavior_from_the_code(self):
        src = (
            "def update(items, key, *, limit: int = 3) -> int:\n"
            "    '''Add key to items.'''\n"
            "    global COUNT\n"
            "    COUNT += 1\n"
            "    items.append(key)\n"
            "    print('added')\n"
            "    if len(items) > limit:\n"
            "        raise ValueError('too many')\n"
            "    return len(items)\n"
        )
        c = build_contract(src, [{"arguments": ["cart", "'a'"]}, {"arguments": ["cart", "key='b'"]}], ["LIMIT"])
        self.assertEqual(c["signature"], "def update(items, key, *, limit: int=3) -> int")
        self.assertEqual(c["docstring"], "Add key to items.")
        self.assertEqual(c["raises"], ["ValueError"])
        self.assertEqual(c["mutates_arguments"], {"items": [".append()"]})
        self.assertEqual(c["writes_module_globals"], ["COUNT"])
        self.assertIn("print", c["side_effects"]["io"])
        self.assertEqual(c["observed_arguments"], {"items": ["cart"], "key": ["'a'", "'b'"]})
        text = "\n".join(contract_lines(c))
        self.assertIn("Mutates its argument `items`", text)
        self.assertIn("Raises: ValueError", text)

    def test_generator_and_decorators(self):
        c = build_contract("@cache\ndef gen(n):\n    for i in range(n):\n        yield i\n", [], [])
        self.assertTrue(c["is_generator"])
        self.assertEqual(c["decorators"], ["cache"])

    def test_pure_function_lists_no_side_effects(self):
        c = build_contract("def add(a, b):\n    return a + b\n", [], [])
        self.assertEqual((c["mutates_arguments"], c["side_effects"], c["raises"]), ({}, {}, []))


def _prompt(files, symbol, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        for name, src in files.items():
            (Path(tmp) / name).write_text(src, encoding="utf-8")
        summary = analyze_codebase(tmp)
        return slice_and_optimize_symbol(summary, symbol, run_verification=False, **kw)[1]


DEFECTIVE = "def add_tag(tag, tags=[]):\n    tags.append(tag)\n    return tags\n\ndef main():\n    return add_tag('x')\n"


class TestPrompt(unittest.TestCase):
    def test_sections_come_in_a_useful_order(self):
        p = _prompt({"m.py": DEFECTIVE}, "add_tag")
        order = ["## Target", "## Behavior that must not change", "## How it is called today",
                 "## Static analysis findings", "## Code", "## Not included", "## Response format"]
        positions = [p.index(h) for h in order]
        self.assertEqual(positions, sorted(positions))

    def test_behavior_section_states_mutation_and_observed_inputs(self):
        p = _prompt({"m.py": DEFECTIVE}, "add_tag")
        self.assertIn("Mutates its argument `tags`", p)
        self.assertIn("`tag`: `'x'`", p)

    def test_findings_are_labelled_unverified_and_graded(self):
        p = _prompt({"m.py": DEFECTIVE}, "add_tag")
        self.assertIn("None has been verified", p)
        self.assertIn("### Probably real (high confidence)", p)
        self.assertIn("DEF-001", p)
        self.assertIn("verify:", p)

    def test_no_callers_is_stated_as_uncertainty(self):
        p = _prompt({"m.py": "def solo(x):\n    return x + 1\n"}, "solo")
        self.assertIn("No callers were found", p)
        self.assertIn("UNKNOWN input ranges", p)

    def test_defects_make_auto_task_a_fix_and_review_mode_forbids_rewrites(self):
        self.assertIn("Fix the real defects", _prompt({"m.py": DEFECTIVE}, "add_tag"))
        self.assertIn("Do NOT rewrite", _prompt({"m.py": DEFECTIVE}, "add_tag", task="review"))
        self.assertIn("Improve the target's performance", _prompt({"m.py": "def solo(x):\n    return x\n"}, "solo"))

    def test_high_confidence_findings_are_listed_before_medium(self):
        code = "import os\n\ndef f(a=[]):\n    try:\n        pass\n    except:\n        pass\n    return a\n"
        p = _prompt({"m.py": code}, "f")
        self.assertLess(p.index("Probably real"), p.index("Check before acting"))

    def test_dependency_findings_are_marked_do_not_edit(self):
        files = {"m.py": "def dep(a=[]):\n    return a\n\ndef target():\n    return dep()\n"}
        p = _prompt(files, "target")
        self.assertIn("in dependency `dep` - do not edit it", p)


if __name__ == "__main__":
    unittest.main()
