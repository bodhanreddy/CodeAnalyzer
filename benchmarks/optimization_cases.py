"""Ground truth for optimization verification.

Each case is an original function and a candidate replacement.  ``correct`` says
whether the candidate really preserves behavior; the verifier must agree.

* correct candidates must be ACCEPTED (and, where ``faster`` is set, measured faster)
* incorrect candidates must be REJECTED
* ``known_gap`` cases are ones the current verifier is expected to judge wrongly
  (a bad rewrite it accepts, or a good one it rejects).  They document the limits
  of the method; they are reported but never fail the gate.
"""
from __future__ import annotations

from typing import Any, Dict, List

BIG = list(range(1500))

CASES: List[Dict[str, Any]] = [
    # ---------------------------------------------------------------- correct
    {
        "name": "membership list -> set (same result, faster)", "symbol": "common",
        "original": "def common(a, b):\n    out = []\n    for x in a:\n        if x in b:\n            out.append(x)\n    return out\n",
        "candidate": "def common(a, b):\n    lookup = set(b)\n    return [x for x in a if x in lookup]\n",
        "inputs": [((BIG, BIG[::-1]), {}), (([], [1]), {}), (([1, 1, 2], [1]), {})],
        "correct": True, "faster": True,
    },
    {
        "name": "string += in loop -> join", "symbol": "render",
        "original": "def render(parts):\n    s = ''\n    for p in parts:\n        s += str(p) + ','\n    return s\n",
        "candidate": "def render(parts):\n    return ''.join(str(p) + ',' for p in parts)\n",
        "inputs": [(([],), {}), ((['a', 1, None],), {}), (((list(range(2000))),), {})],
        "correct": True, "faster": False,
    },
    {
        "name": "sum of list comprehension -> generator", "symbol": "squares",
        "original": "def squares(nums):\n    return sum([n * n for n in nums if n > 0])\n",
        "candidate": "def squares(nums):\n    return sum(n * n for n in nums if n > 0)\n",
        "inputs": [(([],), {}), (([-1, 2, 3],), {}), ((list(range(100)),), {})],
        "correct": True, "faster": False,
    },
    {
        "name": "mutation preserved: in-place sort kept", "symbol": "sort_in_place",
        "original": "def sort_in_place(items):\n    items.sort()\n    return items\n",
        "candidate": "def sort_in_place(items):\n    items.sort(reverse=False)\n    return items\n",
        "inputs": [(([3, 1, 2],), {}), (([],), {})],
        "correct": True, "faster": False,
    },
    # -------------------------------------------------------------- incorrect
    {
        "name": "off-by-one in range", "symbol": "first_n",
        "original": "def first_n(items, n):\n    return [items[i] for i in range(n)]\n",
        "candidate": "def first_n(items, n):\n    return [items[i] for i in range(n - 1)]\n",
        "inputs": [(([1, 2, 3], 2), {}), (([1, 2, 3], 3), {})],
        "correct": False,
    },
    {
        "name": "set() dedupe silently reorders and drops duplicates", "symbol": "tags",
        "original": "def tags(items):\n    return [i for i in items]\n",
        "candidate": "def tags(items):\n    return list(set(items))\n",
        "inputs": [((['b', 'a', 'b'],), {})],
        "correct": False,
    },
    {
        "name": "returns generator instead of list", "symbol": "evens",
        "original": "def evens(nums):\n    return [n for n in nums if n % 2 == 0]\n",
        "candidate": "def evens(nums):\n    return (n for n in nums if n % 2 == 0)\n",
        "inputs": [(([1, 2, 3, 4],), {})],
        "correct": False,
    },
    {
        "name": "stops mutating its argument", "symbol": "add_tag",
        "original": "def add_tag(tags, tag):\n    tags.append(tag)\n    return len(tags)\n",
        "candidate": "def add_tag(tags, tag):\n    return len(tags + [tag])\n",
        "inputs": [((['a'], 'b'), {})],
        "correct": False,
    },
    {
        "name": "different exception type", "symbol": "ratio",
        "original": "def ratio(a, b):\n    return a / b\n",
        "candidate": "def ratio(a, b):\n    if b == 0:\n        raise ValueError('zero')\n    return a / b\n",
        "inputs": [((1, 2), {}), ((1, 0), {})],
        "correct": False,
    },
    {
        "name": "swallows an error the original raised", "symbol": "parse",
        "original": "def parse(s):\n    return int(s)\n",
        "candidate": "def parse(s):\n    try:\n        return int(s)\n    except ValueError:\n        return 0\n",
        "inputs": [(('12',), {}), (('x',), {})],
        "correct": False,
    },
    {
        "name": "syntax error in candidate", "symbol": "f",
        "original": "def f(x):\n    return x\n",
        "candidate": "def f(x)\n    return x\n",
        "inputs": [((1,), {})],
        "correct": False,
    },
    {
        "name": "candidate defines a different function name", "symbol": "f",
        "original": "def f(x):\n    return x\n",
        "candidate": "def g(x):\n    return x\n",
        "inputs": [((1,), {})],
        "correct": False,
    },
    # ------------------------------------------- fuzz-only (no explicit inputs)
    {
        "name": "fuzz alone catches an off-by-one on lists", "symbol": "total",
        "original": "def total(numbers):\n    return sum(numbers)\n",
        "candidate": "def total(numbers):\n    return sum(numbers[1:])\n",
        "inputs": None,
        "correct": False,
    },
    # ------------------------------------------------------------ known gaps
    {
        "name": "differs only for lists longer than 100 (sampling misses it)", "symbol": "head",
        "original": "def head(items):\n    return items[:200]\n",
        "candidate": "def head(items):\n    return items[:100]\n",
        "inputs": None,
        "correct": False, "known_gap": True,
    },
    {
        "name": "differs only for a dict key the fuzzer never generates", "symbol": "price",
        "original": "def price(order):\n    base = order.get('qty', 1) * 10\n    return base - 5 if order.get('coupon') == 'SAVE5' else base\n",
        "candidate": "def price(order):\n    return order.get('qty', 1) * 10\n",
        "inputs": None,
        "correct": False, "known_gap": True,
    },
    {
        "name": "correct rewrite of a random function is rejected (outputs differ run to run)", "symbol": "pick",
        "original": "import random\n\ndef pick(items):\n    return random.choice(items) if items else None\n",
        "candidate": "import random\n\ndef pick(items):\n    if not items:\n        return None\n    return items[random.randrange(len(items))]\n",
        "inputs": [(([1, 2, 3, 4, 5, 6, 7, 8],), {})] * 5,
        "correct": True, "known_gap": True,
    },
]
