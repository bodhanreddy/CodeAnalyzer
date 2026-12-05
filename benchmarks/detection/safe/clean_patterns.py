from __future__ import annotations

import ast
import hashlib
import json
import subprocess


def parse(text):
    return ast.literal_eval(text)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(args):
    return subprocess.run(args, check=True)


def counter():
    count = 0

    def bump():
        nonlocal count
        count += 1

    bump()
    return count


def closure_user(items):
    limit = 3

    def ok(x):
        return x < limit

    return [i for i in items if ok(i)]


def collect(a, b):
    out = []
    for x in a:
        for y in b:
            out.append((x, y))
    return out


def best_effort(path):
    try:
        return json.loads(path)
    except Exception:
        # malformed input is expected here; callers treat None as "no data"
        pass
    return None


def total(nums):
    return sum(n * n for n in nums)


def query(cur, name):
    cur.execute("select * from t where n = ?", (name,))


def explicit_none(flag):
    return flag is None
