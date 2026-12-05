PASSWORD = "hunter2-prod-secret"  # expect: SEC-003

COLORS = {"red": 1, "red": 2}  # expect: DEF-007


def join_all(parts):
    out = ""
    for p in parts:
        out += p  # expect: OPT-001
    return out


def indexes(items):
    result = []
    for i in range(len(items)):  # expect: OPT-003
        result.append(items[i])
    return result


def walk(mapping):
    for key in mapping.keys():  # expect: OPT-008
        print(key)


def overlap(a, b):
    out = []
    for x in a:
        for y in b:
            if y in [1, 2, 3]:  # expect: OPT-002
                out.append((x, y))
    return out


def overlap_with_variable(a, b, allowed):
    out = []
    for x in a:
        for y in b:
            if y in allowed:  # gap: OPT-002
                out.append((x, y))
    return out


def after_raise(x):
    if x:
        raise ValueError("bad")
        print("never")  # expect: DEF-004
    return x


def after_continue(rows):
    for r in rows:
        continue
        print(r)  # expect: DEF-004
