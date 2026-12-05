def total(nums):
    return sum([n * n for n in nums])  # expect: OPT-004


def lines(handle):
    return handle.readlines()  # expect: OPT-009


def positions(a, b):
    out = []
    for x in a:
        for y in b:
            out.append(a.index(y))  # expect: OPT-006
    return out
