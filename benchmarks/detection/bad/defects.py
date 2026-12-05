import json  # expect: DEF-005


def add_tag(tag, tags=[]):  # expect: DEF-001
    tags.append(tag)
    return tags


def check(flag, value):
    if flag == None:  # expect: DEF-003
        return 0
    return value


def early(x):
    return x
    print("never")  # expect: DEF-004


def swallow():
    try:
        risky()
    # expect-next: DEF-008
    except Exception:
        pass


def risky():
    return 1


def unused_store(n):  # expect: DEF-006
    temp = n * 2
    return n


def bare():
    try:
        risky()
    except:  # expect: DEF-002
        return None
