import json  # unused import (DEF-005)


def append_tag(tag, tags=[]):  # mutable default (DEF-001)
    tags.append(tag)
    return tags


def total_positive_squares(numbers):
    # Unnecessary list allocation inside sum() (OPT-004)
    return sum([x * x for x in numbers if x > 0])


def find_common_ids(primary_ids, allowed_ids):
    matches = []
    for pid in primary_ids:
        for role in ("admin", "editor"):
            if pid in [101, 102, 103, 104, 105]:  # nested loop linear check (OPT-002)
                matches.append((pid, role))
    return matches


def index_records(records):
    indexed = {}
    for i in range(len(records)):  # range(len(...)) (OPT-003)
        rec = records[i]
        if rec.get("active") == True:  # == True (DEF-003)
            indexed[rec["id"]] = rec
    return indexed
