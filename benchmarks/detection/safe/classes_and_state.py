import os
from dataclasses import dataclass

LIMIT = int(os.environ.get("LIMIT", "10"))


@dataclass
class Item:
    name: str
    price: float


def total(items):
    return sum(i.price for i in items[:LIMIT])


def name_of(item):
    return item.name
