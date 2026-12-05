import json as js
from dataclasses import dataclass

from rates import BASE_RATE as RATE, TIERS

LOW_WATER = 5
REGISTRY = {}


@dataclass
class Item:
    sku: str
    qty: int = 0


class Warehouse:
    capacity = 100

    def __init__(self, name):
        self.name = name
        self.items = {}

    def add(self, item, amount=LOW_WATER):
        self.items[item.sku] = self.items.get(item.sku, 0) + amount
        return self.items[item.sku]

    def report(self):
        return js.dumps({"name": self.name, "count": len(self.items)})


def fee_for(amount, tier="basic"):
    return amount * RATE * TIERS[tier]


def restock_needed(item):
    return item.qty < LOW_WATER


def register(item):
    REGISTRY[item.sku] = item
    return len(REGISTRY)


def outer(values):
    scale = 2

    def inner(v):
        return v * scale

    return [inner(v) for v in values]


async def fetch_fee(amount):
    return fee_for(amount)
