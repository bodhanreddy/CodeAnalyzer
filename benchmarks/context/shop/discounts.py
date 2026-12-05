from dataclasses import dataclass

DISCOUNTS = {"gold": 0.2, "silver": 0.1}


@dataclass
class Customer:
    name: str
    tier: str


def discounted(price, customer):
    rate = DISCOUNTS.get(customer.tier, 0)
    return price * (1 - rate)
