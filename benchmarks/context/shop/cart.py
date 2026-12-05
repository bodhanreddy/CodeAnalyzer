from pricing import price_with_tax


def checkout(items, region="eu"):
    subtotal = sum(i["price"] for i in items)
    return price_with_tax(subtotal, region)
