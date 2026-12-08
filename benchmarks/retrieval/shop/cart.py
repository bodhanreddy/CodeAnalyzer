from reporting import add_header, add_rows, send_metrics

PRICES = {"apple": 3, "pear": 4}


def lookup_price(item):
    return PRICES[item]


def format_currency(code):
    return code.upper()


def price_line(item, qty, currency):
    unit = lookup_price(item)
    label = format_currency(currency)
    return unit * qty


def write_log(message):
    print(message)


def audit_checkout(cart):
    write_log(f"checkout {len(cart)}")


def checkout(cart, currency):
    total = 0
    for item, qty in cart.items():
        total += price_line(item, qty, currency)
    audit_checkout(cart)
    return total


def build_report(rows):
    out = []
    add_header(out)
    add_rows(out, rows)
    send_metrics(len(rows))
    return out


def fill_via_alias(box):
    box.append("x")


def aliased():
    data = []
    alias = data
    fill_via_alias(alias)
    send_metrics(1)
    return data
