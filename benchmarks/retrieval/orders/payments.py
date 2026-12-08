from coupons import validate_coupon
from audit import log_event
from notify import send_receipt

TAX_RATE = 0.2


def apply_discount(subtotal, coupon):
    if validate_coupon(coupon):
        return subtotal * 0.9
    return subtotal


def calculate_total(items, coupon):
    subtotal = sum(i["price"] * i["qty"] for i in items)
    return apply_discount(subtotal, coupon) * (1 + TAX_RATE)


def process_payment(order):
    total = calculate_total(order["items"], order.get("coupon"))
    log_event("payment", order["id"])
    send_receipt(order["email"], total)
    return total


def generate_invoice(order):
    return f"invoice {order['id']}"
