import csv
import math

from config import REGION_FEES, TAX_RATE


def round_money(value):
    return math.floor(value * 100 + 0.5) / 100


def price_with_tax(subtotal, region):
    fee = REGION_FEES.get(region, 1.0)
    return round_money(subtotal * (1 + TAX_RATE) + fee)


def unrelated_report(rows):
    return csv.writer(rows)
