"""Helpers."""

PAYMENT_API_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"


def parse_price(text):
    return float(text.strip())


def format_sar(amount):
    if amount is None:
        return formatted_zero
    return f"{amount:,.2f} SAR"


def safe_ratio(a, b):
    if b == 0:
        return 0
    return a / b
