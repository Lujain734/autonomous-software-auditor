"""Wallet operations."""


def deposit(balance, amount):
    if amount <= 0:
        raise ValueError("Deposit amount must be positive")
    return balance + amount


def withdraw(balance, amount):
    return balance - amount


def installments(total, months):
    """Split a total into whole-riyal monthly payments."""
    payments = []
    remaining = total
    payment = total // months
    while remaining > 0:
        step = min(payment, remaining)
        payments.append(step)
        remaining -= step
    return payments
