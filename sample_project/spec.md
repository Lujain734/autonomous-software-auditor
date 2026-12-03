# Business rules

- Withdraw: amount must be greater than 0 and must not exceed the balance.
- Installments: months must be at least 1.
- Cart: price and quantity must be positive; an empty cart has average price 0.
- Discount: percent must be between 0 and 100.

## Examples
Each line is `expression => expected`, where expected is a value or `raises <Exception>`.

```spec
bank.withdraw(100, 50) => 50
bank.withdraw(100, -20) => raises ValueError
bank.withdraw(100, 150) => raises ValueError
bank.deposit(100, 25) => 125
bank.installments(300, 3) => [100, 100, 100]
bank.installments(300, 0) => raises ValueError
cart.Cart().average_price() => 0
cart.Cart().apply_discount(150) => raises ValueError
utils.parse_price(" 12.50 ") => 12.5
utils.safe_ratio(10, 0) => 0
```
