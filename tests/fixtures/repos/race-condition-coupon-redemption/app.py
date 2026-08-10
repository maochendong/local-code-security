def redeem_coupon(database: object, request: dict[str, object], account_id: str) -> None:
    coupon_code = str(request["coupon"])
    coupon = database.get_coupon(coupon_code)
    if coupon.remaining <= 0:
        raise ValueError("coupon exhausted")
    database.set_remaining(coupon_code, coupon.remaining - 1)
    database.credit_account(account_id, coupon.amount)
