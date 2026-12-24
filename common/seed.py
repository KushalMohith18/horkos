"""Synthetic seed data shared by demo_api, traffic, tests and the admin startup owner seed. No passwords here."""
COMPANIES = ("acme", "globex")

PRODUCTS = [{"id": f"p-{i}", "name": name, "price": price} for i, (name, price) in enumerate(
    [("Notebook", 500), ("Headphones", 2500), ("Keyboard", 1800), ("Monitor", 12000), ("Mouse", 700), ("Webcam", 3200)], 1)]

COUPONS = {"WELCOME10": 10, "FEST20": 20}   # percent off, one use per user

USERS = []
for _company in COMPANIES:
    for _short, _role in (("c1", "customer"), ("c2", "customer"), ("a1", "admin"), ("a2", "admin")):
        USERS.append({"id": f"u-{_company}-{_short}", "company": _company, "role": _role,
                      "email": f"{_short}@{_company}.test", "name": f"{_company.title()} {_role} {_short[-1]}"})

ORDERS, INVOICES, ACCOUNTS, CARDS = [], [], [], []
for _n, _u in enumerate(u for u in USERS if u["role"] == "customer"):
    for _k in range(2):
        _i = _n * 2 + _k + 1
        ORDERS.append({"id": f"ord-{1000 + _i}", "company": _u["company"], "owner": _u["id"], "status": "confirmed",
                       "items": [{"product_id": f"p-{_k + 1}", "qty": 1}], "total": PRODUCTS[_k]["price"]})
        INVOICES.append({"id": f"inv-{2000 + _i}", "company": _u["company"], "owner": _u["id"],
                         "order_id": f"ord-{1000 + _i}", "amount": PRODUCTS[_k]["price"]})
    ACCOUNTS.append({"id": f"acc-{3001 + _n}", "company": _u["company"], "owner": _u["id"], "balance": 10000})
    CARDS.append({"id": f"card-{4001 + _n}", "company": _u["company"], "owner": _u["id"], "last4": f"{1111 * (_n + 1)}"})


def ownership_import(company: str) -> dict:
    """Owner rows of one company. The admin service seeds the demo owners from these at startup (D9)."""
    objects = [{"type": "user", "id": u["id"], "owner": u["id"]} for u in USERS if u["company"] == company]
    for type_, rows in (("order", ORDERS), ("invoice", INVOICES), ("account", ACCOUNTS), ("card", CARDS)):
        objects += [{"type": type_, "id": r["id"], "owner": r["owner"]} for r in rows if r["company"] == company]
    accounts = [{"email": u["email"], "user_id": u["id"]} for u in USERS if u["company"] == company]
    return {"objects": objects, "accounts": accounts}
