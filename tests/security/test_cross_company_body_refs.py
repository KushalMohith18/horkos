"""Cross-company access where the object id sits in the request body (coupon and checkout).

The path-based cases are in test_blockers.py. Here the order id is in the body, so the gateway must read the
body ref and refuse another company's order before anything reaches the backend.
"""
import pytest

from common.rules import ObjectRef, Rule
from tests.security.test_blockers import bearer, seed_payment

COUPON = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply",
              roles=["customer", "admin"], flow="coupon", admin_any_object=True, approved=True,
              object_refs=[ObjectRef(type="order", location="body", name="order_id")])
CHECKOUT = Rule(operation="POST /checkout", method="POST", path="/checkout",
                roles=["customer", "admin"], flow="checkout", admin_any_object=True, approved=True,
                object_refs=[ObjectRef(type="order", location="body", name="order_id")])
CASES = [
    (COUPON, "/coupons/apply", {"order_id": "ord-1005", "code": "WELCOME10"}),
    (CHECKOUT, "/checkout", {"order_id": "ord-1005"}),
]


@pytest.mark.parametrize("attacker", [("u-acme-c1", "customer"), ("u-acme-a1", "admin")], ids=["customer", "admin"])
@pytest.mark.parametrize("row,path,body", CASES, ids=[c[0].operation for c in CASES])
async def test_other_company_order_in_body_is_refused(upstream_log, publish, redis, token, seed_ownership,
                                                      attacker, row, path, body):
    client, seen = upstream_log
    for company in ("acme", "globex"):
        await publish([row], company=company, mode="block")
    await seed_payment(redis, "paid")

    refused = await client.post(path, json=body, headers=bearer(token(user=attacker[0], role=attacker[1])))
    assert refused.status_code == 403 and seen == [], refused.status_code

    own = await client.post(path, json=body, headers=bearer(token(user="u-globex-c1", company="globex")))
    assert own.status_code != 403 and len(seen) == 1, own.status_code
