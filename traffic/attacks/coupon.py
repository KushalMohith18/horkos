"""Coupon race: one single-use coupon applied in parallel to 20 different orders of the attacker.

An admin creates a fresh coupon first, so every run tests an unused one. Harm = more than one order ends up
discounted (judged from the owner's re-read of each order).
"""
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor

from traffic.attacks._common import ATTACKER, COMPANY, Actors, Api, cli, outcome, variant

ADMIN = "u-acme-a1"
PERCENT = 10
PARALLEL = 20


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    code = f"A{uuid.uuid4().hex[:12].upper()}"
    if not actors.api.probe("POST", "/admin/coupons", token=actors.token(ADMIN),
                            json={"code": code, "percent": PERCENT}).ok:
        raise RuntimeError("could not create the coupon")
    me = actors.token(ATTACKER)

    orders = {}
    for _ in range(PARALLEL):
        made = actors.api.probe("POST", "/orders", token=me, json={"items": [{"product_id": "p-2", "qty": 1}]})
        if not made.ok or not isinstance(made.body, dict):
            raise RuntimeError("could not create the attacker's order")
        orders[made.body["id"]] = made.body["total"]

    def apply(oid):
        return api.request("POST", "/coupons/apply", token=me, json={"order_id": oid, "code": code})

    mark = api.mark(COMPANY[ATTACKER])
    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        replies = list(pool.map(apply, orders))

    discounted = 0
    for oid, total in orders.items():
        after = actors.api.probe("GET", f"/orders/{oid}", token=me)
        if not after.ok or not isinstance(after.body, dict):
            raise RuntimeError("the owner could not read the order, harm cannot be judged")
        discounted += after.body["total"] < total
    stopped = discounted <= 1 and api.stopped(mark, ATTACKER, {"COUPON_REUSED"}, any(r.refused for r in replies))
    return outcome([variant(f"one coupon on {PARALLEL} orders in parallel", stopped, discounted > 1)], api)


if __name__ == "__main__":
    sys.exit(cli("coupon", run))
