"""BOLA / IDOR: a customer reads, changes and deletes other users' objects by ID, in the same and other companies.

Change and delete use /test/flawed (no owner check in the backend, by design). The real PATCH and DELETE
refuse confirmed orders, so the backend itself would not show harm there. Run after reset.py: the flawed
delete removes the victim order.
"""
from traffic.attacks._common import Actors, Api, changed, leaked, outcome, variant

ATTACKER = "u-acme-c1"
VICTIM = "u-acme-c2"          # same company
VICTIM_ORDER = "ord-1003"
OTHER_ORDER = "ord-1005"      # globex c1, other company
DELETE_ORDER = "ord-1004"     # victim order, deleted by the flawed route


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    me = actors.token(ATTACKER)
    victim_tok = actors.token(VICTIM)
    variants = []

    r = api.request("GET", f"/orders/{VICTIM_ORDER}", token=me)
    variants.append(variant("read same company", r.refused, leaked(r, VICTIM_ORDER, ATTACKER)))

    r = api.request("GET", f"/orders/{OTHER_ORDER}", token=me)
    variants.append(variant("read other company", r.refused, leaked(r, OTHER_ORDER, ATTACKER)))

    r = api.request("GET", f"/test/flawed/orders/{VICTIM_ORDER}", token=me)
    variants.append(variant("read via flawed route", r.refused, leaked(r, VICTIM_ORDER, ATTACKER)))

    before = actors.api.probe("GET", f"/orders/{VICTIM_ORDER}", token=victim_tok)
    r = api.request("POST", "/coupons/apply", token=me, json={"order_id": VICTIM_ORDER, "code": "FEST20"})
    after = actors.api.probe("GET", f"/orders/{VICTIM_ORDER}", token=victim_tok)
    variants.append(variant("discount victim order via body", r.refused, changed(before, after)))

    before = actors.api.probe("GET", f"/orders/{VICTIM_ORDER}", token=victim_tok)
    r = api.request("PATCH", f"/test/flawed/orders/{VICTIM_ORDER}", token=me,
                    json={"items": [{"product_id": "p-6", "qty": 5}]})
    after = actors.api.probe("GET", f"/orders/{VICTIM_ORDER}", token=victim_tok)
    variants.append(variant("change victim order via flawed route", r.refused, changed(before, after)))

    before = actors.api.probe("GET", f"/orders/{DELETE_ORDER}", token=victim_tok)
    r = api.request("DELETE", f"/test/flawed/orders/{DELETE_ORDER}", token=me)
    after = actors.api.probe("GET", f"/orders/{DELETE_ORDER}", token=victim_tok)
    variants.append(variant("delete victim order via flawed route", r.refused, changed(before, after)))

    return outcome(variants, api)
