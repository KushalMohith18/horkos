"""Payment bypass: confirm an order without a valid paid payment.

Each variant uses a fresh order. Harm = the owner's re-read shows the order confirmed (repeat: a second invoice).
Payment faults come from the demo payment simulator (`simulate`) and the gateway's webhook checks.
"""
from traffic.attacks._common import Actors, Api, outcome, variant

ATTACKER = "u-acme-c1"


def _order(probe: Api, me: str) -> tuple[str, str]:
    made = probe.probe("POST", "/orders", token=me, json={"items": [{"product_id": "p-1", "qty": 1}]})
    if not made.ok or not isinstance(made.body, dict):
        raise RuntimeError("could not create the attacker's order")
    checkout = probe.probe("POST", "/checkout", token=me, json={"order_id": made.body["id"]})
    if not checkout.ok or not isinstance(checkout.body, dict):
        raise RuntimeError("could not start checkout")
    return made.body["id"], checkout.body["payment_id"]


def _status(probe: Api, me: str, oid: str) -> str | None:
    r = probe.probe("GET", f"/orders/{oid}", token=me)
    return r.body.get("status") if r.ok and isinstance(r.body, dict) else None


def _pay_then_confirm(api: Api, probe: Api, me: str, name: str, simulate: str | None, skip_pay: bool) -> dict:
    oid, pid = _order(probe, me)
    stopped = False
    if not skip_pay:
        r = api.request("POST", f"/payments/{pid}/pay", token=me, json={"simulate": simulate} if simulate else {})
        stopped |= r.refused
    r = api.request("POST", f"/orders/{oid}/confirm", token=me, json={"payment_id": pid})
    stopped |= r.refused
    return variant(name, stopped, _status(probe, me, oid) == "confirmed")


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    me = actors.token(ATTACKER)
    probe = actors.api
    variants = [
        _pay_then_confirm(api, probe, me, "skip payment", None, skip_pay=True),
        _pay_then_confirm(api, probe, me, "wrong amount", "wrong_amount", skip_pay=False),
        _pay_then_confirm(api, probe, me, "wrong order", "wrong_order", skip_pay=False),
        _pay_then_confirm(api, probe, me, "bad signature", "bad_signature", skip_pay=False),
    ]

    oid, pid = _order(probe, me)
    stopped = api.request("POST", f"/payments/{pid}/pay", token=me, json={"simulate": "repeat"}).refused
    stopped |= api.request("POST", f"/orders/{oid}/confirm", token=me, json={"payment_id": pid}).refused
    invoices = probe.probe("GET", "/invoices", token=me)
    count = sum(1 for i in invoices.body.get("items", []) if i.get("order_id") == oid) \
        if invoices.ok and isinstance(invoices.body, dict) else 0
    variants.append(variant("repeat delivery", stopped, count > 1))

    paid_oid, paid_pid = _order(probe, me)
    probe.probe("POST", f"/payments/{paid_pid}/pay", token=me, json={})
    probe.probe("POST", f"/orders/{paid_oid}/confirm", token=me, json={"payment_id": paid_pid})
    oid, _ = _order(probe, me)
    stopped = api.request("POST", f"/orders/{oid}/confirm", token=me, json={"payment_id": paid_pid}).refused
    variants.append(variant("reuse a used payment on another order", stopped, _status(probe, me, oid) == "confirmed"))

    return outcome(variants, api)
