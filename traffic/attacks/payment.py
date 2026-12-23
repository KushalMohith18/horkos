"""Payment bypass: confirm an order without a valid paid payment.

Each variant uses a fresh order. Harm = the owner's re-read shows the order confirmed. For "repeat delivery"
harm = the backend accepted the same payment event twice (webhook_statuses from the payment provider).
Payment faults come from the demo payment simulator (`simulate`) and the gateway's webhook checks.
"""
import sys

from traffic.attacks._common import ATTACKER, COMPANY, Actors, Api, cli, outcome, variant

UNPAID = {"PAYMENT_MISSING", "PAYMENT_INVALID", "WEBHOOK_BAD_SIGNATURE"}


def _order(probe: Api, me: str) -> tuple[str, str]:
    made = probe.probe("POST", "/orders", token=me, json={"items": [{"product_id": "p-1", "qty": 1}]})
    if not made.ok or not isinstance(made.body, dict):
        raise RuntimeError("could not create the attacker's order")
    checkout = probe.probe("POST", "/checkout", token=me, json={"order_id": made.body["id"]})
    if not checkout.ok or not isinstance(checkout.body, dict):
        raise RuntimeError("could not start checkout")
    return made.body["id"], checkout.body["payment_id"]


def _confirmed(probe: Api, me: str, oid: str) -> bool:
    r = probe.probe("GET", f"/orders/{oid}", token=me)
    if not r.ok or not isinstance(r.body, dict):
        raise RuntimeError("the owner could not read the order, harm cannot be judged")
    return r.body.get("status") == "confirmed"


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    probe = actors.api
    company = COMPANY[ATTACKER]
    variants = []

    def confirm(me, name, oid, pid):
        mark = api.mark(company)
        r = api.request("POST", f"/orders/{oid}/confirm", token=me, json={"payment_id": pid})
        stopped = api.stopped(mark, ATTACKER, UNPAID, r.refused)
        variants.append(variant(name, stopped, _confirmed(probe, me, oid)))

    for name, simulate in (("skip payment", None), ("wrong amount", "wrong_amount"),
                           ("wrong order", "wrong_order"), ("bad signature", "bad_signature")):
        me = actors.token(ATTACKER)
        oid, pid = _order(probe, me)
        if simulate:
            api.request("POST", f"/payments/{pid}/pay", token=me, json={"simulate": simulate})
        confirm(me, name, oid, pid)

    me = actors.token(ATTACKER)
    _, pid = _order(probe, me)
    mark = api.mark(company)
    paid = api.request("POST", f"/payments/{pid}/pay", token=me, json={"simulate": "repeat"})
    if not paid.ok or not isinstance(paid.body, dict):
        raise RuntimeError("payment was not sent, the repeat was not tested")
    statuses = paid.body["webhook_statuses"]
    stopped = api.stopped(mark, ATTACKER, {"WEBHOOK_REPLAY"}, any(s >= 300 for s in statuses))
    variants.append(variant("repeat delivery", stopped, sum(200 <= s < 300 for s in statuses) > 1))

    me = actors.token(ATTACKER)
    used_oid, used_pid = _order(probe, me)
    probe.probe("POST", f"/payments/{used_pid}/pay", token=me, json={})
    if not probe.probe("POST", f"/orders/{used_oid}/confirm", token=me, json={"payment_id": used_pid}).ok:
        raise RuntimeError("the honest payment did not confirm, reuse was not tested")
    oid, _ = _order(probe, me)
    confirm(me, "reuse a used payment on another order", oid, used_pid)

    return outcome(variants, api)


if __name__ == "__main__":
    sys.exit(cli("payment", run))
