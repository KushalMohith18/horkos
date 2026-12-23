"""BOLA / IDOR: a customer reads, changes and deletes other users' objects by ID, in the same and other companies.

Change and delete use /test/flawed (no owner check in the backend, by design). The real PATCH and DELETE
refuse confirmed orders, so the backend itself would not show harm there. Run after reset.py: the flawed
delete removes the victim order.
"""
import sys

from traffic.attacks._common import ATTACKER, COMPANY, Actors, Api, changed, cli, leaked, outcome, variant

VICTIM = "u-acme-c1"          # same company
VICTIM_ORDER = "ord-1001"
OTHER_ORDER = "ord-1005"      # globex c1, other company
DELETE_ORDER = "ord-1002"     # victim order, deleted by the flawed route
SAME = {"NOT_OWNER", "RESPONSE_LEAK"}
OTHER = {"OTHER_COMPANY", "RESPONSE_LEAK"}


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    variants = []

    def attack(method, path, expected, json=None):
        me = actors.token(ATTACKER)
        mark = api.mark(COMPANY[ATTACKER])
        r = api.request(method, path, token=me, json=json)
        return r, api.stopped(mark, ATTACKER, expected, r.refused)

    for name, path, target, expected in (
            ("read same company", f"/orders/{VICTIM_ORDER}", VICTIM_ORDER, SAME),
            ("read other company", f"/orders/{OTHER_ORDER}", OTHER_ORDER, OTHER),
            ("read via flawed route", f"/test/flawed/orders/{VICTIM_ORDER}", VICTIM_ORDER, SAME)):
        r, stopped = attack("GET", path, expected)
        variants.append(variant(name, stopped, leaked(r, target, ATTACKER)))

    for name, method, path, order, body in (
            ("discount victim order via body", "POST", "/coupons/apply", VICTIM_ORDER,
             {"order_id": VICTIM_ORDER, "code": "FEST20"}),
            ("change victim order via flawed route", "PATCH", f"/test/flawed/orders/{VICTIM_ORDER}", VICTIM_ORDER,
             {"items": [{"product_id": "p-6", "qty": 5}]}),
            ("delete victim order via flawed route", "DELETE", f"/test/flawed/orders/{DELETE_ORDER}", DELETE_ORDER,
             None)):
        victim = actors.token(VICTIM)
        before = actors.api.probe("GET", f"/orders/{order}", token=victim)
        _, stopped = attack(method, path, SAME, body)
        after = actors.api.probe("GET", f"/orders/{order}", token=victim)
        variants.append(variant(name, stopped, changed(before, after)))

    return outcome(variants, api)


if __name__ == "__main__":
    sys.exit(cli("bola", run))
