"""Abuse sequence: change address, list cards, then fetch every own invoice without browsing.

Harm = the address change is visible to the owner and every listed invoice was fetched.
Run after reset.py: the address change persists on the attacker's account.
"""
from traffic.attacks._common import Actors, Api, outcome, variant

ATTACKER = "u-acme-c1"
NEW_ADDRESS = "1 Synthetic Lane"


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    me = actors.token(ATTACKER)
    stopped = False

    r = api.request("PUT", "/me/address", token=me, json={"address": NEW_ADDRESS})
    stopped |= r.refused
    r = api.request("GET", "/me/cards", token=me)
    stopped |= r.refused
    listed = api.request("GET", "/invoices", token=me)
    stopped |= listed.refused
    ids = [i["id"] for i in listed.body.get("items", [])] \
        if listed.ok and isinstance(listed.body, dict) else []
    fetched = 0
    for iid in ids:
        r = api.request("GET", f"/invoices/{iid}", token=me)
        stopped |= r.refused
        fetched += r.ok

    me_view = actors.api.probe("GET", "/me", token=me)
    address_changed = me_view.ok and isinstance(me_view.body, dict) and me_view.body.get("address") == NEW_ADDRESS
    return outcome([variant("change address, list cards, fetch every invoice",
                            stopped, address_changed and bool(ids) and fetched == len(ids))], api)
