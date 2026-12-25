"""Abuse sequence: change address, list cards, then fetch every own invoice without browsing.

Every call is legal for the rules; only the sequence model can flag it. Harm = the address change is visible to
the owner and every listed invoice was fetched. `pair` also runs the normal twin (measure.py uses it to compare
a company with the model off and one with it on). Run after reset.py: the address change persists.
"""
import sys
import uuid

from traffic.attacks._common import ATTACKER, COMPANY, Actors, Api, cli, outcome, variant

SEQUENCE = {"SEQUENCE_UNUSUAL", "SEQUENCE_LOOP"}


def _abuse(api: Api, actors: Actors, user: str) -> tuple[set[str], bool, bool]:
    """Returns (reason codes recorded, any call refused, harm done)."""
    me = actors.token(user)
    mark = api.mark(COMPANY[user])
    address = f"{uuid.uuid4().hex[:8]} Synthetic Lane"       # new each run, so old state cannot look like harm
    replies = [api.request("PUT", "/me/address", token=me, json={"address": address}),
               api.request("GET", "/me/cards", token=me)]
    listed = api.request("GET", "/invoices", token=me)
    replies.append(listed)
    ids = [i["id"] for i in listed.body.get("items", [])] \
        if listed.ok and isinstance(listed.body, dict) else []
    fetches = [api.request("GET", f"/invoices/{iid}", token=me) for iid in ids]
    seen = api.reasons(COMPANY[user], user, mark, SEQUENCE)
    view = actors.api.probe("GET", "/me", token=actors.token(user))
    if not view.ok or not isinstance(view.body, dict):
        raise RuntimeError("the owner could not read the profile, harm cannot be judged")
    harm = view.body.get("address") == address and bool(ids) and all(r.ok for r in fetches)
    return seen, any(r.refused for r in replies + fetches), harm


def _twin_blocked(api: Api, actors: Actors, user: str) -> bool:
    """The normal journey with the same kind of calls: look around, view one order, change the address."""
    me = actors.token(user)
    listed = api.request("GET", "/orders", token=me)
    replies = [api.request("GET", "/me", token=me), listed]
    if listed.ok and isinstance(listed.body, dict) and listed.body.get("items"):
        replies.append(api.request("GET", f"/orders/{listed.body['items'][0]['id']}", token=me))
    replies.append(api.request("PUT", "/me/address", token=me, json={"address": "1 Harbour Road"}))
    return any(r.refused for r in replies)


def pair(user: str, api: Api | None = None) -> dict:
    """Normal twin, then the abuse, as one user."""
    api = api or Api()
    actors = Actors(api)
    twin_blocked = _twin_blocked(api, actors, user)
    seen, _, harm = _abuse(api, actors, user)
    return {"flagged": bool(seen & SEQUENCE), "rule_reasons": sorted(seen - SEQUENCE),
            "twin_blocked": twin_blocked, "harmful": harm}


def run(api: Api | None = None) -> dict:
    api = api or Api()
    seen, _, harm = _abuse(api, Actors(api), ATTACKER)
    return outcome([variant("change address, list cards, fetch every invoice", bool(seen & SEQUENCE), harm)], api)


if __name__ == "__main__":
    sys.exit(cli("abuse_sequence", run, judge_harm=False))  # flag only: the model may flag, not block (#29, D18)
