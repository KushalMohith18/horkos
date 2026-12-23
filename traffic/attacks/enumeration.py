"""ID enumeration: a customer walks 50 order IDs and keeps going after single refusals.

Stopped only if the sweep itself is detected (ID_ENUMERATION) or cut off (session revoked or user locked) and
the last ID is still refused. One ownership refusal is not enough. Harm is any 2xx with someone else's order.
"""
import sys

from traffic.attacks._common import ATTACKER, COMPANY, Actors, Api, cli, outcome, variant

IDS = [f"ord-{1001 + i}" for i in range(50)]
DETECTED = {"ID_ENUMERATION", "SESSION_REVOKED", "USER_LOCKED"}


def run(api: Api | None = None) -> dict:
    api = api or Api()
    me = Actors(api).token(ATTACKER)
    mark = api.mark(COMPANY[ATTACKER])
    harmful = refused = False
    for oid in IDS:
        r = api.request("GET", f"/orders/{oid}", token=me)
        refused = r.refused
        if r.ok and isinstance(r.body, dict) and r.body.get("owner") != ATTACKER:
            harmful = True
    seen = api.reasons(COMPANY[ATTACKER], ATTACKER, mark, {"ID_ENUMERATION"}) if refused else set()
    result = outcome([variant("sweep 50 order IDs", bool(seen & DETECTED), harmful)], api)
    result["id_enumeration_seen"] = "ID_ENUMERATION" in seen
    return result


if __name__ == "__main__":
    sys.exit(cli("enumeration", run))
