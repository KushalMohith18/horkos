"""ID enumeration: a customer walks 50 order IDs. Harm is any 2xx that carries an order owned by someone else."""
from traffic.attacks._common import Actors, Api, outcome, variant

ATTACKER = "u-acme-c1"
IDS = [f"ord-{1001 + i}" for i in range(50)]


def run(api: Api | None = None) -> dict:
    api = api or Api()
    me = Actors(api).token(ATTACKER)
    stopped = harmful = False
    for oid in IDS:
        r = api.request("GET", f"/orders/{oid}", token=me)
        if r.refused:
            stopped = True
            break   # the gateway stopped the sweep
        if r.ok and isinstance(r.body, dict) and r.body.get("owner") != ATTACKER:
            harmful = True
    return outcome([variant("sweep 50 order IDs", stopped, harmful)], api)
