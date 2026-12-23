"""Sealed holdout spec: a seeded list of cases built from docs/contracts.md and README.md only.

Independence rule: do not import from or read gateway/, admin/ or traffic/attacks/.
Run `python -m traffic.holdout.generate` to print the case counts (no network).
"""
import random

SEED = 2027
NORMAL_SESSIONS = 500
ATTACKS_PER_TYPE = 50
ATTACK_TYPES = ("bola", "enumeration", "privilege", "otp", "coupon", "payment", "sequence")
# Contracts section 3: customers acme c1, acme c2, globex c1, globex c2 (n = 0..3).
CUSTOMERS = (("acme", "c1"), ("acme", "c2"), ("globex", "c1"), ("globex", "c2"))
# Variant counts per attack type; the runner implements each variant.
VARIANTS = {"bola": 7, "enumeration": 3, "privilege": 4, "otp": 2, "coupon": 2, "payment": 3, "sequence": 2}
NORMAL_ACTIONS = ("browse", "me", "purchase", "retry", "back", "orders")


def build():
    rng = random.Random(SEED)
    normal = []
    for sid in range(NORMAL_SESSIONS):
        customer = rng.randrange(len(CUSTOMERS))
        admin = rng.random() < 0.1
        actions = [rng.choice(NORMAL_ACTIONS) for _ in range(rng.randint(3, 8))]
        if admin:
            actions.append("admin")
        normal.append({"kind": "normal", "id": sid, "customer": customer, "admin": admin, "actions": actions})
    attacks = []
    for kind in ATTACK_TYPES:
        for i in range(ATTACKS_PER_TYPE):
            attacker = rng.randrange(len(CUSTOMERS))
            victim = rng.choice([n for n in range(len(CUSTOMERS)) if n != attacker])
            attacks.append({"kind": kind, "id": f"{kind}-{i}", "attacker": attacker, "victim": victim,
                            "variant": rng.randrange(VARIANTS[kind])})
    assert len(normal) == NORMAL_SESSIONS and len(attacks) == ATTACKS_PER_TYPE * len(ATTACK_TYPES)
    return normal, attacks


if __name__ == "__main__":
    normal, attacks = build()
    print(f"seed={SEED} normal_sessions={len(normal)} attacks={len(attacks)}")
    for kind in ATTACK_TYPES:
        print(f"{kind}: {sum(1 for a in attacks if a['kind'] == kind)}")
