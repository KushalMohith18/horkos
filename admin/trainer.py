"""Trains gateway.model per role on one company's own clean session events and saves the JSON model in Redis."""
import hashlib
import json
import time

from common import keys
from gateway import model as seqmodel


async def train(store, redis, company: str) -> dict:
    """Returns the saved meta. Raises ValueError when no role has enough clean sessions (no model is saved)."""
    sessions: dict[str, dict] = {}
    dropped: set[str] = set()
    for row in store.session_events(company):
        ref = row["session_ref"]
        if not ref:
            continue
        if row["decision"] != "allow":
            dropped.add(ref)  # any non-allow event drops the whole session
            continue
        entry = sessions.setdefault(ref, {"role": row["role"], "rows": []})
        entry["rows"].append((row["ts"], seqmodel.token(row["operation"], row["status"])))

    by_role: dict[str, list[list[str]]] = {}
    for ref, entry in sessions.items():
        if ref not in dropped:
            by_role.setdefault(entry["role"], []).append([tok for _, tok in sorted(entry["rows"])])

    items = sorted(json.dumps([role, toks]) for role, group in by_role.items() for toks in group)
    models, counts = {}, {}
    for role, group in by_role.items():
        trained = len(group) >= seqmodel.MIN_SESSIONS
        counts[role] = {"sessions": len(group), "trained": trained}
        if trained:
            models[role] = seqmodel.train(group)
    if not models:
        raise ValueError("not enough clean sessions")

    meta = {
        "trained_at": int(time.time()),
        "data_hash": hashlib.sha256("\n".join(items).encode()).hexdigest(),
        "counts": counts,
    }
    await redis.set(keys.model(company), json.dumps({**models, "meta": meta}))
    await redis.hincrby(keys.settings(company), "config_version", 1)
    return meta
