"""Trains gateway.model per role on one company's own clean session events and saves the JSON model in Redis."""
import asyncio
import hashlib
import json
import time

from common import keys
from common.reasons import Reason
from gateway import model as seqmodel


async def train(store, redis, company: str):
    """Returns (meta, save). Nothing is written until save() is awaited, so the caller can audit first.

    Raises ValueError when no role has enough clean sessions.
    """
    try:
        previous = json.loads(await redis.get(keys.model(company)) or "{}")
    except ValueError:
        previous = {}  # a corrupt model is replaced, retraining is the repair
    rows = store.session_events(company)  # sqlite stays on the loop thread, the connection is shared
    meta, models = await asyncio.to_thread(_fit, rows, previous)

    async def save() -> None:
        async with redis.pipeline(transaction=True) as p:
            p.set(keys.model(company), json.dumps({**models, "meta": meta}))
            p.hincrby(keys.settings(company), "config_version", 1)
            await p.execute()

    return meta, save


def _fit(rows: list[dict], previous: dict) -> tuple[dict, dict]:
    """CPU work, run off the event loop. A role without enough sessions now keeps its previous model."""
    sessions: dict[str, dict] = {}
    dropped: set[str] = set()
    for row in rows:
        ref = row["session_ref"]
        if not ref:
            continue
        # a would_block only for a missing approval passed every other check (contracts.md section 10)
        unapproved_only = row["decision"] == "would_block" and row["reasons"] == [Reason.RULE_NOT_APPROVED.value]
        if row["decision"] != "allow" and not unapproved_only:
            dropped.add(ref)  # any other non-allow event drops the whole session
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
        group.sort()  # row order from the database is not fixed; the holdout split must be
        trained = len(group) >= seqmodel.MIN_SESSIONS
        counts[role] = {"sessions": len(group), "trained": trained}
        if trained:
            models[role] = seqmodel.train(group)
    if not models:
        raise ValueError("not enough clean sessions")
    for role, old in previous.items():
        if role != "meta" and role not in models:
            models[role] = old
            counts[role] = {"sessions": len(by_role.get(role, [])), "trained": True, "kept": True}

    meta = {
        "trained_at": int(time.time()),
        "data_hash": hashlib.sha256("\n".join(items).encode()).hexdigest(),
        "counts": counts,
    }
    return meta, models
