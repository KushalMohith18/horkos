"""Sequence check (FR-12, FR-13): scores the order of calls with the model from gateway/model.py.

Redis: keys.history(company, user) keeps the user's last 30 steps, keys.seq(company, user, sid) the session's steps.
A step is "op|2xx" once finished. While in flight it is "op|pending|<request_id>": scoring ignores it, the loop
count includes it, so parallel requests see each other.
Over the model's loop limit is flagged. The model never blocks, revokes or sets high severity: every result is a flag
(advisory only). Withheld or not forwarded calls are removed, so they never count as normal history.
"""
import functools
import json

from common import keys
from common.reasons import Reason
from gateway import model as seq_model
from gateway.context import Ctx, Result, Upstream

STATE = "sequence"
TTL = 86400
HISTORY_LEN = 30
SESSION_LEN = 200
AFTER_LAST = True  # after() must see the final decision, including a response withheld by another check


@functools.lru_cache(maxsize=64)
def _parse(raw: str) -> dict:
    return json.loads(raw)


def _op(entry: str) -> str:
    return entry.split("|", 1)[0]


def _pending(entry: str) -> bool:
    return "|pending|" in entry


async def _push_and_read(redis, model_key: str,
                         pushes: list[tuple[str, str, int]]) -> tuple[str | None, list[list[str]]]:
    """Reads the company model and, for each (key, value, cap) list, pushes then reads it. One MULTI for all of them, so
    no parallel request can fall between a write and its read. Returns (model JSON, each list newest first)."""
    async with redis.pipeline(transaction=True) as p:
        p.get(model_key)
        for key, value, cap in pushes:
            p.lpush(key, value)
            p.ltrim(key, 0, cap - 1)
            p.expire(key, TTL)
            p.lrange(key, 0, -1)
        out = await p.execute()
    return out[0], [out[i] for i in range(4, len(out), 4)]


async def check(ctx: Ctx) -> Result:
    if ctx.claims is None or ctx.rule is None:
        return Result.ok()
    c, op, r = ctx.claims, ctx.rule.operation, ctx.redis
    hkey, skey = keys.history(c.company, c.sub), keys.seq(c.company, c.sub, c.sid)

    pending = f"{op}|pending|{ctx.request_id}"
    # set before the write, so after() removes the entry even if this check fails or times out
    ctx.state[STATE] = {"op": op, "pending": pending, "hkey": hkey, "skey": skey}
    raw, (recent, session) = await _push_and_read(
        r, keys.model(c.company), [(hkey, pending, HISTORY_LEN), (skey, pending, SESSION_LEN)])
    model = _parse(raw).get(c.role) if raw else None
    prior = [e for e in reversed(recent) if not _pending(e)]
    ctx.snapshot.recent_ops = ([_op(e) for e in prior] + [op])[-HISTORY_LEN:]
    if model is None:
        return Result.ok()

    history = prior + [seq_model.token(op, "2xx")]   # same length and order as recent_ops
    score, unusual, expected = seq_model.score(model, history)
    ctx.score = score
    # the unusual step is named only when the sequence is unusual; its index points into recent_ops
    unusual = unusual if score > model["low"] else None
    ctx.snapshot.unusual_index = unusual
    ctx.snapshot.unusual_step = _op(history[unusual]) if unusual is not None else None
    ctx.snapshot.expected_next = _op(expected) if expected else None

    reasons = []
    if score > model["low"]:
        reasons.append(Reason.SEQUENCE_UNUSUAL)
    limit = model.get("loop", {}).get(op)
    count = sum(1 for e in session if _op(e) == op)  # finished and in flight, this request included
    if limit is not None and count > limit:
        reasons.append(Reason.SEQUENCE_LOOP)
    if not reasons:
        return Result.ok()
    return Result(action="flag", reasons=reasons)


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    st = ctx.state.get(STATE)
    if not st:
        return None
    if ctx.decision in ("block", "revoke") or up.outcome == "not_forwarded":
        final = None
    elif up.outcome == "response" and up.status is not None:
        final = seq_model.token(st["op"], f"{up.status // 100}xx")
    else:
        final = seq_model.token(st["op"], "unk")   # timeout or connection error: the call may have run
    async with ctx.redis.pipeline(transaction=True) as p:      # one MULTI for both lists
        for key, cap in ((st["hkey"], HISTORY_LEN), (st["skey"], SESSION_LEN)):
            p.lrem(key, 1, st["pending"])
            if final is not None:
                p.lpush(key, final)
                p.ltrim(key, 0, cap - 1)
                p.expire(key, TTL)
        await p.execute()
    return None
