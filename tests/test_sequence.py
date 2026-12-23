"""Sequence check: thresholds, loop count, history bookkeeping. Redis is fakeredis, the model is hand-made."""
import json

from common import keys
from common.reasons import Reason
from common.rules import Rule
from gateway import model as seq_model
from gateway.checks import sequence
from gateway.context import Claims, Ctx, Upstream

OP = "GET /orders/{order_id}"
MODEL = {"low": 1.0, "high": 3.0, "loop": {OP: 2}}


def rule(sensitivity="sensitive"):
    return Rule(operation=OP, method="GET", path="/orders/{order_id}", roles=["customer"], sensitivity=sensitivity)


def claims(role="customer"):
    return Claims(sub="u-acme-c1", company="acme", role=role, sid="s1", jti="j1", exp=9999999999)


def make_ctx(redis, request_id="r1", sensitivity="sensitive", with_claims=True):
    return Ctx(request_id=request_id, method="GET", path="/orders/ord-1001", query={}, headers={}, body=b"",
               json=None, client_ip="127.0.0.1", redis=redis, rule=rule(sensitivity),
               claims=claims() if with_claims else None, company="acme")


def fake_score(value, unusual=None, expected=None):
    def _score(model, history):
        return value, unusual, expected
    return _score


async def store_model(redis, model=MODEL, role="customer"):
    await redis.set(keys.model("acme"), json.dumps({role: model, "meta": {"trained_at": 1}}))


async def history(redis):
    return await redis.lrange(keys.history("acme", "u-acme-c1"), 0, -1)


async def test_no_claims_does_nothing(redis):
    ctx = make_ctx(redis, with_claims=False)
    assert (await sequence.check(ctx)).action == "allow"
    assert await history(redis) == []


async def test_no_model_allows_and_still_records_recent_ops(redis):
    ctx = make_ctx(redis)
    assert (await sequence.check(ctx)).action == "allow"
    assert ctx.score is None
    assert ctx.snapshot.recent_ops == [OP]
    assert ctx.snapshot.unusual_step is None


async def test_unusual_above_low_flags(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(2.0, unusual=OP, expected="GET /orders|2xx"))
    ctx = make_ctx(redis)
    result = await sequence.check(ctx)
    assert (result.action, result.reasons) == ("flag", [Reason.SEQUENCE_UNUSUAL])
    assert ctx.score == 2.0
    assert ctx.snapshot.unusual_step == OP
    assert ctx.snapshot.expected_next == "GET /orders"


async def test_above_high_blocks_sensitive_only(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(5.0))
    blocked = await sequence.check(make_ctx(redis, sensitivity="sensitive"))
    assert (blocked.action, blocked.severity) == ("block", "high")
    assert blocked.reasons == [Reason.SEQUENCE_UNUSUAL]
    flagged = await sequence.check(make_ctx(redis, request_id="r2", sensitivity="normal"))
    assert flagged.action == "flag"


async def test_below_low_allows(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(0.5))
    assert (await sequence.check(make_ctx(redis))).action == "allow"


async def test_session_loop_flags_then_blocks_sensitive(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(0.0))
    for i in range(2):   # two finished calls of OP in this session, loop limit is 2
        ctx = make_ctx(redis, request_id=f"a{i}")
        await sequence.check(ctx)
        await sequence.after(ctx, Upstream("response", 200))
    third = await sequence.check(make_ctx(redis, request_id="b"))
    assert (third.action, third.reasons) == ("block", [Reason.SEQUENCE_LOOP])
    normal = await sequence.check(make_ctx(redis, request_id="c", sensitivity="normal"))
    assert (normal.action, normal.reasons) == ("flag", [Reason.SEQUENCE_LOOP])


async def test_response_replaces_pending_with_status_class(redis):
    ctx = make_ctx(redis)
    await sequence.check(ctx)
    assert await history(redis) == [f"{OP}|pending|r1"]
    await sequence.after(ctx, Upstream("response", 404))
    assert await history(redis) == [seq_model.token(OP, "4xx")]
    assert await redis.lrange(keys.seq("acme", "u-acme-c1", "s1"), 0, -1) == [seq_model.token(OP, "4xx")]


async def test_not_forwarded_leaves_no_history(redis):
    ctx = make_ctx(redis)
    await sequence.check(ctx)
    await sequence.after(ctx, Upstream("not_forwarded"))
    assert await history(redis) == []


async def test_blocked_call_is_removed_from_history(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(5.0))
    ctx = make_ctx(redis)
    assert (await sequence.check(ctx)).action == "block"
    ctx.decision = "block"
    await sequence.after(ctx, Upstream("not_forwarded"))
    assert await history(redis) == []


async def test_pending_entries_are_ignored_by_scoring(redis, monkeypatch):
    await store_model(redis)
    seen = {}

    def spy(model, hist):
        seen["hist"] = hist
        return 0.0, None, None
    monkeypatch.setattr(seq_model, "score", spy)
    await redis.lpush(keys.history("acme", "u-acme-c1"), f"GET /x|pending|other")
    await sequence.check(make_ctx(redis))
    assert seen["hist"] == [seq_model.token(OP, "2xx")]


async def test_unknown_outcome_records_unk_class(redis):
    ctx = make_ctx(redis)
    await sequence.check(ctx)
    await sequence.after(ctx, Upstream("unknown"))
    assert await history(redis) == [seq_model.token(OP, "unk")]
