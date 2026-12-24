"""Sequence check: thresholds, loop count, history bookkeeping. Redis is fakeredis, the model is hand-made."""
import asyncio
import json

import pytest

from common import keys
from common.reasons import Reason
from common.rules import Rule
from gateway import pipeline
from gateway import model as seq_model
from gateway.checks import ownership, sequence
from gateway.context import Claims, Ctx, Result, Upstream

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
    monkeypatch.setattr(seq_model, "score", fake_score(2.0, unusual=0, expected="GET /orders|2xx"))
    ctx = make_ctx(redis)
    result = await sequence.check(ctx)
    assert (result.action, result.reasons) == ("flag", [Reason.SEQUENCE_UNUSUAL])
    assert ctx.score == 2.0
    assert ctx.snapshot.unusual_step == OP
    assert ctx.snapshot.unusual_index == 0
    assert ctx.snapshot.expected_next == "GET /orders"


async def test_unusual_step_is_not_named_when_the_score_is_below_low(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(0.5, unusual=0, expected="GET /orders|2xx"))
    ctx = make_ctx(redis)
    assert (await sequence.check(ctx)).action == "allow"
    assert ctx.snapshot.unusual_step is None and ctx.snapshot.unusual_index is None


async def test_unusual_index_points_into_recent_ops(redis, monkeypatch):
    await store_model(redis)
    await redis.lpush(keys.history("acme", "u-acme-c1"), "GET /a|2xx", "GET /b|2xx", "GET /a|2xx")
    def _score(model, history):
        return 2.0, 1, None   # the step at index 1 is the unusual one

    monkeypatch.setattr(seq_model, "score", _score)
    ctx = make_ctx(redis)
    await sequence.check(ctx)
    assert ctx.snapshot.recent_ops == ["GET /a", "GET /b", "GET /a", OP]
    assert ctx.snapshot.recent_ops[ctx.snapshot.unusual_index] == "GET /b"
    assert ctx.snapshot.unusual_step == "GET /b"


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


async def test_session_loop_flags_over_the_limit_and_blocks_over_twice_the_limit(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(0.0))
    results = []
    for i in range(5):   # loop limit is 2: calls 3 and 4 are flagged, call 5 is blocked
        ctx = make_ctx(redis, request_id=f"a{i}")
        results.append(await sequence.check(ctx))
        await sequence.after(ctx, Upstream("response", 200))
    assert [r.action for r in results] == ["allow", "allow", "flag", "flag", "block"]
    assert results[-1].reasons == [Reason.SEQUENCE_LOOP]
    normal = await sequence.check(make_ctx(redis, request_id="c", sensitivity="normal"))
    assert (normal.action, normal.reasons) == ("flag", [Reason.SEQUENCE_LOOP])


async def test_parallel_requests_count_each_other(redis, monkeypatch):
    await store_model(redis)
    monkeypatch.setattr(seq_model, "score", fake_score(0.0))
    results = await asyncio.gather(*(sequence.check(make_ctx(redis, request_id=f"p{i}")) for i in range(20)))
    actions = [r.action for r in results]
    assert (actions.count("allow"), actions.count("flag"), actions.count("block")) == (2, 2, 16)


@pytest.mark.parametrize("decision", ["block", "revoke"])
async def test_refused_decisions_are_not_history(redis, decision):
    ctx = make_ctx(redis)
    await sequence.check(ctx)
    ctx.decision = decision
    await sequence.after(ctx, Upstream("response", 200))
    assert await history(redis) == []


async def test_another_companys_model_and_history_are_not_used(redis, monkeypatch):
    await redis.set(keys.model("globex"), json.dumps({"customer": MODEL}))
    await redis.lpush(keys.history("globex", "u-acme-c1"), f"{OP}|2xx")
    await redis.lpush(keys.seq("globex", "u-acme-c1", "s1"), *[f"{OP}|2xx"] * 9)
    monkeypatch.setattr(seq_model, "score", fake_score(5.0))
    ctx = make_ctx(redis)
    assert (await sequence.check(ctx)).action == "allow"
    assert ctx.score is None and ctx.snapshot.recent_ops == [OP]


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


# through the gateway, with a trained model

ORDERS = "GET /orders"


async def through_gateway(publish, redis, company="acme"):
    await publish([Rule(operation=ORDERS, method="GET", path="/orders", roles=["customer"],
                        sensitivity="sensitive", approved=True)], company=company, mode="block")
    model = seq_model.train([[seq_model.token(ORDERS, 200)]] * 10)
    await redis.set(keys.model(company), json.dumps({"customer": model, "meta": {"trained_at": 1}}))


async def test_gateway_flags_then_blocks_a_loop(client, token, publish, redis):
    await through_gateway(publish, redis)
    headers = {"authorization": f"Bearer {token(sid='s1')}"}
    statuses = [(await client.get("/orders", headers=headers)).status_code for _ in range(4)]
    assert statuses[:2] == [200, 200] and statuses[2:] == [403, 403]  # trained limit is 1 call per session


async def test_gateway_corrupt_model_fails_closed(client, token, publish, redis):
    await through_gateway(publish, redis)
    await redis.set(keys.model("acme"), "{not json")
    r = await client.get("/orders", headers={"authorization": f"Bearer {token()}"})
    assert r.status_code == 503
    assert await history(redis) == []


async def test_gateway_withheld_response_is_not_history(client, token, publish, redis, monkeypatch):
    await through_gateway(publish, redis)

    async def leak(ctx, up):
        return Result.block(Reason.RESPONSE_LEAK, severity="high")
    monkeypatch.setattr(ownership, "after", leak)
    assert pipeline.PIPELINE.index(ownership) < pipeline.PIPELINE.index(sequence)
    r = await client.get("/orders", headers={"authorization": f"Bearer {token()}"})
    assert r.status_code == 403
    assert await history(redis) == []
