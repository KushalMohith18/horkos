"""Checkout skip, forged or repeated payment proof (FR-11). State moves are atomic Lua on keys.payment.

Every refusal here is enforced in alert mode too (FR-15): the backend does not check payment state.
check: flow "payment_webhook": signature first, then created -> paid only if order and amount match.
  flow "confirm": paid -> used for this order and user, atomically; anything else is refused.
after: flow "checkout" 2xx records the payment from the backend response only (one Lua script, never overwrite).
  flow "confirm": back to paid only on not_forwarded or 4xx; hold on unknown or 5xx.
"""
from common import config, keys, signing
from common.reasons import Reason
from gateway import rebuild
from gateway.context import Ctx, Result, Upstream

FLOWS = {"checkout", "payment_webhook", "confirm"}
KIND = "payment"
BUDGET = rebuild.CLAIM_BUDGET

# KEYS[1] payment hash; ARGV[1] order_id, ARGV[2] amount. A mismatch is never marked paid.
WEBHOOK_LUA = """
local st = redis.call('HGET', KEYS[1], 'state')
if st == false then return 'MISSING' end
if st ~= 'created' then return 'REPLAY' end
if redis.call('HGET', KEYS[1], 'order_id') ~= ARGV[1] or redis.call('HGET', KEYS[1], 'amount') ~= ARGV[2] then return 'MISMATCH' end
redis.call('HSET', KEYS[1], 'state', 'paid')
return 'OK'
"""

# KEYS[1] payment hash; ARGV[1] order_id, ARGV[2] user.
CONFIRM_LUA = """
local st = redis.call('HGET', KEYS[1], 'state')
if st == false then return 'MISSING' end
if redis.call('HGET', KEYS[1], 'order_id') ~= ARGV[1] or redis.call('HGET', KEYS[1], 'user') ~= ARGV[2] then return 'INVALID' end
if st == 'created' then return 'NOT_PAID' end
if st == 'used' then return 'USED' end
if st ~= 'paid' then return 'INVALID' end
redis.call('HSET', KEYS[1], 'state', 'used')
return 'OK'
"""


# KEYS payment hash, payment_company, owner hash; ARGV order_id, amount, user, company. One script: all or nothing.
RECORD_LUA = """
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], 'state', 'created', 'order_id', ARGV[1], 'amount', ARGV[2], 'user', ARGV[3])
redis.call('SET', KEYS[2], ARGV[4], 'NX')
redis.call('HSETNX', KEYS[3], 'company', ARGV[4])
redis.call('HSETNX', KEYS[3], 'owner', ARGV[3])
return 1
"""


def _webhook_secret() -> bytes:
    return config.secret("webhook_hmac")   # lazy: read per request, tests may monkeypatch this function


def _is_amount(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


async def _webhook(ctx: Ctx) -> Result:
    if not signing.verify_webhook(_webhook_secret(), ctx.headers.get(signing.PAY_SIG_HEADER, ""),
                                  ctx.headers.get(signing.PAY_TS_HEADER, ""), ctx.body):
        return Result.block(Reason.WEBHOOK_BAD_SIGNATURE, 401, always=True, severity="high")
    body = ctx.json if isinstance(ctx.json, dict) else {}
    pid, oid, amount = body.get("payment_id"), body.get("order_id"), body.get("amount")
    if body.get("status") != "succeeded" or not isinstance(pid, str) or not isinstance(oid, str) or not _is_amount(amount):
        return Result.block(Reason.PAYMENT_INVALID, always=True)
    if ctx.company is None:                       # unknown payment_id: no record to match
        return Result.block(Reason.PAYMENT_MISSING, always=True)
    state = await ctx.redis.eval(WEBHOOK_LUA, 1, keys.payment(ctx.company, pid), oid, str(amount))
    if state == "OK":
        return Result.ok()
    if state == "REPLAY":
        return Result.block(Reason.WEBHOOK_REPLAY, always=True)
    if state == "MISMATCH":
        return Result.block(Reason.PAYMENT_INVALID, always=True, severity="high")
    return Result.block(Reason.PAYMENT_MISSING, always=True)


async def _confirm(ctx: Ctx) -> Result:
    body = ctx.json if isinstance(ctx.json, dict) else {}
    pid, oid = body.get("payment_id"), ctx.path_params.get("order_id")
    if not isinstance(pid, str) or not oid:
        return Result.block(Reason.PAYMENT_MISSING, always=True)
    try:
        key = keys.payment(ctx.claims.company, pid)
    except ValueError:
        return Result.block(Reason.PAYMENT_MISSING, always=True)
    state = await ctx.redis.eval(CONFIRM_LUA, 1, key, oid, ctx.claims.sub)
    if state == "OK":
        # PostgreSQL decides the single use. A claim held by another request or already settled refuses here.
        # Redis already says used: a refused or failed claim puts it back to paid, so the payment is not lost.
        try:
            owned = await rebuild.claim(ctx.claims.company, KIND, pid)
        except BaseException:
            await ctx.redis.hset(key, "state", "paid")
            raise
        if not owned:
            await ctx.redis.hset(key, "state", "paid")
            return Result.block(Reason.PAYMENT_INVALID, always=True)
        ctx.snapshot.claim_kind, ctx.snapshot.claim_reference = KIND, pid
        ctx.state["payment"], ctx.state["payment_id"] = key, pid
        return Result.ok()
    # the user's own payment, not paid yet or already used: refused, but not a sign of tampering, so it does not revoke (#72)
    if state in ("NOT_PAID", "USED"):
        return Result.block(Reason.PAYMENT_MISSING if state == "NOT_PAID" else Reason.PAYMENT_INVALID, always=True)
    reason = Reason.PAYMENT_MISSING if state == "MISSING" else Reason.PAYMENT_INVALID
    return Result.block(reason, always=True, severity="high")


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow not in FLOWS:
        return Result.ok()
    if ctx.rule.flow == "payment_webhook":
        return await _webhook(ctx)
    if ctx.rule.flow == "confirm":
        return await _confirm(ctx)
    return Result.ok()


async def _record(ctx: Ctx, data) -> None:
    """Stores the payment with the backend's amount. Raises on bad data: confirm then fails closed."""
    pid, oid, amount = data["payment_id"], data["order_id"], data["amount"]
    if not isinstance(oid, str) or not _is_amount(amount):
        raise ValueError("bad checkout response")
    company, user = ctx.claims.company, ctx.claims.sub
    names = keys.payment(company, pid), keys.payment_company(pid), keys.owner("payment", pid)
    if not await ctx.redis.eval(RECORD_LUA, 3, *names, oid, str(amount), user, company):
        raise ValueError("payment exists")
    await rebuild.record_owner(company, "payment", pid, user)


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    if not ctx.rule:
        return None
    if ctx.rule.flow == "checkout" and up.outcome == "response" and up.status is not None and 200 <= up.status < 300:
        await _record(ctx, up.json)
    elif ctx.rule.flow == "confirm" and "payment" in ctx.state:
        pid = ctx.state.pop("payment_id")
        if up.outcome == "not_forwarded" or (up.status is not None and 400 <= up.status < 500):
            await ctx.redis.hset(ctx.state.pop("payment"), "state", "paid")
            await rebuild.release(ctx.claims.company, KIND, pid)
        elif up.outcome == "response" and up.status is not None and 200 <= up.status < 300:
            ctx.state.pop("payment")
            await rebuild.settle(ctx.claims.company, KIND, pid)
        else:
            ctx.state.pop("payment")        # unknown or 5xx: the use stays claimed until a later decision
    return None
