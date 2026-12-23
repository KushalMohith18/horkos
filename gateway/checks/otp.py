"""OTP brute force and code flooding (FR-09).

check: flow "otp": count the attempt per account, challenge and IP before forwarding (OTP_LOCKED, 429).
  flow "login"/"otp_resend": count code requests per account and IP (OTP_REQUEST_FLOOD, 429).
after: flow "login"/"otp_resend" 2xx: SET keys.challenge(new challenge_id) = account digest, 10 min.
"""
from common import config, keys
from common.reasons import Reason
from gateway.context import Ctx, Result, Upstream

FLOWS = {"login", "otp", "otp_resend"}
WINDOW = 600             # seconds; a locked counter also expires WINDOW after its last over-limit attempt
ACCOUNT_TRIES = 5
CHALLENGE_TRIES = 5

# Counts every key in one step so parallel requests cannot slip past a limit. KEYS[i] has limit ARGV[i + 1].
# The expiry is set on the first hit and on every hit over the limit, so a lock lasts WINDOW after the last try.
_COUNT = """
local out = {}
for i, k in ipairs(KEYS) do
  local n = redis.call('INCR', k)
  if n == 1 or n > tonumber(ARGV[i + 1]) then redis.call('EXPIRE', k, ARGV[1]) end
  out[i] = n
end
return out
"""


async def _over_limit(ctx: Ctx, pairs: list[tuple[str, int]]) -> bool:
    counts = await ctx.redis.eval(_COUNT, len(pairs), *[k for k, _ in pairs], WINDOW, *[lim for _, lim in pairs])
    return any(n > lim for n, (_, lim) in zip(counts, pairs))


async def _account_of(ctx: Ctx, challenge_id: str) -> str | None:
    try:
        return await ctx.redis.get(keys.challenge(challenge_id))
    except ValueError:              # unsafe id cannot be a real challenge: treat as unknown
        return None


async def _check_otp(ctx: Ctx, body: dict) -> Result:
    pairs = [(keys.otp("ip", ctx.client_ip), int(config.env("HORKOS_OTP_IP_TRIES", "100")))]
    cid = body.get("challenge_id")
    if isinstance(cid, str):
        pairs.append((keys.otp("challenge", cid), CHALLENGE_TRIES))
        account = await _account_of(ctx, cid)
        if account:                 # a new code for the same account does not reset this count
            pairs.append((keys.otp("account", account), ACCOUNT_TRIES))
    if await _over_limit(ctx, pairs):
        return Result.block(Reason.OTP_LOCKED, 429)
    return Result.ok()


async def _check_request(ctx: Ctx, body: dict) -> Result:
    account = None
    if ctx.rule.flow == "login":
        email = body.get("email")
        if isinstance(email, str) and email:
            account = keys.digest(email)
    else:                           # otp_resend: same account as the old challenge
        cid = body.get("challenge_id")
        if isinstance(cid, str):
            account = await _account_of(ctx, cid)
    ctx.state["otp"] = {"account": account}
    pairs = [(keys.otp("resend", f"ip:{ctx.client_ip}"), int(config.env("HORKOS_OTP_IP_REQUESTS", "100")))]
    if account:
        pairs.append((keys.otp("resend", account), int(config.env("HORKOS_OTP_ACCOUNT_REQUESTS", "5"))))
    if await _over_limit(ctx, pairs):
        return Result.block(Reason.OTP_REQUEST_FLOOD, 429)
    return Result.ok()


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow not in FLOWS:
        return Result.ok()
    body = ctx.json if isinstance(ctx.json, dict) else {}
    if ctx.rule.flow == "otp":
        return await _check_otp(ctx, body)
    return await _check_request(ctx, body)


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    if not ctx.rule or ctx.rule.flow not in ("login", "otp_resend"):
        return None
    account = ctx.state.get("otp", {}).get("account")
    new_id = up.json.get("challenge_id") if isinstance(up.json, dict) else None
    if up.outcome == "response" and 200 <= (up.status or 0) < 300 and account and isinstance(new_id, str):
        await ctx.redis.set(keys.challenge(new_id), account, ex=600)
    return None
