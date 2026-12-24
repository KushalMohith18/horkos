"""OTP brute force and code flooding (FR-09).

Both refusals are enforced in alert mode too (FR-15).
check: flow "otp": count the attempt per account, challenge and IP before forwarding (OTP_LOCKED, 429).
  flow "otp_resend": count code requests per account and IP before forwarding (OTP_REQUEST_FLOOD, 429).
  flow "login": refuse (429) when this account has too many wrong passwords from this address, or too many wrong
    passwords in total, or too many code requests. Wrong passwords and code requests are counted after the answer.
after: flow "login" 401: count a wrong password per address and per account (fixed 10 min window).
  flow "login" 2xx: count a code request per account, SET keys.challenge(new challenge_id) = account digest, 10 min.
  flow "otp_resend" 2xx: SET keys.challenge(new challenge_id) = account digest, 10 min.
  flow "otp" 2xx: clear the account's attempt count, so correct codes do not add up to a lock.
"""
from common import config, keys
from common.reasons import Reason
from gateway.context import Ctx, Result, Upstream

FLOWS = {"login", "otp", "otp_resend"}
WINDOW = 600             # seconds
ACCOUNT_TRIES = 5
CHALLENGE_TRIES = 5
LOGIN_FAILS_PER_ADDRESS = 5   # one address cannot lock the account for others; many addresses hit the total below

# Counts in one step so parallel requests cannot slip past a limit. KEYS[i] has limit ARGV[i + 2]; KEYS[1] is the IP
# and once it is over, nothing else is counted, so a blocked address cannot use up an account's limit.
# ARGV[2] = 1 (code attempts): each hit over the limit renews the expiry. 0 (code requests): fixed window, because
# these are counted before the password is checked and renewal would let anyone keep an account blocked.
_COUNT = """
for i, k in ipairs(KEYS) do
  local n = redis.call('INCR', k)
  local over = n > tonumber(ARGV[i + 2])
  if n == 1 or (over and ARGV[2] == '1') then redis.call('EXPIRE', k, ARGV[1]) end
  if over then return 1 end
end
return 0
"""


async def _over_limit(ctx: Ctx, pairs: list[tuple[str, int]], *, lock: bool) -> bool:
    return bool(await ctx.redis.eval(_COUNT, len(pairs), *[k for k, _ in pairs], WINDOW, int(lock),
                                     *[lim for _, lim in pairs]))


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
        ctx.state["otp"] = {"account": account}
        if account:                 # a new code for the same account does not reset this count
            pairs.append((keys.otp("account", account), ACCOUNT_TRIES))
    if await _over_limit(ctx, pairs, lock=True):
        return Result.block(Reason.OTP_LOCKED, 429, always=True)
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
    login = ctx.rule.flow == "login"
    pairs = [(keys.otp("resend", f"ip:{ctx.client_ip}"), int(config.env("HORKOS_OTP_IP_REQUESTS", "100")))]
    if account and not login:   # login counts its code requests after a correct password, not before
        pairs.append((keys.otp("resend", account), int(config.env("HORKOS_OTP_ACCOUNT_REQUESTS", "5"))))
    if await _over_limit(ctx, pairs, lock=False):
        return Result.block(Reason.OTP_REQUEST_FLOOD, 429, always=True)
    if login and account:
        reason = await _login_refused(ctx, account)
        if reason:
            return Result.block(reason, 429, always=True)
    return Result.ok()


async def _login_refused(ctx: Ctx, account: str) -> Reason | None:
    # shortcut: failures and code requests are counted after the upstream answers, so parallel guesses can pass a
    # limit by the number in flight; upgrade: reserve before forwarding and release on success
    per_address, total, sent = await ctx.redis.mget(
        keys.otp("login", f"{account}|{ctx.client_ip}"), keys.otp("login", account), keys.otp("resend", account))
    if int(per_address or 0) >= LOGIN_FAILS_PER_ADDRESS:
        return Reason.OTP_LOCKED
    if int(total or 0) >= int(config.env("HORKOS_OTP_ACCOUNT_FAILS", "50")):
        return Reason.OTP_LOCKED
    if int(sent or 0) >= int(config.env("HORKOS_OTP_ACCOUNT_REQUESTS", "5")):
        return Reason.OTP_REQUEST_FLOOD
    return None


async def _bump(ctx: Ctx, key: str) -> None:
    await ctx.redis.set(key, 0, ex=WINDOW, nx=True)   # starts the fixed window once, atomically
    await ctx.redis.incr(key)


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow not in FLOWS:
        return Result.ok()
    body = ctx.json if isinstance(ctx.json, dict) else {}
    if ctx.rule.flow == "otp":
        return await _check_otp(ctx, body)
    return await _check_request(ctx, body)


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    if not ctx.rule or ctx.rule.flow not in FLOWS:
        return None
    account = ctx.state.get("otp", {}).get("account")
    if not account or up.outcome != "response":
        return None
    status = up.status or 0
    if ctx.rule.flow == "login" and status == 401:   # wrong password: this address and the account both count it
        await _bump(ctx, keys.otp("login", f"{account}|{ctx.client_ip}"))
        await _bump(ctx, keys.otp("login", account))
        return None
    if not 200 <= status < 300:
        return None
    if ctx.rule.flow == "otp":      # only the holder of the code gets here: a locked account is never forwarded
        await ctx.redis.delete(keys.otp("account", account))
        return None
    if ctx.rule.flow == "login":    # a code was sent: a code request for this account
        await _bump(ctx, keys.otp("resend", account))
    new_id = up.json.get("challenge_id") if isinstance(up.json, dict) else None
    if isinstance(new_id, str):
        await ctx.redis.set(keys.challenge(new_id), account, ex=600)
    return None
