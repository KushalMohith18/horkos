"""OTP brute force and code flooding (FR-09).

Both refusals are enforced in alert mode too (FR-15).
check: flow "otp": count the attempt per account, challenge and IP before forwarding (OTP_LOCKED, 429).
  flow "otp_resend": count code requests per account and IP before forwarding (OTP_REQUEST_FLOOD, 429).
  flow "login": refuse (429) when this account has too many wrong passwords from this address, or too many wrong
    passwords in total, or too many code requests. Otherwise reserve one of each, atomically, before forwarding.
after: flow "login": give back this request's wrong-password reservation only on 2xx (earlier failures stay); keep the code-request count on 2xx or an
    unknown outcome (fixed 10 min window); release it otherwise. A request never forwarded releases all three.
  flow "login" 2xx: SET keys.challenge(new challenge_id) = account digest, 10 min.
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

# Login: refuse on the first key already at its limit (returns its index), else count all keys, in one step.
_RESERVE = """
for i, k in ipairs(KEYS) do
  if tonumber(redis.call('GET', k) or '0') >= tonumber(ARGV[i + 1]) then return i end
end
for _, k in ipairs(KEYS) do
  if redis.call('INCR', k) == 1 then redis.call('EXPIRE', k, ARGV[1]) end
end
return 0
"""

# Gives a reservation back; never creates a key or goes below zero, so an expired window stays expired.
_RELEASE = """
for _, k in ipairs(KEYS) do
  if tonumber(redis.call('GET', k) or '0') > 0 then redis.call('DECR', k) end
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


def _login_keys(ctx: Ctx, account: str) -> list[str]:
    """Wrong passwords from this address, wrong passwords in total, code requests."""
    return [keys.otp("login", f"{account}|{ctx.client_ip}"), keys.otp("login", account), keys.otp("resend", account)]


async def _login_refused(ctx: Ctx, account: str) -> Reason | None:
    limits = [LOGIN_FAILS_PER_ADDRESS, int(config.env("HORKOS_OTP_ACCOUNT_FAILS", "50")),
              int(config.env("HORKOS_OTP_ACCOUNT_REQUESTS", "5"))]
    over = await ctx.redis.eval(_RESERVE, 3, *_login_keys(ctx, account), WINDOW, *limits)
    if over:
        return Reason.OTP_REQUEST_FLOOD if over == 3 else Reason.OTP_LOCKED
    ctx.state["otp"]["reserved"] = True
    return None


async def _settle_login(ctx: Ctx, account: str, up: Upstream) -> None:
    """Only a 2xx gives back this request's wrong-password reservation; earlier failures stay until the window ends. A 4xx, 5xx or unknown outcome may be a wrong password, so they stay.
    A code request is kept on 2xx or unknown; a request that never reached the backend releases everything."""
    per_address, total, sent = _login_keys(ctx, account)
    status = up.status or 0
    if up.outcome == "not_forwarded":
        release = [per_address, total, sent]
    else:
        release = [per_address, total] if 200 <= status < 300 else []
        if not (200 <= status < 300 or up.outcome == "unknown"):
            release.append(sent)
    if release:
        await ctx.redis.eval(_RELEASE, len(release), *release)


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
    state = ctx.state.get("otp", {})
    account = state.get("account")
    if not account:
        return None
    if state.get("reserved"):
        await _settle_login(ctx, account, up)
    if up.outcome != "response" or not 200 <= (up.status or 0) < 300:
        return None
    if ctx.rule.flow == "otp":      # only the holder of the code gets here: a locked account is never forwarded
        await ctx.redis.delete(keys.otp("account", account))
        return None
    new_id = up.json.get("challenge_id") if isinstance(up.json, dict) else None
    if isinstance(new_id, str):
        await ctx.redis.set(keys.challenge(new_id), account, ex=600)
    return None
