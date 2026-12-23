"""OTP brute force and code flooding (FR-09). TODO.

check: flow "otp": atomically count the attempt before forwarding, per account, challenge and IP;
  5 tries, the 6th is locked 10 minutes (OTP_LOCKED, 429). A new code does not reset the account count.
  flow "otp_resend"/"login": limit code requests per account and IP (OTP_REQUEST_FLOOD, 429).
after: flow "login" 2xx: SET keys.challenge(response.challenge_id) = keys.digest(email) with 10 min expiry.
"""
from gateway.context import Ctx, Result, Upstream

FLOWS = {"login", "otp", "otp_resend"}


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow not in FLOWS:
        return Result.ok()
    raise NotImplementedError


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    return None
