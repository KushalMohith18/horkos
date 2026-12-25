"""Check pipeline. One module per check, each owned by one person.

    async def check(ctx: Ctx) -> Result                      # required, runs before forwarding
    async def after(ctx: Ctx, up: Upstream) -> Result | None  # optional, runs after (or instead of) forwarding
    def after_failed(ctx: Ctx, up: Upstream) -> Result | None # optional, used when after() raises or times out

Set ADVISORY = True to let a timeout or error pass instead of refusing the request (flags only, never blocks).
Set BUDGET = seconds to give a check its own time limit instead of the request's check timeout (PostgreSQL claims).

Rules:
- Return Result.ok() when the check does not apply to ctx.rule.
- Raise on any internal failure; the pipeline fails closed. Each call has a timeout.
- Use atomic Redis operations (Lua or SET NX) for anything that parallel requests can race.
- In alert mode record facts normally and write consequences under keys.shadow(...).
- after(): release reservations when up.outcome == "not_forwarded" or the backend definitely
  rejected (4xx); hold them when "unknown" or 5xx. Returning a block Result withholds the response.
"""
from gateway.checks import coupon, otp, ownership, payment, revocation, risk, role, sequence, signals

# Order matters. Token and route are resolved before these.
PIPELINE = [revocation, risk, role, ownership, otp, payment, coupon, sequence, signals]
