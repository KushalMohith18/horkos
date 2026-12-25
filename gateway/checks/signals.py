"""Device and location signals (could-have, advisory only).

Off unless the company's settings hash has device_signals = "1" (consent recorded). Then per user it keeps, hashed,
the last user-agent digest and the coarse client network (IPv4 /16, IPv6 /48) under h:{company}:sig:{user},
expiring after signals_retention_days (default 7, a Redis TTL).
check: a change from the last seen device or network is a flag with reason DEVICE_CHANGED. It never blocks: any internal
error is logged by type only and the request continues, because a failing advisory must not refuse traffic.
No raw IP, user-agent or token is stored or logged.
"""
import hashlib
import hmac
import ipaddress
import logging

from common import config, keys
from common.reasons import Reason
from gateway.context import Ctx, Result

log = logging.getLogger("horkos.signals")
DEFAULT_RETENTION_DAYS = 7
ADVISORY = True                      # pipeline: a timeout or error passes, never 503
# KEYS[1] company settings, KEYS[2] user's stored signals. Returns 1 with consent; without it, deletes what was stored.
CONSENT_OR_CLEAR = """
if redis.call('HGET', KEYS[1], 'device_signals') == '1' then return 1 end
redis.call('DEL', KEYS[2])
return 0
"""


def _coarse_network(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    prefix = 16 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False).network_address)


def _keyed_digest(secret: bytes, value: str) -> str:
    # keyed: a coarse network has only 2^16 IPv4 values, so an unkeyed hash could be reversed by enumeration
    return hmac.new(secret, value.strip().lower().encode(), hashlib.sha256).hexdigest()[:32]


async def check(ctx: Ctx) -> Result:
    c = ctx.claims
    if c is None:
        return Result.ok()
    try:
        settings_key = keys.settings(c.company)
        key = keys.signals(c.company, c.sub)
        if not int(await ctx.redis.eval(CONSENT_OR_CLEAR, 2, settings_key, key)):   # one call when off (default)
            return Result.ok()
        # WATCH the settings: a consent withdrawal that lands after our read aborts this write (WatchError, skipped)
        async with ctx.redis.pipeline(transaction=True) as p:
            await p.watch(settings_key)
            settings = await p.hgetall(settings_key)
            if settings.get("device_signals") != "1":      # withdrawn since the read above
                await p.unwatch()
                await ctx.redis.delete(key)
                return Result.ok()
            secret = config.secret("signals_hmac")         # read only with consent; missing secret -> advisory skipped
            current = {"device": _keyed_digest(secret, ctx.headers.get("user-agent", "")),
                       "network": _keyed_digest(secret, _coarse_network(ctx.client_ip))}
            retention = int(settings.get("signals_retention_days") or DEFAULT_RETENTION_DAYS) * 86400
            previous = await p.hgetall(key)
            p.multi()
            p.hset(key, mapping=current)
            p.expire(key, retention)
            await p.execute()
        if previous and any(previous.get(f) != v for f, v in current.items()):
            return Result.flag(Reason.DEVICE_CHANGED)      # advisory
        return Result.ok()
    except Exception as exc:                               # advisory: never block
        log.warning("signals check skipped: %s", type(exc).__name__)
        return Result.ok()
