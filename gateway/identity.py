"""Token verification, and company lookup for public operations. Never reads client-supplied identity."""
import jwt

from common import config, keys
from gateway.context import Claims, Ctx

_REQUIRED = ["exp", "iat", "iss", "aud", "sub", "company", "role", "sid", "jti"]


class TokenError(Exception):
    pass


def verify_token(authorization: str, public_key: bytes) -> Claims:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise TokenError("missing")
    try:
        data = jwt.decode(token, public_key, algorithms=[config.JWT_ALG], audience=config.AUDIENCE,
                          issuer=config.ISSUER, options={"require": _REQUIRED})
        claims = Claims.model_validate(data)
        for part in (claims.sub, claims.company, claims.sid, claims.jti):
            keys.safe(part)
    except Exception as exc:
        raise TokenError("invalid") from exc
    return claims


def record_user(pipe, claims: Claims) -> None:
    """Remembers the company of a user seen with a verified token. Taken from the token only; an existing record is
    never overwritten, so another company cannot claim the user ID (the admin import checks this record)."""
    pipe.hsetnx(keys.user(claims.sub), "company", claims.company)      # queued, the caller executes


async def public_company(ctx: Ctx) -> str | None:
    """Company for login, OTP and webhook requests, from records the gateway itself holds."""
    body = ctx.json if isinstance(ctx.json, dict) else {}
    flow = ctx.rule.flow if ctx.rule else None
    try:
        if flow == "login" and isinstance(body.get("email"), str):
            return await ctx.redis.hget(keys.account(body["email"]), "company")
        if flow in ("otp", "otp_resend") and body.get("challenge_id"):
            account = await ctx.redis.get(keys.challenge(body["challenge_id"]))
            return await ctx.redis.hget(keys.account_by_digest(account), "company") if account else None
        if flow == "payment_webhook" and body.get("payment_id"):
            return await ctx.redis.get(keys.payment_company(body["payment_id"]))
    except ValueError:          # unsafe identifier: treat as unknown
        return None
    return None
