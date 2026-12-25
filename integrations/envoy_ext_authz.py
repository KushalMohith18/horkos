"""Envoy ext_authz (http_service) adapter: the gateway's own checks for a second gateway (issue #60).

Envoy sends each client request's method, path and headers here and forwards the request only on a 200.
The checks run through integrations.asgi.Gate with a stub upstream, so the after-checks see an empty 200.
Envoy must not send bodies and the adapter must not be reachable except from Envoy. Contract section 14.
The header check is only a backstop: the adapter cannot see the client's body length, so routes with body object refs or
body-based checks must not use this adapter.
"""
from common.reasons import Reason
from integrations.asgi import Gate

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _carries_body(scope) -> bool:
    # Envoy sends headers only, so a body is visible only through its headers. Any copy of a nonzero length counts.
    return any(k == b"transfer-encoding" or (k == b"content-length" and v != b"0") for k, v in scope["headers"])


class _BodylessOnly:
    """Refuses any method other than GET, HEAD, OPTIONS, and any visible body, before the gateway runs."""

    def __init__(self, gate: Gate):
        self.gate = gate

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and (scope["method"] not in SAFE_METHODS or _carries_body(scope)):
            return await self.gate._refuse(send, 403, Reason.BAD_REQUEST, "request method or body not allowed on this path")
        return await self.gate(scope, receive, send)


async def _stub(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            kind = "lifespan.startup.complete" if message["type"] == "lifespan.startup" else "lifespan.shutdown.complete"
            await send({"type": kind})
            if message["type"] == "lifespan.shutdown":
                return
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b""})


def create_app(*, redis, public_key: bytes, hmac_key: bytes) -> _BodylessOnly:
    return _BodylessOnly(Gate(_stub, redis=redis, public_key=public_key, hmac_key=hmac_key))
