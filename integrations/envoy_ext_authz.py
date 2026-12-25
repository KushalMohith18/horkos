"""Envoy ext_authz (http_service) adapter: the gateway's own checks for a second gateway (issue #60).

Envoy sends each client request's method, path and headers here and forwards the request only on a 200.
The checks run through integrations.asgi.Gate with a stub upstream, so the after-checks see an empty 200.
Envoy must not send bodies and the adapter must not be reachable except from Envoy. Contract section 14.
"""
from integrations.asgi import Gate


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


def create_app(*, redis, public_key: bytes, hmac_key: bytes) -> Gate:
    return Gate(_stub, redis=redis, public_key=public_key, hmac_key=hmac_key)
