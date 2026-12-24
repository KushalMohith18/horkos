"""ASGI middleware: the gateway's own checks in front of any ASGI app (issue #60).

Each HTTP request runs through gateway.app.create_app in process, so the verdicts are the gateway's verdicts.
The wrapped app is called only when the gateway would forward the request. Identity comes only from the
verified bearer token, checked by the gateway. Errors and unsupported protocols fail closed.

Limits: response checks are not run (the middleware does not see the response before it is sent); the
request body is buffered up to the gateway's size cap; websockets are refused; alert mode forwards what
block mode would refuse, as the gateway does; the wrapped app must not be reachable except through this
middleware, because it trusts the forwarded request.
"""
import uuid
from urllib.parse import quote

import httpx

from gateway.app import create_app
from gateway.checks import hygiene

ALLOWED = f"horkos-forwarded:{uuid.uuid4().hex}".encode()    # only the gateway's forward path returns this body


class Gate:
    def __init__(self, app, *, redis, public_key: bytes, hmac_key: bytes):
        self.app = app
        self.upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, content=ALLOWED)),
                                          base_url="http://horkos-upstream")
        self.gateway = create_app(redis=redis, upstream=self.upstream, public_key=public_key, hmac_key=hmac_key)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                return await send({"type": "websocket.close", "code": 1008})
            raise RuntimeError("unsupported ASGI scope")

        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if len(body) > hygiene.MAX_BODY:
                return await _respond(send, 413, b'{"error":"payload too large"}', [])
            if not message.get("more_body", False):
                break

        names = [k.decode("latin-1").lower() for k, _ in scope["headers"]]
        if len(names) != len(set(names)):           # the gateway would read one copy, the app another: refuse
            return await _respond(send, 400, b'{"error":"duplicate header"}', [])
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        headers.pop("host", None)
        headers.pop("content-length", None)
        url = quote(scope["path"], safe="/")        # the decoded path is what the app routes on: the gateway must judge the same one
        if scope.get("query_string"):
            url += "?" + scope["query_string"].decode("latin-1")
        client = tuple(scope["client"]) if scope.get("client") else ("127.0.0.1", 0)

        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateway, client=client),
                                         base_url="http://horkos-gateway") as gw:
                verdict = await gw.request(scope["method"], url, content=body, headers=headers)
        except Exception:                           # gateway unavailable or broken: fail closed, no details
            return await _respond(send, 503, b'{"error":"unavailable"}', [])

        if verdict.content != ALLOWED:              # refused by the gateway, or withheld after the upstream call
            return await _respond(send, verdict.status_code, verdict.content,
                                  [(k.encode(), v.encode()) for k, v in verdict.headers.items()
                                   if k.lower() not in ("content-length", "transfer-encoding")])

        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


async def _respond(send, status: int, body: bytes, headers: list) -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": headers + [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
