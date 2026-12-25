"""ASGI middleware: the gateway's own checks in front of any ASGI app (issue #60).

Each HTTP request runs through gateway.app.create_app in process. The wrapped app is the gateway's upstream, so
the after-checks see the app's real status and body. The app is called only when the gateway forwards the request.
Identity comes only from the verified bearer token, checked by the gateway. Errors and unsupported protocols fail closed.

Refusals made here (400 duplicate header, bad path or '#' in the query, 413, 503) write a decision event, as the gateway does.

Limits: the app receives only the gateway's forward allow-list of request headers, and the client gets only the
response content-type back; the request body is buffered up to the gateway's size cap; websockets are refused;
alert mode forwards what block mode would refuse, as the gateway does; the wrapped app must not be reachable except
through this middleware, because it trusts the forwarded request.
"""
import json
import logging
import uuid
from urllib.parse import quote

import httpx

from common import keys
from common.events import Event
from common.reasons import Reason
from gateway.app import MAX_BACKLOG, create_app
from gateway.checks import hygiene

log = logging.getLogger("horkos.integrations")


class Gate:
    def __init__(self, app, *, redis, public_key: bytes, hmac_key: bytes):
        self.app = app
        self.redis = redis
        upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=self._guard(app)), base_url="http://horkos-app")
        self.gateway = create_app(redis=redis, upstream=upstream, public_key=public_key, hmac_key=hmac_key)

    @staticmethod
    def _guard(app):
        # An app raise becomes the upstream 500 with no detail. Starlette may already have sent its own complete 500;
        # a half-sent response cannot be fixed, so the raise goes on and the gateway call fails closed (503).
        async def guarded(scope, receive, send):
            state = {"started": False, "complete": False}

            async def tracked(message):
                if message["type"] == "http.response.start":
                    state["started"] = True
                elif not message.get("more_body", False):
                    state["complete"] = True
                await send(message)

            try:
                await app(scope, receive, tracked)
            except Exception as exc:
                log.error("app raised: %s", type(exc).__name__)
                if state["complete"]:
                    return
                if state["started"]:
                    raise
                await tracked({"type": "http.response.start", "status": 500, "headers": []})
                await tracked({"type": "http.response.body", "body": b""})
        return guarded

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
                return await self._refuse(send, 413, Reason.BAD_REQUEST, "payload too large")
            if not message.get("more_body", False):
                break

        names = [k.decode("latin-1").lower() for k, _ in scope["headers"]]
        if len(names) != len(set(names)):           # the gateway would read one copy, the app another: refuse
            return await self._refuse(send, 400, Reason.BAD_REQUEST, "duplicate header")
        # The app routes on the decoded path. Refuse dot segments, "//" and the rest before httpx rewrites them.
        if hygiene._BAD_PATH.search(scope["path"]):
            return await self._refuse(send, 400, Reason.BAD_REQUEST, "bad path")
        # A raw '#' ends the query for httpx and the gateway, but the app reads past it.
        if b"#" in scope.get("query_string", b""):
            return await self._refuse(send, 400, Reason.BAD_REQUEST, "bad query")

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        headers.pop("host", None)
        headers.pop("content-length", None)
        url = quote(scope["path"], safe="/:@!$&'()*+,;=-._~")        # the decoded path is what the app routes on: the gateway must judge the same one
        if scope.get("query_string"):
            url += "?" + scope["query_string"].decode("latin-1")
        client = tuple(scope["client"]) if scope.get("client") else ("127.0.0.1", 0)

        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateway, client=client),
                                         base_url="http://horkos-gateway") as gw:
                verdict = await gw.request(scope["method"], url, content=body, headers=headers)
        except Exception as exc:                    # gateway unavailable, broken or app failed: fail closed, no details
            log.error("gateway call failed: %s", type(exc).__name__)   # an app raise is not sent as a truncated 200
            return await self._refuse(send, 503, Reason.CHECK_FAILED, "unavailable")

        keep = [(k.encode(), v.encode()) for k, v in verdict.headers.items()
                if k.lower() in ("content-type", "x-request-id")]
        await send({"type": "http.response.start", "status": verdict.status_code,
                    "headers": keep + [(b"content-length", str(len(verdict.content)).encode())]})
        await send({"type": "http.response.body", "body": verdict.content})

    async def _refuse(self, send, status: int, reason: Reason, error: str) -> None:
        request_id = uuid.uuid4().hex
        event = Event(request_id=request_id, operation="UNKNOWN", status=status, decision="block",
                      reasons=[reason.value], mode="block")
        try:
            if await self.redis.xlen(keys.EVENTS) < MAX_BACKLOG:   # same cap as the gateway: refusals cannot grow the stream unbounded
                await self.redis.xadd(keys.EVENTS, {"e": event.model_dump_json()})
        except Exception as exc:                    # the refusal still goes out; the event is lost
            log.error("refusal event not stored: %s", type(exc).__name__)
        body = json.dumps({"error": error, "request_id": request_id}).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"x-request-id", request_id.encode())]})
        await send({"type": "http.response.body", "body": body})
