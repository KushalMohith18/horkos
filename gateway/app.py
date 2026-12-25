"""Reverse proxy: hygiene, route, identity, checks, event, sign, forward. Run: uvicorn gateway.app:create_app --factory"""
import asyncio
import gc
import json
import logging
import ssl
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.background import BackgroundTask

from common import config, keys, signing
from common.events import Event, session_ref
from common.reasons import Reason
from common.rules import COMPANY_FIELDS, Rule
from gateway import identity, pipeline, rebuild, routing
from gateway.checks import hygiene, revocation
from gateway.context import Ctx, Result, Upstream

log = logging.getLogger("horkos.gateway")

# Everything else the client sends (forwarded-IP, tenant, x-horkos-*) is dropped.
FORWARD_HEADERS = ("authorization", "content-type", "accept", "x-test-key",
                   signing.PAY_TS_HEADER, signing.PAY_SIG_HEADER)
MAX_BACKLOG = 10_000
REDIS_WARM_CONNECTIONS = 4
BACKLOG = "event_backlog"      # ctx.state key
# Idle seconds an API connection is kept: at low traffic an expired one costs a new mutual TLS handshake (#205).
# shortcut: fixed value, make it a setting if a protected API closes idle connections sooner than this.
UPSTREAM_KEEPALIVE_S = 60


def client_address(peer: str, forwarded_for: str | None, hops: int) -> str:
    """Socket peer by default. With HORKOS_TRUSTED_PROXY_HOPS=n (n proxies in front, each appending to X-Forwarded-For),
    the client is the n-th entry from the right. Entries further left were supplied by the client and are ignored."""
    if hops <= 0 or not forwarded_for:
        return peer
    entries = [e.strip() for e in forwarded_for.split(",")]
    return entries[-hops] if len(entries) >= hops and entries[-hops] else peer


class Tables:
    """Compiled route and rule tables, cached on the stored JSON itself: a restored Redis can reuse a version
    number for different content. A failed reload keeps the last good set."""

    def __init__(self):
        self.cache: dict[str, tuple[str, list]] = {}      # key -> (stored JSON, compiled table)

    async def load(self, redis, key: str):
        # shortcut: reads the whole table on each request, compare a stored content hash if tables grow large
        return self.compiled(key, await redis.get(key))

    def compiled(self, key: str, raw: str | None):
        if raw is None:
            raise LookupError(key)                  # missing is not an empty table: callers fail closed
        cached = self.cache.get(key)
        if cached and cached[0] == raw:
            return cached[1]
        table = routing.compile_table([Rule.model_validate(r) for r in json.loads(raw)])
        self.cache[key] = (raw, table)
        return table

    def last(self, key: str) -> list:
        return self.cache.get(key, (None, []))[1]


def refuse(status: int, request_id: str) -> JSONResponse:
    messages = {401: "unauthorized", 403: "forbidden", 429: "too many requests", 503: "unavailable"}
    return JSONResponse({"error": messages.get(status, "forbidden"), "request_id": request_id},
                        status_code=status, headers={"x-request-id": request_id})


def create_app(redis=None, upstream: httpx.AsyncClient | None = None,
               public_key: bytes | None = None, hmac_key: bytes | None = None) -> FastAPI:
    """Arguments are for tests; in containers everything comes from env and secret files."""
    redis = redis or config.redis_client(decode_responses=True, socket_timeout=0.5, socket_connect_timeout=0.5)
    if upstream is None:  # mutual TLS: verify demo_api against the CA and present the gateway client certificate
        tls = config.env("HORKOS_SECRETS_DIR", "/run/horkos")
        ctx = ssl.create_default_context(cafile=f"{tls}/ca_cert.pem")
        ctx.load_cert_chain(f"{tls}/client_cert.pem", f"{tls}/client_key.pem")
        upstream = httpx.AsyncClient(base_url=config.env("UPSTREAM_URL", "https://demo_api:8000"), timeout=5.0, verify=ctx,
                                     limits=httpx.Limits(max_connections=100, max_keepalive_connections=20,
                                                         keepalive_expiry=UPSTREAM_KEEPALIVE_S))
    public_key = public_key or config.secret("jwt_public.pem")
    hmac_key = hmac_key or config.secret("gateway_hmac")
    timeout = float(config.env("HORKOS_CHECK_TIMEOUT_MS", "50")) / 1000
    tables = Tables()

    @asynccontextmanager
    async def lifespan(_):
        # Opens connections before serving: a new Sentinel-managed connection (discovery + TLS) must not eat a check's 50 ms.
        # shortcut: warms only the startup pool; reconnects after failover or idle close still run inside the check budget, upgrade if 503s persist under load
        try:
            await asyncio.gather(*(redis.ping() for _ in range(REDIS_WARM_CONNECTIONS)))
        except Exception as exc:                    # Redis down at boot: requests still fail closed
            log.warning("redis warm-up failed: %s", type(exc).__name__)
        # A full collection over the startup objects pauses a request for over 10 ms; frozen ones are not scanned (#205).
        gc.collect()
        gc.freeze()
        yield
        gc.unfreeze()
        await upstream.aclose()
        await redis.aclose()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/_horkos/health")
    async def health():
        return {"ok": True}

    async def load_route(ctx: Ctx) -> bool:
        """Sets ctx.rule from the API route table. False if the tables could not be read."""
        try:
            table = await tables.load(redis, keys.routes())
            healthy = True
        except Exception as exc:
            log.error("route table missing or unreadable: %s", type(exc).__name__)
            table, healthy = tables.last(keys.routes()), False
        ctx.rule, ctx.path_params = routing.match(table, ctx.method, ctx.path)
        return healthy

    async def load_company(ctx: Ctx) -> bool:
        """Mode and the company's own approved table. Company is from claims or gateway records.
        False when the mode or the company's table is missing: the caller refuses protected requests."""
        ctx.company = ctx.claims.company if ctx.claims else await identity.public_company(ctx)
        if ctx.company is None:
            return True                             # unknown account: strictest mode (block by default)
        # Login answers known and unknown accounts alike, or an outage would reveal which accounts exist.
        # Without data it stays in block mode, as for an unknown account.
        anonymous_login = ctx.claims is None and ctx.rule is not None and ctx.rule.flow == "login"
        try:
            async with redis.pipeline(transaction=False) as p:     # one round trip (#205)
                if ctx.claims:
                    identity.record_user(p, ctx.claims)
                p.hgetall(keys.settings(ctx.company))
                p.get(keys.rules(ctx.company))
                p.xlen(keys.EVENTS)         # for emit(), which then needs no round trip of its own (#205)
                *_, saved, raw_rules, ctx.state[BACKLOG] = await p.execute()
            if saved.get("mode") not in ("alert", "block"):
                log.error("mode missing or invalid for company %s", ctx.company)
                return anonymous_login              # never fall back to alert
            table = tables.compiled(keys.rules(ctx.company), raw_rules)
        except LookupError:
            log.error("rules missing for company %s", ctx.company)
            return anonymous_login
        except Exception as exc:                    # unreadable: same answer as missing, no body logged
            log.error("mode or rules unreadable for company %s: %s", ctx.company, type(exc).__name__)
            return anonymous_login
        ctx.mode = saved["mode"]
        own, _ = routing.match(table, ctx.method, ctx.path)
        if ctx.rule is None or ctx.rule.public:     # public operations use the route table row
            return True
        if own is None or own.operation != ctx.rule.operation or not own.approved:
            # Unknown to this company. The route row stays so alert mode still checks ownership and records owners.
            ctx.rule = ctx.rule.model_copy(update={"approved": False, "admin_any_object": False})
            return True
        # Flow, sensitivity, public and prev_step stay from the route table. So do its object refs: the company's row
        # can only add checks (record types the company mapped), never drop one.
        merged = {name: getattr(own, name) for name in COMPANY_FIELDS}
        merged["rate_limit_per_min"] = min(own.rate_limit_per_min, ctx.rule.rate_limit_per_min)
        merged["object_refs"] = ctx.rule.object_refs + [r for r in own.object_refs if r not in ctx.rule.object_refs]
        ctx.rule = ctx.rule.model_copy(update={**merged, "approved": True})
        return True

    def event(ctx: Ctx, **extra) -> Event:
        c = ctx.claims
        return Event(request_id=ctx.request_id, company=ctx.company, user_id=c and c.sub, role=c and c.role,
                     session_ref=c and session_ref(c.sid), operation=ctx.rule.operation if ctx.rule else "UNKNOWN",
                     decision=ctx.decision, reasons=[r.value for r in ctx.reasons], score=ctx.score,
                     mode=ctx.mode, snapshot=ctx.snapshot, **extra)

    warned = False

    async def emit(e: Event, backlog: int | None = None) -> bool:
        """backlog: the stream length read earlier in this request. A few ms old, the limit is a soft cap."""
        nonlocal warned
        try:
            if backlog is None:
                backlog = await redis.xlen(keys.EVENTS)
            # Early warning once per crossing, before the limit refuses sensitive requests.
            if backlog >= MAX_BACKLOG * 0.8 and not warned:
                log.warning("event backlog %d reached the warning level of the limit %d", backlog, MAX_BACKLOG)
            warned = backlog >= MAX_BACKLOG * 0.8
            if e.kind == "decision" and backlog >= MAX_BACKLOG:
                return False
            await redis.xadd(keys.EVENTS, {"e": e.model_dump_json()})
            return True
        except Exception as exc:
            log.error("event not stored: %s", type(exc).__name__)
            return False

    @app.api_route("/{_:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def proxy(request: Request):
        started = time.perf_counter()
        request_id = uuid.uuid4().hex
        raw_path = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1").split("?")[0]
        raw_query = request.scope.get("query_string", b"").decode("latin-1")
        headers = {k.lower(): v for k, v in request.headers.items()}
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > hygiene.MAX_BODY:
                break
        peer = request.client.host if request.client else ""
        ctx = Ctx(request_id=request_id, method=request.method, path=raw_path, query={}, headers=headers,
                  body=body, json=None,
                  client_ip=client_address(peer, headers.get("x-forwarded-for"),
                                           int(config.env("HORKOS_TRUSTED_PROXY_HOPS", "0"))), redis=redis)

        async def deny(result: Result, ran=()):
            pipeline.apply(ctx, result)
            await pipeline.run_after(ctx, list(ran), Upstream("not_forwarded"), timeout)
            await emit(event(ctx, status=result.status, latency_ms=(time.perf_counter() - started) * 1000),
                       ctx.state.get(BACKLOG))
            return refuse(result.status, request_id)

        try:
            ctx.query, ctx.json = hygiene.parse(raw_path, raw_query, headers.get("content-type", ""), body)
        except hygiene.Malformed:
            return await deny(Result.block(Reason.BAD_REQUEST, always=True))

        healthy = await load_route(ctx)
        # An unknown route with a token still gets its company, so alert mode flags rather than blocks.
        if (ctx.rule and not ctx.rule.public) or (ctx.rule is None and "authorization" in headers):
            try:
                ctx.claims = identity.verify_token(headers.get("authorization", ""), public_key)
            except identity.TokenError as exc:
                reason = Reason.TOKEN_MISSING if str(exc) == "missing" else Reason.TOKEN_INVALID
                return await deny(Result.block(reason, 401, always=True))
        try:
            healthy = await load_company(ctx) and healthy
        except Exception as exc:
            log.error("company data unreadable: %s", type(exc).__name__)
            healthy = False

        if not healthy and pipeline.apply(ctx, pipeline.failed(ctx)):
            return await deny(Result.block(Reason.CHECK_FAILED, 503, always=True))
        modules = pipeline.PIPELINE
        if ctx.rule is None or not (ctx.rule.public or ctx.rule.approved):
            refused = Result.block(Reason.UNKNOWN_ROUTE if ctx.rule is None else Reason.RULE_NOT_APPROVED)
            if pipeline.apply(ctx, refused):
                return await deny(refused)
        if ctx.rule is None:
            modules = [revocation]      # alert mode forwards it, but revocations and locks still apply
        if ctx.claims and not (ctx.rule and ctx.rule.public):
            try:
                ctx.state[rebuild.READY] = await rebuild.wait_ready(redis, ctx.claims.company)
            except Exception as exc:                # the revocation check below repeats the read and refuses
                log.warning("rebuild wait failed: %s", type(exc).__name__)
        ran, blocked = await pipeline.run_checks(ctx, timeout, modules)
        if blocked:
            return await deny(blocked, ran)

        decision = event(ctx)
        if not await emit(decision, ctx.state.get(BACKLOG)) and not pipeline.is_safe_public_read(ctx):
            return await deny(Result.block(Reason.CHECK_FAILED, 503, always=True), ran)

        out = {k: headers[k] for k in FORWARD_HEADERS if k in headers}
        if ctx.grant:                       # set here only; a client-sent x-horkos-grant is never forwarded
            out[signing.GRANT_HEADER] = ctx.grant
        ts = str(int(time.time()))
        out[signing.TS_HEADER] = ts
        out[signing.SIG_HEADER] = signing.gateway_signature(
            hmac_key, ts, ctx.method, raw_path, raw_query, out.get("authorization", ""), body,
            out.get(signing.GRANT_HEADER, ""))
        out["x-request-id"] = request_id
        response = None
        try:
            url = raw_path + (f"?{raw_query}" if raw_query else "")
            response = await upstream.request(ctx.method, url, content=body, headers=out)
            try:
                data = response.json()
            except ValueError:
                data = None
            up = Upstream("response", response.status_code, data)
        except httpx.HTTPError:
            up = Upstream("unknown")

        withheld = await pipeline.run_after(ctx, ran, up, timeout)
        status = withheld.status if withheld else (response.status_code if response is not None else 503)
        outcome = event(ctx, kind="outcome", id=decision.id, status=status,
                        latency_ms=(time.perf_counter() - started) * 1000)
        if withheld or response is None:
            reply = refuse(status, request_id)
        else:
            reply = Response(response.content, status, media_type=response.headers.get("content-type"),
                             headers={"x-request-id": request_id})
        # Written after the response is sent: the client does not wait for it (#205). The decision is already stored.
        reply.background = BackgroundTask(emit, outcome, ctx.state.get(BACKLOG))
        return reply

    return app
