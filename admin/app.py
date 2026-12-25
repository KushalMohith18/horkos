"""Admin API /admin/v1 and dashboard static files. Shapes are in docs/contracts.md section 11.

Run: uvicorn admin.app:create_app --factory
"""
import asyncio
import importlib
import importlib.util
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import psycopg
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from admin import accounts, auth
from admin.routes_auth import router as auth_router
from admin.store import Store
from common import config, keys

log = logging.getLogger("admin.auth")

# Each optional router is mounted only when its module exists, so the service runs while parts are missing.
ROUTERS = ["routes_timeline", "routes_rules", "routes_identifiers", "routes_settings", "routes_learning", "routes_reports",
           "routes_shares", "routes_accounts", "routes_discovery",
           "routes_insights", "routes_simulate", "routes_guidance", "routes_compliance"]


def _optional(name: str) -> bool:
    return importlib.util.find_spec(f"admin.{name}") is not None


def create_app(redis=None, dsn=None, users=None, writer_dsn=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        tasks = []
        accounts.backfill(app.state.store, app.state.users)  # rows from before row-level security get their company
        # The record writer runs as its own service (writer/), so a stopped dashboard never stops the stream.
        if _optional("routes_rules"):
            rules = importlib.import_module("admin.routes_rules")
            await rules.on_startup(app)
            tasks.append(asyncio.create_task(rules.sweep(app)))
        shares = importlib.import_module("admin.routes_shares")
        await shares.reconcile(app)  # gateway grant keys follow the durable grants table
        tasks.append(asyncio.create_task(shares.sweep(app)))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            app.state.store.close()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.redis = redis if redis is not None else config.redis_client(decode_responses=True)
    app.state.store = Store(dsn, writer_dsn)
    app.state.users = auth.load_users(users)
    app.state.rules_lock = asyncio.Lock()  # one writer at a time for the rule rows, the mode gate and their publishing
    app.state.grant_lock = asyncio.Lock()  # grant writes and the grant sweep
    app.state.pending_publish = set()  # companies whose last publish to the gateway failed

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return JSONResponse({"error": "invalid request"}, status_code=422)

    @app.exception_handler(UnicodeEncodeError)  # JSON allows lone surrogates, which cannot be hashed
    async def unencodable(request: Request, exc: UnicodeEncodeError):
        return JSONResponse({"error": "invalid request"}, status_code=422)

    @app.exception_handler(psycopg.DataError)  # text the database cannot hold, such as a NUL character
    async def unstorable(request: Request, exc: psycopg.DataError):
        return JSONResponse({"error": "invalid request"}, status_code=422)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        # An extra CSRF layer on writes, never authorisation. Scripts send no Origin.
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS") and origin is not None \
                and urlsplit(origin).netloc != request.headers.get("host"):
            # No tenant or actor is known here, so no company's audit log could ever show a row for it. It goes to the
            # service log instead. One line per address and minute: anyone can send this header.
            address = request.client.host if request.client else "-"
            if await request.app.state.redis.set(keys.admin_login("origin", address), 1, ex=60, nx=True):
                log.warning("auth.origin_refused path=%s", request.url.path[:100])
            response = JSONResponse({"error": "origin not allowed"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/health")
    def health():
        return {"ok": True}

    api = APIRouter(prefix="/admin/v1")
    api.include_router(auth_router)
    for name in ROUTERS:
        if _optional(name):
            api.include_router(importlib.import_module(f"admin.{name}").router)
    app.include_router(api)

    static = Path(config.env("DASHBOARD_DIR", "dashboard/dist"))
    if static.is_dir():
        app.mount("/", StaticFiles(directory=static, html=True))
    return app
