"""Admin API /admin/v1 and dashboard static files. Shapes are in docs/contracts.md section 11.

Run: uvicorn admin.app:create_app --factory
"""
import asyncio
import importlib
import importlib.util
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

import redis.asyncio as aioredis
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from admin import auth
from admin.routes_auth import router as auth_router
from admin.store import Store
from common import config

# Each optional router is mounted only when its module exists, so the service runs while parts are missing.
ROUTERS = ["routes_timeline", "routes_rules", "routes_settings", "routes_learning", "routes_reports"]


def _optional(name: str) -> bool:
    return importlib.util.find_spec(f"admin.{name}") is not None


def create_app(redis=None, db_path=None, users=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        tasks = []
        if _optional("event_writer"):
            writer = importlib.import_module("admin.event_writer")
            tasks.append(asyncio.create_task(writer.run(app.state.redis, app.state.store)))
        if _optional("routes_rules"):
            rules = importlib.import_module("admin.routes_rules")
            await rules.on_startup(app)
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.redis = redis if redis is not None else aioredis.from_url(config.redis_url(), decode_responses=True)
    app.state.store = Store(db_path or config.env("HORKOS_DB", "/data/horkos.db"))
    app.state.users = auth.load_users(users)
    app.state.boot = secrets.token_hex(16)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return JSONResponse({"error": "invalid request"}, status_code=422)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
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
            module = importlib.import_module(f"admin.{name}")
            # A module has either `router` or `make_router(require_user, require_admin)`.
            api.include_router(module.router if hasattr(module, "router")
                               else module.make_router(auth.require_user, auth.require_admin))
    app.include_router(api)

    static = Path(config.env("DASHBOARD_DIR", "dashboard/dist"))
    if static.is_dir():
        app.mount("/", StaticFiles(directory=static, html=True))
    return app
