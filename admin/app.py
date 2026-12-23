"""Admin API /admin/v1 and dashboard static files. Handlers are TODO; shapes are in docs/contracts.md.

Run: uvicorn admin.app:create_app --factory
"""
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles

from common import config


def require_session():
    """TODO: admin/auth.py - cookie session; company and role come only from here; CSRF on writes.
    Fails closed until implemented."""
    raise HTTPException(501, "not implemented")


def todo():
    raise HTTPException(501, "not implemented")


api = APIRouter(prefix="/admin/v1")
api.add_api_route("/auth/login", todo, methods=["POST"])
for method, path in [
    ("POST", "/auth/logout"), ("GET", "/auth/me"), ("GET", "/summary"), ("GET", "/timeline"), ("GET", "/events"),
    ("GET", "/events/{event_id}"), ("POST", "/events/{event_id}/feedback"), ("POST", "/sessions/{ref}/revoke"),
    ("POST", "/sessions/{ref}/unblock"), ("POST", "/users/{ref}/unblock"), ("POST", "/specs"),
    ("GET", "/access-rules"), ("PATCH", "/access-rules/{rule_id}"), ("POST", "/access-rules/approve"),
    ("POST", "/ownership/import"), ("GET", "/learning"), ("POST", "/learning/train"), ("GET", "/settings"),
    ("PUT", "/settings/mode"), ("GET", "/audit"), ("GET", "/rate-limits/missing"),
]:
    api.add_api_route(path, todo, methods=[method], dependencies=[Depends(require_session)])


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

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

    app.include_router(api)
    static = Path(config.env("DASHBOARD_DIR", "dashboard/dist"))
    if static.is_dir():
        app.mount("/", StaticFiles(directory=static, html=True))
    return app
