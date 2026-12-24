"""Demo shop and bank API.

The backend trusts only requests signed by the gateway, and still verifies the token itself and
scopes every query by the token's company and user (except the labelled /test/flawed routes).
Run: uvicorn demo_api.app:create_app --factory
"""
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from common import config, signing
from demo_api import routes_admin, routes_auth, routes_payment, routes_shop
from demo_api.state import create_state


def create_app(public_key: bytes | None = None, hmac_key: bytes | None = None,
               private_key: bytes | None = None, payment_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    app = FastAPI(title="Horkos demo API", version="1.0")
    app.state.public_key = public_key or config.secret("jwt_public.pem")
    app.state.private_key = private_key  # None: read the secret file when a token is issued
    app.state.payment_transport = payment_transport  # None: real network to PAYMENT_URL
    hmac_key = hmac_key or config.secret("gateway_hmac")
    create_state(app)

    @app.middleware("http")
    async def gateway_only(request: Request, call_next):
        if request.url.path != "/health":
            h = request.headers
            path = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1").split("?")[0]
            if not signing.verify_gateway(hmac_key, h.get(signing.SIG_HEADER, ""), h.get(signing.TS_HEADER, ""),
                                          request.method, path, request.scope["query_string"].decode("latin-1"),
                                          h.get("authorization", ""), await request.body(),
                                          h.get(signing.GRANT_HEADER, "")):
                return JSONResponse({"error": "gateway signature required"}, status_code=401)
        return await call_next(request)

    @app.get("/health", include_in_schema=False)
    def health():
        return {"ok": True}

    app.include_router(routes_shop.public)
    app.include_router(routes_auth.router)
    app.include_router(routes_payment.public)
    app.include_router(routes_payment.router)
    app.include_router(routes_shop.router)
    app.include_router(routes_admin.router)
    # Test-only routes exist only when explicitly enabled (the demo compose file enables them).
    if config.env("DEMO_TEST_ENDPOINTS", "0") == "1":
        app.include_router(routes_auth.testing)
        app.include_router(routes_admin.flawed)
    return app
