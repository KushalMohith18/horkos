"""Demo shop and bank API. Handlers are TODO (501) except health and products.

The backend trusts only requests signed by the gateway, and still verifies the token itself and
scopes every query by the token's company and user (except the labelled /test/flawed routes).
Run: uvicorn demo_api.app:create_app --factory
"""
import jwt
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer

from common import config, seed, signing

bearer = HTTPBearer(auto_error=False)


def current_user(request: Request, credentials=Depends(bearer)) -> dict:
    if credentials is None:
        raise HTTPException(401)
    try:
        return jwt.decode(credentials.credentials, request.app.state.public_key, algorithms=[config.JWT_ALG],
                          audience=config.AUDIENCE, issuer=config.ISSUER)
    except jwt.PyJWTError:
        raise HTTPException(401)


def admin_user(user: dict = Depends(current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(403)
    return user


def todo():
    raise HTTPException(501, "not implemented")


public = APIRouter()
testing = APIRouter(prefix="/test", tags=["TEST ONLY"])
private = APIRouter(dependencies=[Depends(current_user)])
admin = APIRouter(prefix="/admin", dependencies=[Depends(admin_user)])
flawed = APIRouter(prefix="/test/flawed", dependencies=[Depends(current_user)],
                   tags=["TEST ONLY - deliberately flawed, never use outside this demo"])


@public.get("/products")
def products():
    return {"items": seed.PRODUCTS}


@public.get("/products/{product_id}")
def product(product_id: str):
    found = next((p for p in seed.PRODUCTS if p["id"] == product_id), None)
    if not found:
        raise HTTPException(404)
    return found


for router, method, path in [
    (public, "POST", "/auth/login"), (public, "POST", "/auth/otp"), (public, "POST", "/auth/otp/resend"),
    (public, "POST", "/webhooks/payment"), (testing, "GET", "/otp/{challenge_id}"),
    (private, "GET", "/me"), (private, "PATCH", "/me"), (private, "PUT", "/me/address"), (private, "GET", "/me/cards"),
    (private, "GET", "/users/{user_id}/profile"), (private, "PATCH", "/users/{user_id}/profile"),
    (private, "GET", "/orders"), (private, "POST", "/orders"), (private, "GET", "/orders/{order_id}"),
    (private, "PATCH", "/orders/{order_id}"), (private, "DELETE", "/orders/{order_id}"),
    (private, "GET", "/orders/{order_id}/export"), (private, "POST", "/orders/{order_id}/share"),
    (private, "POST", "/coupons/apply"), (private, "POST", "/checkout"),
    (private, "POST", "/payments/{payment_id}/pay"), (private, "POST", "/orders/{order_id}/confirm"),
    (private, "GET", "/invoices"), (private, "GET", "/invoices/{invoice_id}"),
    (private, "GET", "/accounts"), (private, "GET", "/accounts/{account_id}"),
    (admin, "GET", "/orders"), (admin, "POST", "/orders/{order_id}/refund"), (admin, "GET", "/users"),
    (admin, "PATCH", "/users/{user_id}/role"), (admin, "POST", "/coupons"),
    (flawed, "GET", "/orders/{order_id}"), (flawed, "PATCH", "/orders/{order_id}"),
    (flawed, "DELETE", "/orders/{order_id}"), (flawed, "GET", "/admin/users"),
]:
    router.add_api_route(path, todo, methods=[method], name=f"{method} {router.prefix}{path}")


def create_app(public_key: bytes | None = None, hmac_key: bytes | None = None) -> FastAPI:
    app = FastAPI(title="Horkos demo API", version="1.0")
    app.state.public_key = public_key or config.secret("jwt_public.pem")
    hmac_key = hmac_key or config.secret("gateway_hmac")

    @app.middleware("http")
    async def gateway_only(request: Request, call_next):
        if request.url.path != "/health":
            h = request.headers
            path = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1").split("?")[0]
            if not signing.verify_gateway(hmac_key, h.get(signing.SIG_HEADER, ""), h.get(signing.TS_HEADER, ""),
                                          request.method, path, request.scope["query_string"].decode("latin-1"),
                                          h.get("authorization", ""), await request.body()):
                return JSONResponse({"error": "gateway signature required"}, status_code=401)
        return await call_next(request)

    @app.get("/health", include_in_schema=False)
    def health():
        return {"ok": True}

    # Test-only routes exist only when explicitly enabled (the demo compose file enables them).
    test_on = config.env("DEMO_TEST_ENDPOINTS", "0") == "1"
    for router in (public, private, admin, *([flawed, testing] if test_on else [])):
        app.include_router(router)
    return app
