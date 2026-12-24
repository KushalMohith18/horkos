"""In-memory demo state and the identity dependencies. Every request identity comes from the verified JWT."""
import copy
import json
import math
import secrets
import threading
import time

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer

from common import config, seed, signing

bearer = HTTPBearer(auto_error=False)
REQUIRED_CLAIMS = ["iss", "aud", "iat", "exp", "sub", "company", "role", "sid", "jti"]
# Same map as the gateway. A grant never covers DELETE, export or share.
GRANT_METHODS = {"read": {"GET"}, "update": {"GET", "PUT", "PATCH"}}


def new_id(prefix: str) -> str:
    """Unguessable, never sequential: ownership records must survive restarts without ID guessing."""
    return f"{prefix}-{secrets.token_hex(6)}"


def new_state() -> dict:
    users = {}
    for row in seed.USERS:
        users[row["id"]] = {**copy.deepcopy(row), "address": ""}
    return {
        "orders": {r["id"]: copy.deepcopy(r) for r in seed.ORDERS},
        "invoices": {r["id"]: copy.deepcopy(r) for r in seed.INVOICES},
        "accounts": {r["id"]: copy.deepcopy(r) for r in seed.ACCOUNTS},
        "cards": {r["id"]: copy.deepcopy(r) for r in seed.CARDS},
        "users": users,
        "payments": {},
        "coupons": dict(seed.COUPONS),
        "challenges": {},
    }


def create_state(app) -> None:
    app.state.db = new_state()
    app.state.lock = threading.Lock()


def _grant_for(request: Request, claims: dict) -> dict | None:
    """The gateway-signed grant statement. The middleware has checked its MAC; keep it only if it names this caller and this request."""
    raw = request.headers.get(signing.GRANT_HEADER)
    if not raw:
        return None
    try:
        grant = json.loads(raw)
    except ValueError:
        return None
    if (not isinstance(grant, dict) or grant.get("company") != claims["company"] or grant.get("user") != claims["sub"]
            or grant.get("method") != request.method or request.method not in GRANT_METHODS.get(grant.get("level"), ())):
        return None
    return grant


def _grant_covers(grant: dict | None, kind: str | None, obj_id: str) -> bool:
    if not grant or kind is None or grant.get("type") != kind or grant.get("id") != obj_id:
        return False
    try:
        return time.time() < float(grant.get("expires_at")) < math.inf   # nan and inf are refused
    except (TypeError, ValueError):
        return False


def owned(table: dict, obj_id: str, user: dict, kind: str | None = None) -> dict:
    """Company must match the token. Then the owner, or a live grant on this record (kind and id). Else 404, never 403."""
    row = table.get(obj_id)
    if row is None or row.get("company") != user["company"]:
        raise HTTPException(404)
    if row.get("owner") == user["sub"] or _grant_covers(user.get("grant"), kind, obj_id):
        return row
    raise HTTPException(404)


def current_user(request: Request, credentials=Depends(bearer)) -> dict:
    if credentials is None:
        raise HTTPException(401)
    try:
        claims = jwt.decode(credentials.credentials, request.app.state.public_key, algorithms=[config.JWT_ALG],
                            audience=config.AUDIENCE, issuer=config.ISSUER,
                            options={"require": REQUIRED_CLAIMS})
    except jwt.PyJWTError:
        raise HTTPException(401)
    if claims.get("role") not in ("customer", "admin"):
        raise HTTPException(401)
    claims["grant"] = _grant_for(request, claims)
    return claims


def admin_user(user: dict = Depends(current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(403)
    return user
