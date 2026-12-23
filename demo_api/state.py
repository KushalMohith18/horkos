"""In-memory demo state and the identity dependencies. Every request identity comes from the verified JWT."""
import copy
import secrets
import threading

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer

from common import config, seed

bearer = HTTPBearer(auto_error=False)
REQUIRED_CLAIMS = ["iss", "aud", "iat", "exp", "sub", "company", "role", "sid", "jti"]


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


def owned(table: dict, obj_id: str, user: dict) -> dict:
    """Company and owner must both match the token. Anything else is 404, never 403."""
    row = table.get(obj_id)
    if row is None or row.get("company") != user["company"] or row.get("owner") != user["sub"]:
        raise HTTPException(404)
    return row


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
    return claims


def admin_user(user: dict = Depends(current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(403)
    return user
