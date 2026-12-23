"""Admin endpoints (own company only) and the deliberately flawed test routes (docs/contracts.md section 4)."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from demo_api.routes_shop import (OrderItems, OrderOut, OrderSummary, _check_products, _line_rows, _order_out,
                                  _recalc)
from demo_api.state import admin_user, current_user

router = APIRouter(prefix="/admin", dependencies=[Depends(admin_user)], tags=["admin"])
flawed = APIRouter(prefix="/test/flawed", dependencies=[Depends(current_user)],
                   tags=["TEST ONLY - deliberately flawed, never use outside this demo"])


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OrderList(BaseModel):
    items: list[OrderSummary]


class User(BaseModel):
    id: str
    name: str
    role: str
    company: str


class UserList(BaseModel):
    items: list[User]


class RoleIn(Strict):
    role: Literal["customer", "admin"]


class CouponIn(Strict):
    code: str = Field(pattern=r"^[A-Za-z0-9_-]{1,32}$")
    percent: int = Field(ge=1, le=100)


class Coupon(BaseModel):
    code: str
    percent: int


def _db(request: Request) -> dict:
    return request.app.state.db


def _in_company(table: dict, key: str, user: dict) -> dict:
    row = table.get(key)
    if row is None or row["company"] != user["company"]:
        raise HTTPException(404)
    return row


def _user_out(row: dict) -> User:
    return User(id=row["id"], name=row["name"], role=row["role"], company=row["company"])


@router.get("/orders", response_model=OrderList)
def admin_orders(request: Request, user: dict = Depends(admin_user)):
    orders = [o for o in list(_db(request)["orders"].values()) if o["company"] == user["company"]]
    return {"items": [{"id": o["id"], "status": o["status"], "total": o["total"]} for o in orders]}


@router.post("/orders/{order_id}/refund", response_model=OrderSummary)
def refund_order(order_id: str, request: Request, user: dict = Depends(admin_user)):
    with request.app.state.lock:
        order = _in_company(_db(request)["orders"], order_id, user)
        if order["status"] != "confirmed":
            raise HTTPException(409, "only confirmed orders can be refunded")
        order["status"] = "refunded"
        return {"id": order["id"], "status": order["status"], "total": order["total"]}


@router.get("/users", response_model=UserList)
def admin_users(request: Request, user: dict = Depends(admin_user)):
    rows = [u for u in _db(request)["users"].values() if u["company"] == user["company"]]
    return {"items": [_user_out(u) for u in rows]}


@router.patch("/users/{user_id}/role", response_model=User)
def set_role(user_id: str, body: RoleIn, request: Request, user: dict = Depends(admin_user)):
    row = _in_company(_db(request)["users"], user_id, user)
    row["role"] = body.role
    return _user_out(row)


@router.post("/coupons", status_code=201, response_model=Coupon)
def create_coupon(body: CouponIn, request: Request, user: dict = Depends(admin_user)):
    code = body.code.upper()
    # Stored under the company prefix so one company's coupons never apply to another.
    _db(request)["coupons"][f"{user['company']}:{code}"] = body.percent
    return {"code": code, "percent": body.percent}


# TEST ONLY. No owner, company or role check on purpose: only the gateway may stop abuse here.
@flawed.get("/orders/{order_id}", response_model=OrderOut)
def flawed_get_order(order_id: str, request: Request):
    order = _db(request)["orders"].get(order_id)
    if order is None:
        raise HTTPException(404)
    return _order_out(order)


@flawed.patch("/orders/{order_id}", response_model=OrderOut)
def flawed_patch_order(order_id: str, body: OrderItems, request: Request):
    with request.app.state.lock:
        order = _db(request)["orders"].get(order_id)
        if order is None:
            raise HTTPException(404)
        _check_products(body.items)
        order["items"] = _line_rows(body.items)
        _recalc(order)
        return _order_out(order)


@flawed.delete("/orders/{order_id}", status_code=204, response_class=Response)
def flawed_delete_order(order_id: str, request: Request):
    _db(request)["orders"].pop(order_id, None)
    return Response(status_code=204)


@flawed.get("/admin/users", response_model=UserList)
def flawed_admin_users(request: Request):
    return {"items": [_user_out(u) for u in _db(request)["users"].values()]}
