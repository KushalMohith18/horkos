"""Shop and account endpoints (docs/contracts.md section 4).

Every object lookup requires the row's company and owner to match the verified token (else 404).
Record GET routes and order PATCH also accept a live gateway-signed grant on that record; nothing else does.
Totals are computed from server product prices only.
"""
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from common import seed
from demo_api.state import current_user, new_id, owned

PRICES = {p["id"]: p["price"] for p in seed.PRODUCTS}

public = APIRouter(tags=["shop"])
router = APIRouter(dependencies=[Depends(current_user)], tags=["shop"])


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# Responses
class Product(BaseModel):
    id: str
    name: str
    price: int


class ProductList(BaseModel):
    items: list[Product]


class Me(BaseModel):
    id: str
    email: str
    name: str
    role: str
    company: str
    address: str


class Card(BaseModel):
    id: str
    last4: str


class CardList(BaseModel):
    items: list[Card]


class Profile(BaseModel):
    id: str
    name: str
    address: str


class LineItem(BaseModel):
    product_id: str
    qty: int


class OrderSummary(BaseModel):
    id: str
    status: str
    total: int


class OrderList(BaseModel):
    items: list[OrderSummary]


class OrderOut(BaseModel):
    id: str
    owner: str
    status: str
    items: list[LineItem]
    total: int


class OrderExport(BaseModel):
    order: OrderOut
    invoice_id: str | None


class ShareSent(BaseModel):
    sent: bool


class CouponOut(BaseModel):
    order_id: str
    total: int
    discount: int


class Invoice(BaseModel):
    id: str
    order_id: str
    amount: int


class InvoiceList(BaseModel):
    items: list[Invoice]


class Account(BaseModel):
    id: str
    balance: int


class AccountList(BaseModel):
    items: list[Account]


# Requests
class NameUpdate(Strict):
    name: str = Field(min_length=1, max_length=100)


class AddressUpdate(Strict):
    address: str = Field(max_length=300)


class ProfileUpdate(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    address: str | None = Field(default=None, max_length=300)


class LineIn(Strict):
    product_id: str = Field(min_length=1, max_length=32)
    qty: int = Field(ge=1, le=100)


class OrderItems(Strict):
    items: list[LineIn] = Field(min_length=1, max_length=50)


class ShareIn(Strict):
    email: str = Field(min_length=3, max_length=254)


class CouponApply(Strict):
    order_id: str = Field(min_length=1, max_length=64)
    code: str = Field(min_length=1, max_length=32)


def _db(request: Request) -> dict:
    return request.app.state.db


def _own_user(request: Request, user_id: str, user: dict) -> dict:
    row = _db(request)["users"].get(user_id)
    if row is None or user_id != user["sub"] or row["company"] != user["company"]:
        raise HTTPException(404)
    return row


def _check_products(items: list[LineIn]) -> None:
    if any(i.product_id not in PRICES for i in items):
        raise HTTPException(400, "unknown product")


def _base(order: dict) -> int:
    return sum(PRICES[i["product_id"]] * i["qty"] for i in order["items"])


def _recalc(order: dict) -> None:
    base = _base(order)
    order["total"] = base - base * order.get("percent", 0) // 100


def _order_out(order: dict) -> OrderOut:
    return OrderOut(id=order["id"], owner=order["owner"], status=order["status"],
                    items=[LineItem(**i) for i in order["items"]], total=order["total"])


def _summary(order: dict) -> OrderSummary:
    return OrderSummary(id=order["id"], status=order["status"], total=order["total"])


def _line_rows(items: list[LineIn]) -> list[dict]:
    return [{"product_id": i.product_id, "qty": i.qty} for i in items]


# Public
@public.get("/products", response_model=ProductList)
def products():
    return {"items": seed.PRODUCTS}


@public.get("/products/{product_id}", response_model=Product)
def product(product_id: str):
    found = next((p for p in seed.PRODUCTS if p["id"] == product_id), None)
    if found is None:
        raise HTTPException(404)
    return found


# Account
@router.get("/me", response_model=Me)
def get_me(request: Request, user: dict = Depends(current_user)):
    row = _own_user(request, user["sub"], user)
    return {**row, "address": row.get("address", "")}


@router.patch("/me", response_model=Me)
def patch_me(body: NameUpdate, request: Request, user: dict = Depends(current_user)):
    row = _own_user(request, user["sub"], user)
    row["name"] = body.name
    return {**row, "address": row.get("address", "")}


@router.put("/me/address", response_model=Me)
def put_address(body: AddressUpdate, request: Request, user: dict = Depends(current_user)):
    row = _own_user(request, user["sub"], user)
    row["address"] = body.address
    return {**row, "address": body.address}


@router.get("/me/cards", response_model=CardList)
def list_cards(request: Request, user: dict = Depends(current_user)):
    cards = [c for c in _db(request)["cards"].values()
             if c["company"] == user["company"] and c["owner"] == user["sub"]]
    return {"items": [{"id": c["id"], "last4": c["last4"]} for c in cards]}


@router.get("/users/{user_id}/profile", response_model=Profile)
def get_profile(user_id: str, request: Request, user: dict = Depends(current_user)):
    row = _own_user(request, user_id, user)
    return {"id": row["id"], "name": row["name"], "address": row.get("address", "")}


@router.patch("/users/{user_id}/profile", response_model=Profile)
def patch_profile(user_id: str, body: ProfileUpdate, request: Request, user: dict = Depends(current_user)):
    row = _own_user(request, user_id, user)
    if body.name is not None:
        row["name"] = body.name
    if body.address is not None:
        row["address"] = body.address
    return {"id": row["id"], "name": row["name"], "address": row.get("address", "")}


# Orders
@router.get("/orders", response_model=OrderList)
def list_orders(request: Request, user: dict = Depends(current_user)):
    orders = [o for o in list(_db(request)["orders"].values())
              if o["company"] == user["company"] and o["owner"] == user["sub"]]
    return {"items": [_summary(o) for o in orders]}


@router.post("/orders", status_code=201, response_model=OrderSummary)
def create_order(body: OrderItems, request: Request, user: dict = Depends(current_user)):
    _check_products(body.items)
    order = {"id": new_id("ord"), "company": user["company"], "owner": user["sub"], "status": "created",
             "items": _line_rows(body.items), "percent": 0}
    _recalc(order)
    _db(request)["orders"][order["id"]] = order
    return {"id": order["id"], "status": order["status"], "total": order["total"]}


@router.get("/orders/{order_id}", response_model=OrderOut)
def get_order(order_id: str, request: Request, user: dict = Depends(current_user)):
    return _order_out(owned(_db(request)["orders"], order_id, user, "order"))


@router.patch("/orders/{order_id}", response_model=OrderOut)
def patch_order(order_id: str, body: OrderItems, request: Request, user: dict = Depends(current_user)):
    with request.app.state.lock:
        order = owned(_db(request)["orders"], order_id, user, "order")
        if order["status"] != "created":
            raise HTTPException(409, "order can no longer be changed")
        _check_products(body.items)
        order["items"] = _line_rows(body.items)
        _recalc(order)
        return _order_out(order)


@router.delete("/orders/{order_id}", status_code=204, response_class=Response)
def delete_order(order_id: str, request: Request, user: dict = Depends(current_user)):
    with request.app.state.lock:
        orders = _db(request)["orders"]
        order = owned(orders, order_id, user)
        if order["status"] == "confirmed":
            raise HTTPException(409, "confirmed order cannot be deleted")
        del orders[order_id]
        return Response(status_code=204)


@router.get("/orders/{order_id}/export", response_model=OrderExport)
def export_order(order_id: str, request: Request, user: dict = Depends(current_user)):
    db = _db(request)
    order = owned(db["orders"], order_id, user)
    invoice_id = next((i["id"] for i in list(db["invoices"].values())
                       if i["order_id"] == order_id and i["company"] == user["company"]
                       and i["owner"] == user["sub"]), None)
    return {"order": _order_out(order), "invoice_id": invoice_id}


@router.post("/orders/{order_id}/share", response_model=ShareSent)
def share_order(order_id: str, body: ShareIn, request: Request, user: dict = Depends(current_user)):
    owned(_db(request)["orders"], order_id, user)
    recipient = any(u["email"] == body.email and u["company"] == user["company"]
                    for u in _db(request)["users"].values())
    if not recipient:
        raise HTTPException(400, "recipient must be a user of the same company")
    # Sends a notice only. It grants no access to the order.
    return {"sent": True}


@router.post("/coupons/apply", response_model=CouponOut)
def apply_coupon(body: CouponApply, request: Request, user: dict = Depends(current_user)):
    with request.app.state.lock:
        db = _db(request)
        order = owned(db["orders"], body.order_id, user)
        if order["status"] != "created":
            raise HTTPException(409, "coupons apply only to created orders")
        code = body.code.upper()
        # Company coupons are stored as "{company}:{code}"; seed coupons are plain codes.
        percent = db["coupons"].get(f"{user['company']}:{code}", db["coupons"].get(code))
        if percent is None:
            raise HTTPException(400, "unknown coupon")
        # demo only: single use is enforced by the gateway, not here.
        order["percent"] = percent
        _recalc(order)
        return {"order_id": order["id"], "total": order["total"], "discount": _base(order) - order["total"]}


# Invoices and accounts
@router.get("/invoices", response_model=InvoiceList)
def list_invoices(request: Request, user: dict = Depends(current_user)):
    rows = [i for i in list(_db(request)["invoices"].values())
            if i["company"] == user["company"] and i["owner"] == user["sub"]]
    return {"items": [{"id": i["id"], "order_id": i["order_id"], "amount": i["amount"]} for i in rows]}


@router.get("/invoices/{invoice_id}", response_model=Invoice)
def get_invoice(invoice_id: str, request: Request, user: dict = Depends(current_user)):
    row = owned(_db(request)["invoices"], invoice_id, user, "invoice")
    return {"id": row["id"], "order_id": row["order_id"], "amount": row["amount"]}


@router.get("/accounts", response_model=AccountList)
def list_accounts(request: Request, user: dict = Depends(current_user)):
    rows = [a for a in _db(request)["accounts"].values()
            if a["company"] == user["company"] and a["owner"] == user["sub"]]
    return {"items": [{"id": a["id"], "balance": a["balance"]} for a in rows]}


@router.get("/accounts/{account_id}", response_model=Account)
def get_account(account_id: str, request: Request, user: dict = Depends(current_user)):
    row = owned(_db(request)["accounts"], account_id, user, "account")
    return {"id": row["id"], "balance": row["balance"]}
