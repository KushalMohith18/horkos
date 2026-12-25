"""Checkout, payment through the fake provider, the payment webhook and order confirmation."""
import ssl
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from common import config
from demo_api.state import current_user, new_id, owned

SIMULATE = Literal["wrong_amount", "wrong_order", "repeat", "bad_signature"]


def _payment_verify(transport):
    # Trusts only the local CA, so payment_fake's certificate must chain to it. Tests pass a transport and need no CA file.
    return True if transport is not None else ssl.create_default_context(cafile=config.ca_file())

public = APIRouter(tags=["payments"])
router = APIRouter(tags=["payments"], dependencies=[Depends(current_user)])


class CheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")


class CheckoutResponse(BaseModel):
    payment_id: str
    order_id: str
    amount: int


class PayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    simulate: SIMULATE | None = None


class PayResponse(BaseModel):
    payment_id: str
    webhook_statuses: list[int]


class WebhookRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=64)
    payment_id: str = Field(min_length=1, max_length=64)
    order_id: str = Field(min_length=1, max_length=64)
    amount: int = Field(ge=0)
    status: Literal["succeeded"]


class WebhookAck(BaseModel):
    ok: bool


class ConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payment_id: str = Field(min_length=1, max_length=64)


class ConfirmResponse(BaseModel):
    id: str
    status: Literal["confirmed"]
    invoice_id: str


@router.post("/checkout", status_code=201, response_model=CheckoutResponse)
def checkout(body: CheckoutRequest, request: Request, user: dict = Depends(current_user)):
    db = request.app.state.db
    with request.app.state.lock:
        order = owned(db["orders"], body.order_id, user)
        if order["status"] != "created":
            raise HTTPException(409, "order is not open for checkout")
        payment_id = new_id("pay")
        db["payments"][payment_id] = {"id": payment_id, "company": user["company"], "owner": user["sub"],
                                      "order_id": order["id"], "amount": order["total"], "state": "created"}
    return {"payment_id": payment_id, "order_id": order["id"], "amount": order["total"]}


@router.post("/payments/{payment_id}/pay", response_model=PayResponse)
async def pay(payment_id: str, body: PayRequest, request: Request, user: dict = Depends(current_user)):
    payment = owned(request.app.state.db["payments"], payment_id, user)
    if payment["state"] != "created":
        raise HTTPException(409, "payment is not open")
    charge = {"payment_id": payment_id, "order_id": payment["order_id"], "amount": payment["amount"]}
    if body.simulate:
        charge["simulate"] = body.simulate
    api_key = config.secret("payment_api_key").decode()
    try:
        async with httpx.AsyncClient(base_url=config.env("PAYMENT_URL", "https://payment_fake:8000"), timeout=10,
                                     transport=request.app.state.payment_transport,
                                     verify=_payment_verify(request.app.state.payment_transport)) as client:
            resp = await client.post("/charges", json=charge, headers={"X-Api-Key": api_key})
        statuses = [int(s) for s in resp.json()["webhook_statuses"]] if resp.status_code == 200 else None
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        statuses = None
    if statuses is None:
        raise HTTPException(503, "payment provider unavailable")
    return {"payment_id": payment_id, "webhook_statuses": statuses}


@public.post("/webhooks/payment", response_model=WebhookAck)
def payment_webhook(body: WebhookRequest, request: Request):
    # Signature and replay checks run in the gateway; this only records a matching payment.
    db = request.app.state.db
    with request.app.state.lock:
        payment = db["payments"].get(body.payment_id)
        if payment is None:
            raise HTTPException(404)
        if body.order_id != payment["order_id"] or body.amount != payment["amount"]:
            raise HTTPException(409, "payment does not match")
        if payment["state"] == "created":
            payment["state"] = "paid"
    return {"ok": True}


@router.post("/orders/{order_id}/confirm", response_model=ConfirmResponse)
def confirm_order(order_id: str, body: ConfirmRequest, request: Request, user: dict = Depends(current_user)):
    db = request.app.state.db
    with request.app.state.lock:
        order = owned(db["orders"], order_id, user)
        payment = owned(db["payments"], body.payment_id, user)
        if payment["order_id"] != order["id"]:
            raise HTTPException(409, "payment is for another order")
        if order["status"] != "created":
            raise HTTPException(409, "order is not open")
        # The order may have been edited after checkout: never invoice more (or less) than the payment covers.
        if payment["amount"] != order["total"]:
            raise HTTPException(409, "order total changed, check out again")
        # Payment state is deliberately not checked here. demo only: enforced by the gateway
        order["status"] = "confirmed"
        payment["state"] = "used"
        invoice_id = new_id("inv")
        db["invoices"][invoice_id] = {"id": invoice_id, "company": order["company"], "owner": order["owner"],
                                      "order_id": order["id"], "amount": order["total"]}
    return {"id": order["id"], "status": "confirmed", "invoice_id": invoice_id}
