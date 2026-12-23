"""Fake payment provider, internal network only. Each charge sends a signed webhook back through the gateway."""
import hmac
import json
import time
import uuid
from typing import Literal

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from common import config, signing

BAD_SIGNATURE = "0" * 64


class ChargeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payment_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    order_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    amount: int = Field(ge=0)
    simulate: Literal["wrong_amount", "wrong_order", "repeat", "bad_signature"] | None = None


class ChargeResponse(BaseModel):
    webhook_statuses: list[int]


def create_app(webhook_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/charges", response_model=ChargeResponse)
    async def charge(body: ChargeRequest, x_api_key: str | None = Header(default=None)):
        if x_api_key is None or not hmac.compare_digest(x_api_key.encode(), config.secret("payment_api_key")):
            raise HTTPException(401)
        amount, order_id = body.amount, body.order_id
        if body.simulate == "wrong_amount":
            amount += 1
        elif body.simulate == "wrong_order":
            order_id = "ord-000000"
        deliveries = 2 if body.simulate == "repeat" else 1
        event = {"event_id": uuid.uuid4().hex, "payment_id": body.payment_id, "order_id": order_id,
                 "amount": amount, "status": "succeeded"}
        raw = json.dumps(event, separators=(",", ":")).encode()
        secret = config.secret("webhook_hmac")
        statuses = []
        async with httpx.AsyncClient(timeout=10, transport=webhook_transport) as client:
            for _ in range(deliveries):
                ts = str(int(time.time()))
                sig = BAD_SIGNATURE if body.simulate == "bad_signature" else signing.webhook_signature(secret, ts, raw)
                headers = {"Content-Type": "application/json", signing.PAY_TS_HEADER: ts, signing.PAY_SIG_HEADER: sig}
                try:
                    resp = await client.post(config.env("WEBHOOK_URL", "http://gateway:8000/webhooks/payment"),
                                             content=raw, headers=headers)
                    statuses.append(resp.status_code)
                except httpx.HTTPError:
                    statuses.append(503)
        return {"webhook_statuses": statuses}

    return app
