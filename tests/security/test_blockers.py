"""Release blockers: cross-company access on every object type, double payment use, forged tokens, Redis down,
and the check behind the live "backend is not published" test.

The gateway is put in front of a recording upstream that answers 200 to everything, so a refusal here is the
gateway's own and not the backend's.
"""
import json
import subprocess
import time

import httpx
import jwt
import pytest
import redis.asyncio as aioredis

from common import keys, signing
from common.init_secrets import _keypair
from common.rules import ObjectRef, Rule
from gateway.app import create_app as gateway_app
from tests.security import test_live


def rule(method: str, path: str, object_type: str | None = None, **extra) -> Rule:
    refs = []
    if object_type:
        name = path.split("{", 1)[1].split("}", 1)[0]
        refs = [ObjectRef(type=object_type, location="path", name=name)]
    return Rule(operation=f"{method} {path}", method=method, path=path,
                **{"roles": ["customer", "admin"], "object_refs": refs, "admin_any_object": True,
                   "approved": True, **extra})


ITEMS = {"items": [{"product_id": "p-1", "qty": 1}]}
# Every object below belongs to globex c1 (contracts section 3; the payment is seeded here).
CROSS = [
    (rule("GET", "/orders/{order_id}", "order"), "/orders/ord-1005", None),
    (rule("PATCH", "/orders/{order_id}", "order"), "/orders/ord-1005", ITEMS),
    (rule("DELETE", "/orders/{order_id}", "order"), "/orders/ord-1005", None),
    (rule("GET", "/orders/{order_id}/export", "order"), "/orders/ord-1005/export", None),
    (rule("POST", "/orders/{order_id}/share", "order"), "/orders/ord-1005/share", {"email": "c1@acme.test"}),
    (rule("POST", "/orders/{order_id}/confirm", "order", flow="confirm"), "/orders/ord-1005/confirm",
     {"payment_id": "pay-seed1"}),
    (rule("GET", "/invoices/{invoice_id}", "invoice"), "/invoices/inv-2005", None),
    (rule("GET", "/accounts/{account_id}", "account"), "/accounts/acc-3003", None),
    (rule("GET", "/users/{user_id}/profile", "user"), "/users/u-globex-c1/profile", None),
    (rule("PATCH", "/users/{user_id}/profile", "user"), "/users/u-globex-c1/profile", {"name": "x"}),
    (rule("POST", "/payments/{payment_id}/pay", "payment"), "/payments/pay-seed1/pay", {}),
]


async def seed_payment(redis, state: str) -> None:
    await redis.hset(keys.owner("payment", "pay-seed1"), mapping={"company": "globex", "owner": "u-globex-c1"})
    await redis.set(keys.payment_company("pay-seed1"), "globex")
    await redis.hset(keys.payment("globex", "pay-seed1"),
                     mapping={"state": state, "order_id": "ord-1005", "amount": "500", "user": "u-globex-c1"})


def bearer(value: str) -> dict:
    return {"Authorization": f"Bearer {value}"}


@pytest.mark.parametrize("attacker", [("u-acme-c1", "customer"), ("u-acme-a1", "admin")], ids=["customer", "admin"])
@pytest.mark.parametrize("row,path,body", CROSS, ids=[c[0].operation for c in CROSS])
async def test_other_company_object_is_refused_and_owner_is_served(upstream_log, publish, redis, token,
                                                                   seed_ownership, attacker, row, path, body):
    client, seen = upstream_log
    for company in ("acme", "globex"):
        await publish([row], company=company, mode="block")
    await seed_payment(redis, "paid")

    refused = await client.request(row.method, path, json=body,
                                   headers=bearer(token(user=attacker[0], role=attacker[1])))
    assert refused.status_code == 403 and seen == [], refused.status_code

    own = await client.request(row.method, path, json=body,
                               headers=bearer(token(user="u-globex-c1", company="globex")))
    assert own.status_code == 200 and len(seen) == 1, own.status_code


async def test_card_list_holds_only_the_callers_cards(client, publish, token, seed_ownership):
    await publish([rule("GET", "/me/cards")], company="acme", mode="block")
    response = await client.get("/me/cards", headers=bearer(token(user="u-acme-c1")))
    assert response.status_code == 200
    assert [c["id"] for c in response.json()["items"]] == ["card-4001"]


# --- double payment use ----------------------------------------------------------------------------------------

async def test_confirm_replay_uses_a_payment_once(upstream_log, publish, redis, token, seed_ownership):
    client, seen = upstream_log
    row, path, body = next(c for c in CROSS if c[0].flow == "confirm")
    await publish([row], company="globex", mode="block")
    await seed_payment(redis, "paid")
    headers = bearer(token(user="u-globex-c1", company="globex"))
    first = await client.post(path, json=body, headers=headers)
    second = await client.post(path, json=body, headers=headers)
    assert (first.status_code, second.status_code, len(seen)) == (200, 403, 1)


WEBHOOK = rule("POST", "/webhooks/payment", public=True, roles=[], flow="payment_webhook", sensitivity="sensitive")


@pytest.fixture
def webhook(upstream_log, publish, redis, monkeypatch, tmp_path, hmac_key):
    client, seen = upstream_log
    (tmp_path / "webhook_hmac").write_bytes(hmac_key)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))

    async def send(secret: bytes = hmac_key):
        await publish([WEBHOOK], company="globex", mode="block")
        ts = str(int(time.time()))
        raw = json.dumps({"event_id": "evt-1", "payment_id": "pay-seed1", "order_id": "ord-1005",
                          "amount": 500, "status": "succeeded"}).encode()
        return await client.post("/webhooks/payment", content=raw, headers={
            "Content-Type": "application/json", signing.PAY_TS_HEADER: ts,
            signing.PAY_SIG_HEADER: signing.webhook_signature(secret, ts, raw)})
    return send, seen


async def test_webhook_with_a_bad_signature_is_refused(webhook, redis):
    send, seen = webhook
    await seed_payment(redis, "created")
    response = await send(secret=b"not-the-webhook-key")
    assert response.status_code == 401 and seen == []
    assert await redis.hget(keys.payment("globex", "pay-seed1"), "state") == "created"


async def test_webhook_replay_is_refused(webhook, redis):
    send, seen = webhook
    await seed_payment(redis, "created")
    first, second = await send(), await send()
    assert (first.status_code, second.status_code, len(seen)) == (200, 403, 1)
    assert await redis.hget(keys.payment("globex", "pay-seed1"), "state") == "paid"


# --- forged tokens ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["other-key", "expired", "alg-none"])
async def test_forged_or_expired_token_is_401(upstream_log, publish, token, kind):
    client, seen = upstream_log
    await publish([CROSS[0][0]], company="acme", mode="alert")
    if kind == "other-key":
        value = token(key=_keypair()[0])
    elif kind == "expired":
        value = token(exp=int(time.time()) - 60)
    else:
        claims = jwt.decode(token(), options={"verify_signature": False})
        value = jwt.encode(claims, None, algorithm="none")
    response = await client.get("/orders/ord-1001", headers=bearer(value))
    assert response.status_code == 401 and seen == []


# --- Redis down ------------------------------------------------------------------------------------------------

class BrokenRedis:
    """Every call fails the way a dropped connection does."""

    def __getattr__(self, name):
        async def down(*args, **kwargs):
            raise ConnectionError("redis down")
        return down


@pytest.mark.parametrize("store", ["broken-client", "nothing-listening"])
async def test_redis_down_gives_503_for_reads_and_sensitive_writes(store, keypair, token, hmac_key, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    # Built like the gateway's own client, against a port with no server.
    down = BrokenRedis() if store == "broken-client" else aioredis.Redis.from_url(
        "redis://127.0.0.1:1/0", decode_responses=True, socket_timeout=0.5, socket_connect_timeout=0.5)
    seen = []
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)),
                                 base_url="http://demo_api")
    app = gateway_app(redis=down, upstream=upstream, public_key=keypair[1], hmac_key=hmac_key)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        for method, path, body, role in [
                ("GET", "/orders", None, "customer"), ("GET", "/orders/ord-1001", None, "customer"),
                ("GET", "/accounts/acc-3001", None, "customer"),
                ("POST", "/auth/login", {"email": "c1@acme.test", "password": "x"}, "customer"),
                ("POST", "/auth/otp", {"challenge_id": "abc123", "code": "000000"}, "customer"),
                ("POST", "/checkout", {"order_id": "ord-1001"}, "customer"),
                ("POST", "/payments/pay-1/pay", {}, "customer"),
                ("POST", "/orders/ord-1001/confirm", {"payment_id": "pay-1"}, "customer"),
                ("POST", "/coupons/apply", {"order_id": "ord-1001", "code": "FEST20"}, "customer"),
                ("PATCH", "/admin/users/u-acme-c2/role", {"role": "admin"}, "admin")]:
            response = await c.request(method, path, json=body, headers=bearer(token(role=role)))
            assert response.status_code == 503, path
    assert seen == []


# --- backend not published -------------------------------------------------------------------------------------

@pytest.mark.parametrize("listed,expected", [("", ""), ("8000/tcp -> 0.0.0.0:9999\n", "8000/tcp -> 0.0.0.0:9999")])
def test_published_ports_reports_any_host_port(monkeypatch, listed, expected):
    def fake(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "abc123\n" if "ps" in command else listed, "")

    monkeypatch.setattr(test_live.subprocess, "run", fake)
    assert test_live.published_ports("demo_api") == expected


# --- sharing: a share notice grants no access -------------------------------------------------------------------

async def test_share_notice_does_not_let_a_same_company_user_read(upstream_log, publish, token, seed_ownership):
    client, seen = upstream_log
    await publish([rule("GET", "/orders/{order_id}", "order"), rule("POST", "/orders/{order_id}/share", "order")],
                  company="acme", mode="block")
    owner = bearer(token(user="u-acme-c1", company="acme"))
    recipient = bearer(token(user="u-acme-c2", company="acme"))
    shared = await client.post("/orders/ord-1001/share", json={"email": "c2@acme.test"}, headers=owner)
    assert shared.status_code == 200 and len(seen) == 1
    read = await client.get("/orders/ord-1001", headers=recipient)
    assert read.status_code == 403 and len(seen) == 1, read.status_code


async def test_forged_grant_header_opens_nothing_even_when_the_gateway_only_alerts(client, publish, token,
                                                                                   seed_ownership):
    # Alert mode forwards the request, so only the dropped header keeps the backend from honouring the "grant".
    await publish([rule("GET", "/orders/{order_id}", "order")], company="acme", mode="alert")
    forged = json.dumps({"grant_id": "g-1", "company": "acme", "user": "u-acme-c2", "type": "order", "id": "ord-1001",
                         "method": "GET", "level": "read", "expires_at": time.time() + 600})
    response = await client.get("/orders/ord-1001", headers={**bearer(token(user="u-acme-c2")),
                                                             signing.GRANT_HEADER: forged})
    assert response.status_code == 404, response.status_code
    owner = await client.get("/orders/ord-1001", headers=bearer(token(user="u-acme-c1")))
    assert owner.status_code == 200, owner.status_code
