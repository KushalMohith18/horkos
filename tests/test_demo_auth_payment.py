"""Login/OTP, checkout, pay, webhook and confirm in process. Secrets come from a temporary directory."""
import base64
import hashlib
import hmac
import json
import shutil
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest

from common import config, init_secrets, signing
from common.init_secrets import _keypair
from demo_api.app import create_app as demo_create
from payment_fake.app import create_app as payment_create

GATEWAY_HMAC = b"test-gateway-hmac-not-a-secret"


class SignedForward(httpx.AsyncBaseTransport):
    """Stands in for the gateway on the webhook hop: signs the request and calls the demo API."""

    def __init__(self):
        self.backend = None
        self.deliveries = []  # (headers, raw body) as the gateway received them

    async def handle_async_request(self, request):
        raw = await request.aread()
        self.deliveries.append((request.headers, raw))
        ts = str(int(time.time()))
        request.headers[signing.TS_HEADER] = ts
        request.headers[signing.SIG_HEADER] = signing.gateway_signature(
            GATEWAY_HMAC, ts, request.method, request.url.path, "", "", raw)
        return await self.backend.handle_async_request(request)


@pytest.fixture
def world(tmp_path, monkeypatch):
    base = tmp_path / "secrets"
    init_secrets.main(base)
    merged = tmp_path / "merged"  # one directory holds every secret the in-process services read
    merged.mkdir()
    for part in ("demo_api", "payment_fake", "gateway", "client"):
        for f in (base / part).iterdir():
            shutil.copy(f, merged / f.name)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(merged))
    monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")
    fwd = SignedForward()
    pay_app = payment_create(webhook_transport=fwd)
    demo = demo_create(public_key=(merged / "jwt_public.pem").read_bytes(), hmac_key=GATEWAY_HMAC,
                       payment_transport=httpx.ASGITransport(app=pay_app))
    fwd.backend = httpx.ASGITransport(app=demo)
    return SimpleNamespace(demo=demo, pay=pay_app, fwd=fwd, merged=merged, pub=(merged / "jwt_public.pem").read_bytes(),
                           users=json.loads((merged / "demo_users.json").read_text()),
                           test_key=(merged / "test_key").read_bytes().decode(),
                           webhook_key=(merged / "webhook_hmac").read_bytes(),
                           api_key=(merged / "payment_api_key").read_bytes().decode())


class Api:
    def __init__(self, world, client):
        self.world, self.client = world, client

    async def call(self, method, path, *, token=None, body=None, headers=None, signed=True):
        raw = json.dumps(body).encode() if body is not None else b""
        auth = f"Bearer {token}" if token else ""
        h = {"Content-Type": "application/json", **(headers or {})}
        if auth:
            h["Authorization"] = auth
        if signed:
            ts = str(int(time.time()))
            h[signing.TS_HEADER] = ts
            h[signing.SIG_HEADER] = signing.gateway_signature(GATEWAY_HMAC, ts, method, path, "", auth, raw)
        return await self.client.request(method, path, content=raw, headers=h)


@pytest.fixture
async def api(world):
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=world.demo), base_url="http://demo_api")
    yield Api(world, client)
    await client.aclose()


async def start_login(api, email="c1@acme.test"):
    r = await api.call("POST", "/auth/login", body={"email": email, "password": api.world.users[email]})
    assert r.status_code == 200
    return r.json()["challenge_id"]


async def otp_code_for(api, challenge_id):
    r = await api.call("GET", f"/test/otp/{challenge_id}", headers={"X-Test-Key": api.world.test_key})
    assert r.status_code == 200
    return r.json()["code"]


async def login_token(api, email="c1@acme.test"):
    cid = await start_login(api, email)
    code = await otp_code_for(api, cid)
    r = await api.call("POST", "/auth/otp", body={"challenge_id": cid, "code": code})
    assert r.status_code == 200
    return r.json()["access_token"]


async def test_login_otp_issues_rs256_token_with_required_claims(api, world):
    token = await login_token(api)
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "RS256"
    claims = jwt.decode(token, world.pub, algorithms=["RS256"], audience=config.AUDIENCE, issuer=config.ISSUER)
    assert claims["sub"] == "u-acme-c1" and claims["company"] == "acme" and claims["role"] == "customer"
    assert claims["sid"] and claims["jti"]
    assert claims["exp"] - claims["iat"] == 1800


async def test_wrong_password_and_unknown_email_are_401(api, world):
    r = await api.call("POST", "/auth/login", body={"email": "c1@acme.test", "password": "wrong"})
    assert r.status_code == 401
    r = await api.call("POST", "/auth/login", body={"email": "nobody@acme.test", "password": "x"})
    assert r.status_code == 401


async def test_wrong_code_is_401_and_code_is_single_use(api):
    cid = await start_login(api)
    code = await otp_code_for(api, cid)
    wrong = "000000" if code != "000000" else "111111"
    assert (await api.call("POST", "/auth/otp", body={"challenge_id": cid, "code": wrong})).status_code == 401
    assert (await api.call("POST", "/auth/otp", body={"challenge_id": cid, "code": code})).status_code == 200
    assert (await api.call("POST", "/auth/otp", body={"challenge_id": cid, "code": code})).status_code == 401


async def test_expired_challenge_is_401(api, world):
    cid = await start_login(api)
    code = await otp_code_for(api, cid)
    world.demo.state.db["challenges"][cid]["expires_at"] = 0
    assert (await api.call("POST", "/auth/otp", body={"challenge_id": cid, "code": code})).status_code == 401


async def test_resend_replaces_the_old_challenge(api):
    old = await start_login(api)
    r = await api.call("POST", "/auth/otp/resend", body={"challenge_id": old})
    assert r.status_code == 200
    new = r.json()["challenge_id"]
    assert new != old
    code = await otp_code_for(api, new)
    assert (await api.call("POST", "/auth/otp", body={"challenge_id": old, "code": code})).status_code == 401
    assert (await api.call("POST", "/auth/otp", body={"challenge_id": new, "code": code})).status_code == 200


async def test_test_route_needs_the_test_key(api, world):
    cid = await start_login(api)
    assert (await api.call("GET", f"/test/otp/{cid}")).status_code == 401
    assert (await api.call("GET", f"/test/otp/{cid}", headers={"X-Test-Key": "wrong"})).status_code == 401


async def test_unsigned_direct_call_is_401(api):
    r = await api.call("POST", "/auth/login", body={"email": "c1@acme.test", "password": "x"}, signed=False)
    assert r.status_code == 401


def forged_token(key, drop=(), **over):
    now = int(time.time())
    claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600, "sub": "u-acme-c1",
              "company": "acme", "role": "customer", "sid": "s1", "jti": "j1"}
    for name in drop:
        claims.pop(name)
    claims.update(over)
    if key is None:
        return jwt.encode(claims, None, algorithm="none")
    if isinstance(key, bytes) and key.startswith(b"-----BEGIN PUBLIC"):
        # Algorithm confusion: HS256 keyed with the public PEM. PyJWT refuses to sign that, so build it by hand.
        def b64(data: bytes) -> bytes:
            return base64.urlsafe_b64encode(data).rstrip(b"=")
        signing_input = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + b"." + b64(json.dumps(claims).encode())
        return (signing_input + b"." + b64(hmac.new(key, signing_input, hashlib.sha256).digest())).decode()
    return jwt.encode(claims, key, algorithm="RS256")


@pytest.mark.parametrize("make", [
    lambda w: forged_token(_keypair()[0]),
    lambda w: forged_token(None),
    lambda w: forged_token(w.pub),
    lambda w: forged_token(_keypair()[0], exp=int(time.time()) - 10),
    lambda w: forged_token(_keypair()[0], drop=("jti",)),
    lambda w: forged_token(_keypair()[0], iss="someone-else"),
    lambda w: forged_token(_keypair()[0], aud="other-audience"),
])
async def test_forged_or_invalid_tokens_never_reach_the_backend(api, world, make):
    r = await api.call("POST", "/checkout", token=make(world), body={"order_id": "ord-1001"})
    assert r.status_code == 401


async def test_checkout_pay_webhook_confirm_flow(api, world, caplog):
    token = await login_token(api)
    db = world.demo.state.db
    db["orders"]["ord-test-1"] = {"id": "ord-test-1", "company": "acme", "owner": "u-acme-c1", "status": "created",
                                  "items": [{"product_id": "p-1", "qty": 1}], "total": 500}
    r = await api.call("POST", "/checkout", token=token, body={"order_id": "ord-test-1"})
    assert r.status_code == 201 and r.json()["amount"] == 500
    pay_id = r.json()["payment_id"]

    r = await api.call("POST", f"/payments/{pay_id}/pay", token=token, body={})
    assert r.status_code == 200 and r.json()["webhook_statuses"] == [200]
    assert db["payments"][pay_id]["state"] == "paid"
    headers, raw = world.fwd.deliveries[-1]
    assert signing.verify_webhook(world.webhook_key, headers.get(signing.PAY_SIG_HEADER),
                                  headers.get(signing.PAY_TS_HEADER), raw)

    r = await api.call("POST", "/orders/ord-test-1/confirm", token=token, body={"payment_id": pay_id})
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    invoice = db["invoices"][r.json()["invoice_id"]]
    assert invoice["amount"] == 500 and invoice["owner"] == "u-acme-c1"

    assert (await api.call("POST", f"/payments/{pay_id}/pay", token=token, body={})).status_code == 409
    assert (await api.call("POST", "/orders/ord-test-1/confirm", token=token, body={"payment_id": pay_id})).status_code == 409
    assert token not in caplog.text


async def test_simulated_deliveries(api, world):
    token = await login_token(api)
    db = world.demo.state.db
    db["orders"]["ord-sim"] = {"id": "ord-sim", "company": "acme", "owner": "u-acme-c1", "status": "created",
                               "items": [], "total": 700}

    async def new_payment():
        r = await api.call("POST", "/checkout", token=token, body={"order_id": "ord-sim"})
        return r.json()["payment_id"]

    wrong_amount = await new_payment()
    r = await api.call("POST", f"/payments/{wrong_amount}/pay", token=token, body={"simulate": "wrong_amount"})
    assert r.json()["webhook_statuses"] == [409]
    assert db["payments"][wrong_amount]["state"] == "created"

    repeat = await new_payment()
    r = await api.call("POST", f"/payments/{repeat}/pay", token=token, body={"simulate": "repeat"})
    assert r.json()["webhook_statuses"] == [200, 200]

    bad_sig = await new_payment()
    r = await api.call("POST", f"/payments/{bad_sig}/pay", token=token, body={"simulate": "bad_signature"})
    assert r.status_code == 200
    headers, raw = world.fwd.deliveries[-1]
    assert not signing.verify_webhook(world.webhook_key, headers.get(signing.PAY_SIG_HEADER),
                                      headers.get(signing.PAY_TS_HEADER), raw)

    wrong_order = await new_payment()
    r = await api.call("POST", f"/payments/{wrong_order}/pay", token=token, body={"simulate": "wrong_order"})
    assert r.json()["webhook_statuses"] == [409]


async def test_other_users_and_companies_get_404(api, world):
    token_c1 = await login_token(api, "c1@acme.test")
    token_c2 = await login_token(api, "c2@acme.test")
    token_globex = await login_token(api, "c1@globex.test")
    db = world.demo.state.db
    db["orders"]["ord-own"] = {"id": "ord-own", "company": "acme", "owner": "u-acme-c1", "status": "created",
                               "items": [], "total": 100}
    pay_id = (await api.call("POST", "/checkout", token=token_c1, body={"order_id": "ord-own"})).json()["payment_id"]
    for token in (token_c2, token_globex):
        assert (await api.call("POST", "/checkout", token=token, body={"order_id": "ord-own"})).status_code == 404
        assert (await api.call("POST", f"/payments/{pay_id}/pay", token=token, body={})).status_code == 404
        assert (await api.call("POST", "/orders/ord-own/confirm", token=token,
                               body={"payment_id": pay_id})).status_code == 404
    assert db["payments"][pay_id]["state"] == "created"
    assert db["orders"]["ord-own"]["status"] == "created"


async def test_webhook_for_unknown_payment_is_404_and_extra_fields_are_422(api):
    body = {"event_id": "e1", "payment_id": "pay-missing", "order_id": "ord-x", "amount": 1, "status": "succeeded"}
    assert (await api.call("POST", "/webhooks/payment", body=body)).status_code == 404
    assert (await api.call("POST", "/webhooks/payment", body={**body, "extra": 1})).status_code == 422


async def test_payment_provider_rejects_a_wrong_api_key(world):
    transport = httpx.ASGITransport(app=world.pay)
    async with httpx.AsyncClient(transport=transport, base_url="http://payment_fake") as c:
        charge = {"payment_id": "pay-1", "order_id": "ord-1", "amount": 1}
        assert (await c.post("/charges", json=charge, headers={"X-Api-Key": "wrong"})).status_code == 401
        assert (await c.post("/charges", json=charge)).status_code == 401
        r = await c.post("/charges", json={**charge, "unknown": True}, headers={"X-Api-Key": world.api_key})
        assert r.status_code == 422
