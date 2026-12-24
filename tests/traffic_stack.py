"""The real demo API and fake payment provider in process, behind a small stand-in for the gateway checks."""
import json
import shutil
import threading
import time

import httpx
import jwt
from fastapi.testclient import TestClient

from common import config, init_secrets, seed, signing
from demo_api.app import create_app as demo_create
from gateway.checks.ownership import ENUM_LIMIT
from payment_fake.app import create_app as payment_create
from traffic.attacks import _common

HMAC = b"test-gateway-hmac-not-a-secret"
USERS = {u["id"]: u for u in seed.USERS}


def _sign(request: httpx.Request) -> None:
    ts = str(int(time.time()))
    request.headers[signing.TS_HEADER] = ts
    request.headers[signing.SIG_HEADER] = signing.gateway_signature(
        HMAC, ts, request.method, request.url.raw_path.decode().split("?")[0], request.url.query.decode(),
        request.headers.get("authorization", ""), request.read())


class Stack:
    """secure=False forwards everything, so only the backend protects. reason=X refuses everything with X."""

    def __init__(self, tmp_path, monkeypatch):
        base, self.secrets = tmp_path / "secrets", tmp_path / "merged"
        init_secrets.main(base)
        self.secrets.mkdir()
        for part in ("demo_api", "payment_fake", "gateway", "client"):
            for f in (base / part).iterdir():
                shutil.copy(f, self.secrets / f.name)
        monkeypatch.setenv("HORKOS_SECRETS_DIR", str(self.secrets))
        monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")
        stack = self

        class Webhook(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                raw = await request.aread()
                response = stack.send("POST", "/webhooks/payment", None, raw=raw, headers=dict(request.headers))
                return httpx.Response(response.status_code, content=response.content)

        self.app = demo_create(public_key=(self.secrets / "jwt_public.pem").read_bytes(), hmac_key=HMAC,
                               payment_transport=httpx.ASGITransport(app=payment_create(webhook_transport=Webhook())))
        self.backend = self.client()
        self.db = self.app.state.db
        self.secure, self.reason = True, None
        self.events, self.released = [], []
        self.coupons, self.tries, self.denied = set(), {}, {}
        self.model_ready = {"acme": False, "globex": False}
        self.lock = threading.Lock()

    def client(self, token: str | None = None) -> TestClient:
        client = TestClient(self.app, headers={"Authorization": f"Bearer {token}"} if token else {})
        client.event_hooks = {"request": [_sign]}
        return client

    def token(self, email: str, **_) -> str:
        user = next(u for u in seed.USERS if u["email"] == email)
        now = int(time.time())
        claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600, "sub": user["id"],
                  "company": user["company"], "role": user["role"], "sid": "s", "jti": "j"}
        return jwt.encode(claims, (self.secrets / "jwt_private.pem").read_bytes(), algorithm=config.JWT_ALG)

    def log(self, user: dict | None, company: str, *reasons: str) -> None:
        self.events.append({"id": str(len(self.events)), "company": company,
                            "user_id": user and user["id"], "reasons": list(reasons)})

    def _owned(self, user, path, body) -> tuple[str, ...] | None:
        parts = path.replace("/test/flawed", "").split("/")
        oid = body.get("order_id") or (parts[2] if len(parts) > 2 and parts[1] == "orders" else None)
        if oid is None:
            return None
        row = self.db["orders"].get(oid)
        if row and row["owner"] == user["id"]:
            return None
        code = "UNKNOWN_OWNER" if not row else "NOT_OWNER" if row["company"] == user["company"] else "OTHER_COMPANY"
        ids = self.denied.setdefault(user["id"], set())
        ids.add(oid)
        return (code, "ID_ENUMERATION") if len(ids) >= ENUM_LIMIT else (code,)

    def check(self, method, path, user, body, raw, headers) -> tuple[int, str | None, dict | None, tuple] | None:
        """(status, company, user, reasons) for a refusal, else None."""
        if path == "/auth/otp":
            challenge = self.db["challenges"].get(body.get("challenge_id"))
            account = USERS[challenge["user_id"]] if challenge else None
            key = account and account["id"]
            self.tries[key] = self.tries.get(key, 0) + 1
            return (429, account["company"], None, ("OTP_LOCKED",)) if account and self.tries[key] > 5 else None
        if path == "/webhooks/payment":
            payment = self.db["payments"].get(body.get("payment_id"))
            company = payment and payment["company"]
            if not signing.verify_webhook((self.secrets / "webhook_hmac").read_bytes(),
                                          headers.get(signing.PAY_SIG_HEADER.lower(), ""),
                                          headers.get(signing.PAY_TS_HEADER.lower(), ""), raw):
                return 401, company, None, ("WEBHOOK_BAD_SIGNATURE",)
            if payment["state"] != "created":
                return 403, company, None, ("WEBHOOK_REPLAY",)
            if (body["order_id"], body["amount"]) != (payment["order_id"], payment["amount"]):
                return 403, company, None, ("PAYMENT_INVALID",)
            return None
        if user is None:
            return None
        refuse = lambda *codes: (403, user["company"], user, codes)
        if path.startswith("/admin/") and user["role"] != "admin":
            return refuse("ROLE_DENIED")
        if path == "/me" and "role" in body:
            return refuse("FORBIDDEN_FIELD")
        codes = self._owned(user, path, body)
        if codes:
            return refuse(*codes)
        if path == "/coupons/apply":
            with self.lock:
                if (body["code"], user["id"]) in self.coupons:
                    return refuse("COUPON_REUSED")
                self.coupons.add((body["code"], user["id"]))
        if path.endswith("/confirm"):
            state = self.db["payments"].get(body.get("payment_id"), {}).get("state")
            if state != "paid":
                return refuse("PAYMENT_INVALID" if state == "used" else "PAYMENT_MISSING")
        return None

    def send(self, method, path, token, json_body=None, headers=None, raw=None) -> httpx.Response:
        headers = dict(headers or {})
        if raw is None:
            raw = b"" if json_body is None else json.dumps(json_body).encode()
        if raw:
            headers.setdefault("content-type", "application/json")
        if token:
            headers["authorization"] = f"Bearer {token}"
        body = json.loads(raw) if raw else {}
        user = None
        if token:
            try:
                claims = jwt.decode(token, (self.secrets / "jwt_public.pem").read_bytes(), algorithms=["RS256"],
                                    audience=config.AUDIENCE, issuer=config.ISSUER)
                user = USERS[claims["sub"]]
            except jwt.PyJWTError:
                if self.secure or self.reason:
                    return httpx.Response(401, json={"error": "unauthorized", "request_id": "r"})
        if self.reason:
            refusal = (503, user["company"] if user else "globex", user, (self.reason,))
        else:
            refusal = self.check(method, path, user, body, raw, headers) if self.secure else None
        if refusal:
            status, company, who, codes = refusal
            self.log(who, company, *codes)
            return httpx.Response(status, json={"error": "refused", "request_id": "r"})
        if user and self.secure and self.model_ready[user["company"]] and path.startswith("/invoices/"):
            self.log(user, user["company"], "SEQUENCE_UNUSUAL")
        return self.backend.request(method, path, content=raw, headers=headers)


class Dash:
    """The admin API calls the harness makes, for one company."""

    def __init__(self, stack: Stack, company: str):
        self.stack, self.company = stack, company

    def get(self, path, **_):
        ready = self.stack.model_ready[self.company]
        return httpx.Response(200, json={"status": "ready" if ready else "not_trained"})

    def post(self, path, **_):
        self.stack.model_ready[self.company] = True
        return httpx.Response(200, json={"status": "ready"})


class StackApi(_common.Api):
    def __init__(self, stack: Stack):
        super().__init__(base_url="http://fake.invalid")
        self.stack = stack

    def _send(self, method, path, token, json, headers):
        r = self.stack.send(method, path, token, json, headers)
        return _common.Resp(r.status_code, r.json() if r.content else None)

    def events(self, company):
        return [e for e in self.stack.events if e["company"] == company]

    def release(self, user_id):
        self.stack.released.append(user_id)
        self.stack.denied.pop(user_id, None)

    def dashboard(self, username):
        return Dash(self.stack, username.split("-")[0])
