"""Token checks (FR-01) and revocation (FR-02) at the gateway, in process with fakeredis."""
import base64
import hashlib
import hmac
import json
import time
import uuid

import httpx
import jwt
import pytest

from common import config, keys
from common.events import session_ref
from common.init_secrets import _keypair
from common.rules import Rule
from gateway.app import create_app as gateway_app

HMAC_KEY = uuid.uuid4().hex.encode()
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer", "admin"], sensitivity="normal",
          approved=True)
REQUIRED = ["exp", "iat", "iss", "aud", "sub", "company", "role", "sid", "jti"]


def base_claims(**over):
    now = int(time.time())
    claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600, "sub": "u-acme-c1",
              "company": "acme", "role": "customer", "sid": uuid.uuid4().hex, "jti": uuid.uuid4().hex}
    claims.update(over)
    return claims


def sign(claims, key, alg=config.JWT_ALG):
    return jwt.encode(claims, key, algorithm=alg)


def hs256_with_public_key(claims, public_pem: bytes) -> str:
    """Algorithm confusion attack: HMAC keyed with the public PEM. PyJWT will not sign this, so build it by hand."""
    b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=")
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps(claims).encode())
    sig = hmac.new(public_pem, head + b"." + body, hashlib.sha256).digest()
    return b".".join([head, body, b64(sig)]).decode()


@pytest.fixture
async def gw(redis, keypair, publish, monkeypatch):
    """Gateway with a counting backend. hits is what reached the backend."""
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    hits = []

    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request)
        return httpx.Response(200, json={"ok": True})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        yield client, hits
    await upstream.aclose()


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_forged_signature_is_401_and_not_forwarded(gw, publish, keypair, mode):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    forged = sign(base_claims(), _keypair()[0])
    response = await client.get("/me", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401 and hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_expired_token_is_401(gw, publish, keypair, mode):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    expired = sign(base_claims(exp=int(time.time()) - 60), keypair[0])
    response = await client.get("/me", headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401 and hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_alg_none_is_401(gw, publish, mode):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    unsigned = jwt.encode(base_claims(), None, algorithm="none")
    response = await client.get("/me", headers={"Authorization": f"Bearer {unsigned}"})
    assert response.status_code == 401 and hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_hs256_signed_with_public_key_is_401(gw, publish, keypair, mode):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    confused = hs256_with_public_key(base_claims(), keypair[1])
    response = await client.get("/me", headers={"Authorization": f"Bearer {confused}"})
    assert response.status_code == 401 and hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
@pytest.mark.parametrize("claim,value", [("iss", "someone-else"), ("aud", "other-audience")])
async def test_wrong_issuer_or_audience_is_401(gw, publish, keypair, mode, claim, value):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    response = await client.get("/me", headers={"Authorization": f"Bearer {sign(base_claims(**{claim: value}), keypair[0])}"})
    assert response.status_code == 401 and hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
@pytest.mark.parametrize("missing", REQUIRED)
async def test_missing_required_claim_is_401(gw, publish, keypair, mode, missing):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    claims = base_claims()
    del claims[missing]
    response = await client.get("/me", headers={"Authorization": f"Bearer {sign(claims, keypair[0])}"})
    assert response.status_code == 401 and hits == []


async def test_valid_token_reaches_backend_with_signature(gw, publish, keypair):
    client, hits = gw
    await publish([ME], company="acme", mode="alert")
    response = await client.get("/me", headers={"Authorization": f"Bearer {sign(base_claims(), keypair[0])}"})
    assert response.status_code == 200 and len(hits) == 1
    assert "x-horkos-signature" in hits[0].headers


@pytest.mark.parametrize("mode", ["alert", "block"])
@pytest.mark.parametrize("revoke", ["session_ref", "jti", "sid"])
async def test_revoked_session_is_refused(gw, publish, redis, keypair, mode, revoke):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    claims = base_claims()
    value = {"session_ref": session_ref(claims["sid"]), "jti": claims["jti"], "sid": claims["sid"]}[revoke]
    await redis.set(keys.revoked("acme", value), "1")
    response = await client.get("/me", headers={"Authorization": f"Bearer {sign(claims, keypair[0])}"})
    assert response.status_code == 401 and hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_locked_user_is_refused(gw, publish, redis, keypair, mode):
    client, hits = gw
    await publish([ME], company="acme", mode=mode)
    await redis.set(keys.lock("acme", "u-acme-c1"), "1")
    response = await client.get("/me", headers={"Authorization": f"Bearer {sign(base_claims(), keypair[0])}"})
    assert response.status_code == 403 and hits == []


async def test_other_session_of_same_user_still_passes(gw, publish, redis, keypair):
    client, hits = gw
    await publish([ME], company="acme", mode="alert")
    revoked = base_claims()
    await redis.set(keys.revoked("acme", session_ref(revoked["sid"])), "1")
    assert (await client.get("/me", headers={"Authorization": f"Bearer {sign(revoked, keypair[0])}"})).status_code == 401
    other = sign(base_claims(sub="u-acme-c1"), keypair[0])
    assert (await client.get("/me", headers={"Authorization": f"Bearer {other}"})).status_code == 200


async def test_event_records_never_contain_token_or_raw_sid(gw, publish, redis, keypair):
    client, _ = gw
    await publish([ME], company="acme", mode="alert")
    claims = base_claims()
    token = sign(claims, keypair[0])
    await client.get("/me", headers={"Authorization": f"Bearer {token}"})
    await client.get("/me", headers={"Authorization": f"Bearer {sign(base_claims(), _keypair()[0])}"})
    entries = await redis.xrange(keys.EVENTS)
    assert entries
    raw = " ".join(f["e"] for _, f in entries)
    assert token not in raw and claims["sid"] not in raw and claims["jti"] not in raw
    assert "Bearer" not in raw and session_ref(claims["sid"]) in raw


@pytest.mark.parametrize("key", ["revoked", "locked"])
async def test_unknown_route_in_alert_mode_still_refuses_revoked_or_locked(gw, publish, redis, keypair, key):
    client, hits = gw
    await publish([ME], company="acme", mode="alert")
    claims = base_claims()
    headers = {"Authorization": f"Bearer {sign(claims, keypair[0])}"}
    assert (await client.get("/not-in-spec", headers=headers)).status_code == 200      # alert mode flags only
    hits.clear()
    name = keys.revoked("acme", session_ref(claims["sid"])) if key == "revoked" else keys.lock("acme", claims["sub"])
    await redis.set(name, "1")
    response = await client.get("/not-in-spec", headers=headers)
    assert response.status_code in (401, 403) and hits == []


@pytest.mark.parametrize("path", ["/webhooks/p%61yment", "/me%61"])
async def test_percent_encoded_path_cannot_dodge_the_route_table(gw, publish, keypair, path):
    # The backend decodes %61 to "a"; as an "unknown route" in alert mode it would skip that route's checks.
    client, hits = gw
    await publish([ME], company="acme", mode="alert")
    response = await client.post(path, json={}, headers={"Authorization": f"Bearer {sign(base_claims(), keypair[0])}"})
    assert response.status_code == 403 and hits == []
