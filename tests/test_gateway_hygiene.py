"""Request hygiene, header forwarding and gateway signature checks, in process with fakeredis."""
import json
import time
import uuid

import httpx
import pytest

from common import signing
from common.rules import Rule
from gateway.app import create_app as gateway_app
from gateway.checks import hygiene

HMAC_KEY = uuid.uuid4().hex.encode()
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
JSON = {"content-type": "application/json"}


@pytest.fixture
async def gw(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish([PRODUCTS])
    hits = []

    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request)
        return httpx.Response(200, json={"items": []})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        yield client, hits
    await upstream.aclose()


@pytest.mark.parametrize("path", ["/products%2Fp-1", "/products/%2e%2e/admin", "/products/%2E/p-1",
                                  "/products//p-1", "/products/p-1%5c..", "/products%00",
                                  "/webhooks/p%61yment", "/orders/ord%2D1003"])
async def test_ambiguous_path_is_refused_before_backend(gw, path):
    client, hits = gw
    response = await client.get(path)
    assert response.status_code == 403 and hits == []


@pytest.mark.parametrize("query", ["a=1&a=2", "x=1&y=2&x=3"])
async def test_duplicate_query_key_is_refused(gw, query):
    client, hits = gw
    response = await client.get(f"/products?{query}")
    assert response.status_code == 403 and hits == []


async def test_duplicate_json_key_is_refused(gw):
    client, hits = gw
    response = await client.post("/auth/login", content=b'{"email":"a@x.test","email":"b@x.test"}', headers=JSON)
    assert response.status_code == 403 and hits == []


async def test_non_json_content_type_is_refused(gw):
    client, hits = gw
    response = await client.post("/auth/login", content=b"email=a", headers={"content-type": "text/plain"})
    assert response.status_code == 403 and hits == []


async def test_body_over_64_kib_is_refused(gw):
    client, hits = gw
    big = json.dumps({"note": "a" * (64 * 1024 + 10)}).encode()
    response = await client.post("/auth/login", content=big, headers=JSON)
    assert response.status_code == 403 and hits == []


async def test_client_gateway_and_forwarding_headers_are_not_forwarded(gw):
    client, hits = gw
    response = await client.get("/products", headers={
        "x-horkos-signature": "forged", "x-horkos-timestamp": "1", "x-forwarded-for": "10.9.9.9",
        "x-tenant-id": "globex", "x-real-ip": "10.9.9.9", "host": "evil.example"})
    assert response.status_code == 200 and len(hits) == 1
    sent = hits[0].headers
    assert sent["x-horkos-signature"] != "forged"
    assert sent["x-horkos-timestamp"] != "1"
    assert "x-forwarded-for" not in sent and "x-tenant-id" not in sent and "x-real-ip" not in sent
    assert sent["host"] == "demo_api"


def _signed(method="GET", path="/products", query="a=1", auth="Bearer t", body=b"{}", ts=None):
    ts = ts or str(int(time.time()))
    return ts, signing.gateway_signature(HMAC_KEY, ts, method, path, query, auth, body)


def _verify(sig, ts, method="GET", path="/products", query="a=1", auth="Bearer t", body=b"{}"):
    return signing.verify_gateway(HMAC_KEY, sig, ts, method, path, query, auth, body)


def test_gateway_signature_accepts_the_original_request():
    ts, sig = _signed()
    assert _verify(sig, ts)


@pytest.mark.parametrize("change", [
    {"method": "POST"}, {"path": "/products/p-1"}, {"query": "a=2"}, {"body": b'{"x":1}'},
    {"auth": "Bearer other"}, {"auth": ""},
])
def test_gateway_signature_rejects_any_changed_part(change):
    ts, sig = _signed()
    assert not _verify(sig, ts, **change)


def test_gateway_signature_rejects_old_timestamp_even_with_valid_mac():
    old = str(int(time.time()) - 31)
    ts, sig = _signed(ts=old)
    assert not _verify(sig, ts)


def test_gateway_signature_rejects_changed_timestamp():
    ts, sig = _signed()
    assert not _verify(sig, str(int(ts) + 1))


def test_gateway_signature_rejects_non_ascii_and_empty_without_raising():
    ts, _ = _signed()
    assert not _verify("é" * 8, ts)
    assert not _verify("", ts)


@pytest.mark.parametrize("raw_path", ["/products/../admin", "/products/./p-1", "/products/..", "/a\\b",
                                      "/products%2fp-1", "/products%2e%2e/x", "//products"])
def test_parse_refuses_raw_ambiguous_paths(raw_path):
    with pytest.raises(hygiene.Malformed):
        hygiene.parse(raw_path, "", "", b"")


def test_parse_accepts_plain_path_and_json_body():
    query, data = hygiene.parse("/products", "page=2", "application/json; charset=utf-8", b'{"a":1}')
    assert query == {"page": "2"} and data == {"a": 1}


@pytest.mark.parametrize("path", ["/products/../admin", "/products/./p-1", "//products"])
async def test_dot_segments_sent_raw_are_refused_before_backend(gw, path):
    """httpx normalises dot segments, so drive the ASGI app with the raw path."""
    client, hits = gw
    sent = []
    scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [], "client": ("127.0.0.1", 1), "server": ("gateway", 80), "scheme": "http",
             "root_path": "", "http_version": "1.1"}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await client._transport.app(scope, receive, send)
    assert sent[0]["status"] == 403 and hits == []


def test_oversized_timestamp_is_rejected_without_raising():
    huge = "9" * 400
    assert not _verify("a" * 64, huge)
    assert not signing.verify_webhook(HMAC_KEY, "a" * 64, huge, b"{}")
