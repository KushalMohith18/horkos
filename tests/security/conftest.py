"""Security suite fixtures. Copied from tests/conftest.py on purpose: that file is not edited here.

In process with fakeredis by default. Tests marked `live` run against docker compose and are skipped unless HORKOS_LIVE=1.
"""
import json
import os
import time
import uuid

import fakeredis
import httpx
import jwt
import pytest

from common import config, keys, seed
from common.init_secrets import _keypair
from common.rules import Rule
from demo_api.app import create_app as demo_app
from gateway import rebuild
from gateway.app import create_app as gateway_app

HMAC_KEY = uuid.uuid4().hex.encode()


def pytest_configure(config):
    config.addinivalue_line("markers", "live: needs docker compose up; skipped unless HORKOS_LIVE=1")


def pytest_collection_modifyitems(items):
    if os.environ.get("HORKOS_LIVE") == "1":
        return
    skip = pytest.mark.skip(reason="live test: set HORKOS_LIVE=1 with docker compose up")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def keypair():
    return _keypair()


@pytest.fixture
def hmac_key():
    return HMAC_KEY


@pytest.fixture
def token(keypair):
    def make(user="u-acme-c1", company="acme", role="customer", key=None, **extra):
        now = int(time.time())
        claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600, "sub": user,
                  "company": company, "role": role, "sid": uuid.uuid4().hex, "jti": uuid.uuid4().hex, **extra}
        return jwt.encode(claims, key or keypair[0], algorithm=config.JWT_ALG)
    return make


@pytest.fixture
async def seed_ownership(redis):
    """The records POST /admin/v1/ownership/import writes, for both companies."""
    for company in seed.COMPANIES:
        data = seed.ownership_import(company)
        for o in data["objects"]:
            await redis.hset(keys.owner(o["type"], o["id"]), mapping={"company": company, "owner": o["owner"]})
        for a in data["accounts"]:
            await redis.hset(keys.account(a["email"]), mapping={"company": company, "user_id": a["user_id"]})


@pytest.fixture
def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def publish(redis):
    async def _publish(rules: list[Rule], company: str | None = None, mode: str = "alert"):
        data = json.dumps([r.model_dump() for r in rules])
        await redis.set(keys.routes(), data)
        await redis.incr(keys.routes_version())
        if company:
            await redis.set(keys.rules(company), data)
            await redis.set(rebuild.ready_key(company), await rebuild.run_id(redis))    # as a completed rebuild leaves it
            await redis.hset(keys.settings(company), mapping={"mode": mode})
            await redis.hincrby(keys.settings(company), "config_version", 1)
    return _publish


@pytest.fixture
async def upstream_log(redis, keypair, monkeypatch):
    """Gateway in front of a recording upstream: yields (client, requests seen by the backend)."""
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    seen: list[httpx.Request] = []

    def backend(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"items": []})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c, seen
    await upstream.aclose()


@pytest.fixture
async def client(redis, keypair, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    backend = demo_app(public_key=keypair[1], hmac_key=HMAC_KEY)
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
    await upstream.aclose()
