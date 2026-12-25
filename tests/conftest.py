"""Shared fixtures: the gateway in front of the demo API, in process, with fakeredis. No Docker."""
import json
import time
import uuid

import fakeredis
import httpx
import jwt
import pytest

from common import config, keys
from common.init_secrets import _keypair
from common.rules import Rule
from demo_api.app import create_app as demo_app
from gateway import rebuild
from gateway.app import create_app as gateway_app
from tests import pg_fake

HMAC_KEY = uuid.uuid4().hex.encode()


@pytest.fixture(scope="session")
def keypair():
    return _keypair()


@pytest.fixture
def token(keypair):
    def make(user="u-acme-c1", company="acme", role="customer", key=None, **extra):
        now = int(time.time())
        claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600, "sub": user,
                  "company": company, "role": role, "sid": uuid.uuid4().hex, "jti": uuid.uuid4().hex, **extra}
        return jwt.encode(claims, key or keypair[0], algorithm=config.JWT_ALG)
    return make


@pytest.fixture(autouse=True)
def fake_pg(monkeypatch):
    """No database in unit tests: claims, revocations, locks and owners live in memory (tests/pg_fake.py)."""
    return pg_fake.install(monkeypatch)


@pytest.fixture
def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def publish(redis):
    """Publishes access-table rows the way the admin service will."""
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
async def client(redis, keypair, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    backend = demo_app(public_key=keypair[1], hmac_key=HMAC_KEY)
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
    await upstream.aclose()


@pytest.fixture(scope="session")
def pg_server(tmp_path_factory):
    from tests import pg, test_db_live

    if test_db_live.MISSING:  # test_db_live raises instead when HORKOS_REQUIRE_LIVE_DB is set
        pytest.skip("needs initdb, pg_ctl, psql and sh on PATH")
    with test_db_live.throwaway_server(tmp_path_factory.mktemp("pg")) as pg.server:
        yield pg


@pytest.fixture
def pg(pg_server):
    """An empty database for one test (tests/pg.py)."""
    pg_server.wipe()
    return pg_server
