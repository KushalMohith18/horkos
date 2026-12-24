"""Issue #11 checks the browser run depends on, in process with fakeredis (no Docker):
timeline and summary answer within 2 s with a full store, event text comes back as plain JSON text with nosniff,
and responses never echo the password or the session token. Sign-in flows, keyboard use, 1024px layout and console
or CSP errors need a real browser and stay with QA."""
import time

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common.events import Event, session_ref

PASSWORD = "pw-acme-admin-1"
USERS = [{"username": "acme-admin", "company": "acme", "role": "admin", "password": PASSWORD}]
P = "/admin/v1"
SCRIPT_TEXT = "<img src=x onerror=alert(1)>"


def ev(i: int, text: str = "ok") -> str:
    return Event(kind="decision", id=f"acme-{i}", ts=time.time() - i, request_id=f"r{i}", company="acme",
                 user_id="u-a", role="customer", session_ref=session_ref("sid-a"),
                 operation="GET /orders/{order_id}", decision="block", reasons=[text]).model_dump_json()


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "prereq.db"), users=USERS)
    await routes_rules.on_startup(app)
    entries = [ev(i, SCRIPT_TEXT if i == 0 else "ok") for i in range(2000)]
    app.state.store.ingest([*entries], "2-0")
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


@pytest.fixture
async def acme_admin(app):
    rec = await auth.create_session(app.state.redis, {"username": "acme-admin", "company": "acme", "role": "admin",
                                                      "acct_version": 0})
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"], "_token": rec["token"]}


def headers(h: dict) -> dict:
    return {k: v for k, v in h.items() if not k.startswith("_")}


async def test_summary_and_timeline_answer_within_two_seconds_on_a_full_store(client, acme_admin):
    for path in ["/summary", "/timeline"]:
        start = time.perf_counter()
        r = await client.get(P + path, headers=headers(acme_admin))
        elapsed = time.perf_counter() - start
        assert r.status_code == 200, (path, r.status_code)
        assert elapsed < 2.0, (path, elapsed)


async def test_event_text_comes_back_as_plain_json_text_not_markup(client, acme_admin):
    r = await client.get(P + "/events", headers=headers(acme_admin), params={"limit": 200})
    assert r.status_code == 200, r.status_code
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert SCRIPT_TEXT in r.text
    assert r.json()["items"][0]["reasons"][0] == SCRIPT_TEXT


async def test_responses_never_echo_the_password_or_the_session_token(client, acme_admin):
    token = acme_admin["_token"]
    for path in ["/summary", "/events", "/audit", "/auth/me"]:
        r = await client.get(P + path, headers=headers(acme_admin))
        assert r.status_code == 200, (path, r.status_code)
        assert PASSWORD not in r.text, path
        assert token not in r.text, path
