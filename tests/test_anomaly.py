"""Session anomaly advice (ticket #58): company isolation, no path to a gateway decision, too little data, signals that
explain the score, and refused access. Pure advice tests use rows directly; route tests use the throwaway Postgres
from conftest, fakeredis, and the session identity overridden (or left unset for the 401 case).

Endpoint: GET /admin/v1/anomaly (docs/contracts.md section 11), served by admin/routes_anomaly.py.
"""
import inspect
import time

import httpx
import pytest
from fastapi import FastAPI

from admin import anomaly, routes_anomaly
from admin.auth import User, require_company_user, require_user
from admin.store import Store
from common.events import Event

PREFIX = "/admin/v1"
URL = f"{PREFIX}/anomaly"


def row(ref, decision="allow", reasons=None, operation="GET /orders/{order_id}", ts=0.0, status=200,
        user="u-acme-c1", role="customer"):
    return {"session_ref": ref, "decision": decision, "reasons": reasons or [], "operation": operation,
            "ts": ts, "status": status, "user_id": user, "role": role}


def clean_session(ref, n):
    return [row(ref, ts=float(i)) for i in range(n)]


def population(count=25):
    rows = []
    for i in range(count):
        rows += clean_session(f"c{i}", 2 + i % 5)
    return rows


def test_not_enough_data_gives_no_score():
    rows = population(anomaly.MIN_SESSIONS - 1)
    assert anomaly.advise(rows) == {"status": "not_enough_data", "clean_sessions": anomaly.MIN_SESSIONS - 1,
                                    "min_sessions": anomaly.MIN_SESSIONS}


def test_refused_session_is_not_used_to_train():
    rows = population(anomaly.MIN_SESSIONS - 1) + [row("bad", decision="block", reasons=["ROLE_DENIED"])]
    out = anomaly.advise(rows)
    assert out["status"] == "not_enough_data"  # the refused session is not clean, so it does not count


def test_would_block_for_missing_approval_still_counts_as_clean():
    rows = population(anomaly.MIN_SESSIONS - 1) + [
        row("ok", decision="would_block", reasons=["RULE_NOT_APPROVED"])]
    assert anomaly.advise(rows)["status"] == "ready"


def test_every_high_score_has_a_signal_and_outlier_ranks_first():
    rows = population() + clean_session("outlier", 200)
    out = anomaly.advise(rows)
    assert out["status"] == "ready"
    assert out["sessions"][0]["session_ref"] == "outlier"
    assert out["sessions"][0]["signals"], "the top score must be explained"
    for item in out["sessions"]:
        if item["forest_score"] > anomaly.FOREST_SIGNAL:
            assert item["signals"], item["session_ref"]
        assert 0.0 <= item["risk"] <= 1.0


def test_refused_share_is_a_signal():
    rows = population() + [row("ref-x", decision="block", reasons=["ROLE_DENIED"], ts=float(i)) for i in range(4)]
    item = next(i for i in anomaly.advise(rows)["sessions"] if i["session_ref"] == "ref-x")
    assert {"feature": "refused_share", "value": 1.0, "typical": 0.0} in item["signals"]


@pytest.fixture
def store(pg):
    return Store(**pg.dsns())


@pytest.fixture
def app(redis, store):
    app = FastAPI()
    app.include_router(routes_anomaly.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = store
    routes_anomaly._cache.clear()
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def as_user(app, company="acme", role="viewer", username="v1"):
    app.dependency_overrides[require_company_user] = lambda: User(username, company, role)


def ev(id, ref, company="acme", decision="allow", operation="GET /orders/{order_id}", ts=None):
    return Event(kind="decision", id=id, ts=ts or time.time(), request_id="r1", company=company, user_id="u-acme-c1",
                 role="customer", session_ref=ref, operation=operation, decision=decision,
                 reasons=["ROLE_DENIED"] if decision == "block" else [], mode="block").model_dump_json()


def seed(store, company, sessions):
    events = []
    for ref, n, decision in sessions:
        events += [ev(f"{ref}-{k}", ref, company=company, decision=decision, ts=time.time() + k) for k in range(n)]
    store.ingest(events, "9-0")


async def test_company_isolation_and_limit(store, app, client):
    seed(store, "acme", [(f"a{i}", 2 + i % 5, "allow") for i in range(25)])
    seed(store, "globex", [("g-secret", 90, "block")])
    as_user(app)
    body = (await client.get(URL, params={"limit": 3})).json()
    assert body["status"] == "ready"
    assert len(body["sessions"]) == 3
    refs = {s["session_ref"] for s in body["sessions"]}
    assert all(r.startswith("a") for r in refs)
    assert "g-secret" not in str(body)


async def test_too_little_data_is_not_enough_data(store, app, client):
    seed(store, "acme", [("a1", 3, "allow")])
    as_user(app)
    body = (await client.get(URL)).json()
    assert body == {"status": "not_enough_data", "clean_sessions": 1, "min_sessions": anomaly.MIN_SESSIONS}


async def test_no_write_and_no_gateway_path(store, app, client, redis):
    seed(store, "acme", [(f"a{i}", 2 + i % 5, "allow") for i in range(25)])
    as_user(app)
    before = await redis.dbsize()
    assert (await client.get(URL)).status_code == 200
    assert await redis.dbsize() == before
    for module in (anomaly, routes_anomaly):
        source = inspect.getsource(module)
        assert "redis" not in source and "keys" not in source.lower().replace("keys()", "")


async def test_advice_is_cached_per_company(store, app, client, monkeypatch):
    seed(store, "acme", [(f"a{i}", 2 + i % 5, "allow") for i in range(25)])
    as_user(app)
    calls = []
    real = store.session_events
    monkeypatch.setattr(store, "session_events", lambda company: calls.append(company) or real(company))
    await client.get(URL)
    await client.get(URL)
    assert calls == ["acme"]


async def test_api_owner_is_refused(app, client):
    app.dependency_overrides[require_user] = lambda: User("owner", None, "api_owner")
    assert (await client.get(URL)).status_code == 403


async def test_no_session_is_refused(app, client):
    assert (await client.get(URL)).status_code == 401
