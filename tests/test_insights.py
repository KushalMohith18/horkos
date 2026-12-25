"""Insights report (ticket #54): operations ranked by refused requests, gateway latency percentiles and
false-positive count from feedback, and an alert-vs-block before/after view. Stored events and feedback only.
In process with fakeredis and the throwaway Postgres from conftest; the session identity is overridden.

Endpoint: GET /admin/v1/insights (docs/contracts.md section 11), served by admin/routes_insights.py.
"""
import asyncio
import time

import httpx
import pytest
from fastapi import FastAPI

from admin import routes_insights
from admin.auth import User, require_company_user
from admin.store import Store
from common.events import Event

PREFIX = "/admin/v1"
URL = f"{PREFIX}/insights"


def ev(id, company="acme", operation="GET /orders/{order_id}", decision="allow", mode="block", kind="decision",
       latency_ms=None, user="u-acme-c1", ts=None) -> str:
    return Event(kind=kind, id=id, ts=ts or time.time(), request_id="r1", company=company, user_id=user,
                 role="customer", session_ref="ref-1", operation=operation, decision=decision,
                 reasons=["ROLE_DENIED"] if decision in ("block", "would_block") else [], mode=mode,
                 latency_ms=latency_ms).model_dump_json()


@pytest.fixture
def store(pg):
    return Store(**pg.dsns())


@pytest.fixture
def app(redis, store):
    app = FastAPI()
    app.include_router(routes_insights.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = store
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def as_user(app, company="acme", role="viewer", username="v1"):
    app.dependency_overrides[require_company_user] = lambda: User(username, company, role)


async def test_operations_ranked_by_refused_requests_for_own_company_only(store, app, client):
    store.ingest([
        ev("a1", operation="POST /orders", decision="block"),
        ev("a2", operation="POST /orders", decision="block"),
        ev("a3", operation="POST /orders", decision="block"),
        ev("b1", operation="GET /invoices/{invoice_id}", decision="block"),
        ev("c1", operation="GET /accounts", decision="allow"),
        ev("d1", company="globex", operation="GET /cards", decision="block"),
        ev("d2", company="globex", operation="GET /cards", decision="block"),
        ev("n1", company=None, operation="GET /nobody", decision="block"),
    ], "9-0")
    as_user(app)
    items = (await client.get(URL)).json()["operations"]
    counts = {i["operation"]: i["refused"] for i in items}
    assert counts["POST /orders"] == 3
    assert counts["GET /invoices/{invoice_id}"] == 1
    assert counts.get("GET /accounts", 0) == 0
    assert "GET /cards" not in counts and "GET /nobody" not in counts
    names = [i["operation"] for i in items]
    assert names.index("POST /orders") < names.index("GET /invoices/{invoice_id}")


async def test_revoke_in_block_mode_counts_as_refused(store, app, client):
    # risk.py turns a block into revoke at the revoke threshold in block mode: still a refusal.
    store.ingest([ev("rv1", operation="POST /orders", decision="revoke", mode="block"),
                  ev("rv2", operation="POST /orders", decision="block", mode="block"),
                  ev("rv3", operation="POST /orders", decision="allow", mode="block")], "9-0")
    as_user(app)
    body = (await client.get(URL)).json()
    assert {i["operation"]: i["refused"] for i in body["operations"]} == {"POST /orders": 2}
    assert body["before_after"]["after"]["refused"] == 2


async def test_false_positive_counts_latest_verdict_per_event(store, app, client):
    store.ingest([ev("lv1"), ev("lv2"), ev("lv3")], "9-0")
    store.feedback("acme", "lv1", "false_positive", "a1")
    store.feedback("acme", "lv1", "confirmed", "a1")          # later verdict wins: not a false positive
    store.feedback("acme", "lv2", "confirmed", "a1")
    store.feedback("acme", "lv2", "false_positive", "a1")     # later verdict wins: counted
    store.feedback("acme", "lv3", "false_positive", "a1")
    as_user(app)
    assert (await client.get(URL)).json()["false_positives"] == 2


async def test_latency_percentiles_come_from_outcomes_of_own_company(store, app, client):
    records = [ev(f"o{n}", kind="outcome", decision="allow", latency_ms=float(n)) for n in range(1, 101)]
    records.append(ev("g1", company="globex", kind="outcome", decision="allow", latency_ms=9999.0))
    store.ingest(records, "9-0")
    as_user(app)
    latency = (await client.get(URL)).json()["latency"]
    assert latency["count"] == 100
    assert 50 <= latency["p50_ms"] <= 51        # nearest-rank or interpolated median of 1..100
    assert 95 <= latency["p95_ms"] <= 96        # no globex sample (9999 ms) leaks in


async def test_latency_is_null_without_samples(store, app, client):
    store.ingest([ev("x1", decision="allow")], "9-0")   # decision only, no outcome latency
    as_user(app)
    latency = (await client.get(URL)).json()["latency"]
    assert latency["count"] == 0
    assert latency["p50_ms"] is None and latency["p95_ms"] is None   # no invented number


async def test_false_positive_count_from_own_company_feedback(store, app, client):
    store.ingest([ev("f1"), ev("f2"), ev("f3"), ev("g9", company="globex")], "9-0")
    store.feedback("acme", "f1", "false_positive", "a1")
    store.feedback("acme", "f2", "false_positive", "a1")
    store.feedback("acme", "f3", "confirmed", "a1")
    store.feedback("globex", "g9", "false_positive", "a2")
    as_user(app)
    assert (await client.get(URL)).json()["false_positives"] == 2


async def test_before_after_is_labelled_and_never_invents_numbers(store, app, client):
    store.ingest([ev(f"w{n}", decision="would_block", mode="alert") for n in range(4)], "9-0")
    as_user(app)
    body = (await client.get(URL)).json()["before_after"]
    assert body["before"]["mode"] == "alert" and body["before"]["refused"] == 4
    assert "would_block" in body["before"]["label"].lower() or "alert" in body["before"]["label"].lower()
    assert body["after"] is None                  # no block-mode data: absent, not 0


async def test_before_after_block_side_counts_block_mode_results(store, app, client):
    store.ingest([ev("bk1", decision="block", mode="block"), ev("bk2", decision="block", mode="block"),
                  ev("bk3", decision="allow", mode="block")], "9-0")
    as_user(app)
    body = (await client.get(URL)).json()["before_after"]
    assert body["after"]["mode"] == "block" and body["after"]["refused"] == 2
    assert "block" in body["after"]["label"].lower()
    assert body["before"] is None                 # no alert-mode data


async def test_no_data_returns_empty_report_not_zeros_for_missing_modes(app, client):
    as_user(app)
    body = (await client.get(URL)).json()
    assert body["operations"] == []
    assert body["before_after"] == {"before": None, "after": None}
    assert body["latency"]["p50_ms"] is None


async def test_report_exposes_no_user_or_body_detail(store, app, client):
    store.ingest([ev("p1", decision="block", user="u-acme-c1")], "9-0")
    as_user(app)
    text = (await client.get(URL)).text
    assert "u-acme-c1" not in text
    assert "@" not in text                        # no email-shaped values


async def test_requires_session(app, client):
    response = await client.get(URL)              # no session override: unauthenticated
    assert response.status_code == 401


async def test_foreign_company_session_sees_only_its_own_data(store, app, client):
    store.ingest([ev("h1", decision="block"), ev("h2", company="globex", decision="block")], "9-0")
    as_user(app, company="globex")
    counts = {i["operation"]: i["refused"] for i in (await client.get(URL)).json()["operations"]}
    assert counts == {"GET /orders/{order_id}": 1}
