"""Ticket #51: suggested rules carry evidence, the graph is one company's, and a scan upload changes no rule.

Pure checks on admin/discovery.py, plus the HTTP route in admin/routes_discovery.py run in process against the
throwaway Postgres from conftest. No Docker, no network.
"""
import json
import uuid

import fakeredis
import httpx
import pytest
from fastapi import FastAPI

from admin import discovery, routes_discovery
from admin.auth import User, require_admin, require_company_user, require_step_up, require_user
from admin.store import Store
from common.rules import ObjectRef, Rule

PREFIX = "/admin/v1"


def draft(operation: str, refs: list[ObjectRef]) -> str:
    method, path = operation.split(" ", 1)
    return Rule(operation=operation, method=method, path=path, object_refs=refs).model_dump_json()


ACME_ROWS = [
    (1, "GET /orders/{order_id}", draft("GET /orders/{order_id}", [ObjectRef(type="order", location="path", name="order_id")])),
    (2, "POST /checkout", draft("POST /checkout", [ObjectRef(type="order", location="body", name="order_id")])),
]


def scan_bytes(**extra) -> bytes:
    body = {"tables": {"orders": {"foreign_keys": [{"column": "owner_id", "references_table": "users"}]}}}
    body.update(extra)
    return json.dumps(body).encode()


# Evidence on every suggestion.

def test_every_drafted_suggestion_carries_its_evidence():
    result = discovery.build("acme", ACME_ROWS, None)
    assert result["suggestions"], "drafted refs must produce suggestions"
    for s in result["suggestions"]:
        assert s["evidence"], s
        assert s["evidence"][0]["operation"] == s["operation"]


def test_drafted_evidence_names_the_location_it_came_from():
    result = discovery.build("acme", ACME_ROWS, None)
    sources = {(s["operation"], s["evidence"][0]["source"]) for s in result["suggestions"]}
    assert ("GET /orders/{order_id}", "path parameter") in sources
    assert ("POST /checkout", "body field") in sources


def test_every_scan_suggestion_carries_its_evidence():
    scan = discovery.load_scan(scan_bytes())
    result = discovery.build("acme", [], scan)
    scanned = [s for s in result["suggestions"] if s["evidence"][0]["source"] == "scan foreign key"]
    assert scanned, "a foreign key in the scan must produce a suggestion"
    for s in scanned:
        assert s["evidence"][0]["table"] == "orders"
        assert s["evidence"][0]["column"] == "owner_id"


# Graph limited to the session company.

def test_graph_holds_only_the_session_companys_users_and_records():
    graph = discovery.build("acme", ACME_ROWS, None)["graph"]
    assert graph["company"] == "acme"
    assert graph["users"] and all(u.startswith("u-acme-") for u in graph["users"])
    assert graph["records"] and all(r["owner"].startswith("u-acme-") for r in graph["records"])
    assert "globex" not in json.dumps(graph)


def test_graph_for_globex_holds_only_globex():
    graph = discovery.build("globex", [], None)["graph"]
    assert all(u.startswith("u-globex-") for u in graph["users"])
    assert all(r["owner"].startswith("u-globex-") for r in graph["records"])


# Scan validation: bounded, structure only, nothing echoed.

def test_scan_over_the_size_limit_is_refused():
    with pytest.raises(discovery.ScanError):
        discovery.load_scan(b" " * (discovery.MAX_BYTES + 1))


def test_malformed_scan_is_refused_without_echoing_its_content():
    secret = "victim@example.test"
    with pytest.raises(discovery.ScanError) as exc:
        discovery.load_scan(json.dumps({"tables": 1, "note": secret}).encode())
    assert secret not in str(exc.value)


def test_scan_row_data_is_dropped():
    # A scan that carries row values: only table structure may reach the output.
    scan = discovery.load_scan(scan_bytes(rows=[{"email": "victim@example.test"}]))
    result = discovery.build("acme", [], scan)
    assert "victim@example.test" not in json.dumps(result)


# HTTP: a scan upload changes no rule and is audited.

@pytest.fixture
def store(pg):
    return Store(**pg.dsns())


@pytest.fixture
def app(store):
    app = FastAPI()
    app.include_router(routes_discovery.router, prefix=PREFIX)
    app.state.store = store
    app.state.redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    for dep in (require_user, require_step_up, require_admin, require_company_user):
        app.dependency_overrides[dep] = lambda: User("acme-admin", "acme", "admin")
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def _seed_rule(store, company: str, operation: str):
    with store.transaction(company) as c:
        c.execute("INSERT INTO access_rows (company, operation, draft, approved, change) VALUES (%s, %s, %s, NULL, 'added')",
                  (company, operation, draft(operation, [ObjectRef(type="order", location="path", name="order_id")])))


def _rule_state(store, company: str) -> list:
    with store.transaction(company) as c:
        return c.execute("SELECT id, operation, draft, approved, change FROM access_rows WHERE company = %s ORDER BY id",
                         (company,)).fetchall()


async def test_scan_upload_changes_no_rule_and_is_audited(store, app, client):
    _seed_rule(store, "acme", "GET /orders/{order_id}")
    before = _rule_state(store, "acme")
    r = await client.post(f"{PREFIX}/discovery/scan", files={"file": ("scan.json", scan_bytes(), "application/json")})
    assert r.status_code == 200
    assert r.json()["suggestions"]
    assert _rule_state(store, "acme") == before
    assert "discovery.scan" in [row["action"] for row in store.audit_list("acme", None, 50)]


async def test_scan_upload_over_the_limit_is_refused_before_parsing(client):
    too_big = str(discovery.MAX_BYTES + 64 * 1024 + 1)
    r = await client.post(f"{PREFIX}/discovery/scan", headers={"content-length": too_big},
                          files={"file": ("scan.json", b"{}", "application/json")})
    assert r.status_code == 413


async def test_scan_upload_by_a_non_admin_is_refused_403(store):
    app = FastAPI()
    app.include_router(routes_discovery.router, prefix=PREFIX)
    app.state.store = store
    app.state.redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    app.dependency_overrides[require_user] = lambda: User("acme-member", "acme", "member")  # real require_admin runs
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        r = await c.post(f"{PREFIX}/discovery/scan", files={"file": ("scan.json", scan_bytes(), "application/json")})
    assert r.status_code == 403
    assert "discovery.scan" not in [row["action"] for row in store.audit_list("acme", None, 50)]


async def test_malformed_scan_upload_is_refused(client):
    r = await client.post(f"{PREFIX}/discovery/scan", files={"file": ("scan.json", b'{"tables": 1}', "application/json")})
    assert r.status_code == 422


async def test_discovery_route_returns_only_the_callers_company(store, app, client):
    _seed_rule(store, "acme", "GET /orders/{order_id}")
    _seed_rule(store, "globex", "GET /invoices/{invoice_id}")
    r = await client.get(f"{PREFIX}/discovery")
    assert r.status_code == 200
    body = r.text
    assert "GET /orders/{order_id}" in body
    assert "globex" not in body
    assert "GET /invoices/{invoice_id}" not in body
