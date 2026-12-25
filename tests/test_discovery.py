"""Discovery suggestions, evidence and per-company graph (issue #51, admin/routes_discovery.py, admin/discovery.py).

Same in-process setup as tests/test_import.py: fakeredis and the throwaway Postgres from conftest. Assumed interface,
to confirm with the developer (not yet in docs/contracts.md):
  POST /admin/v1/discovery/scan   multipart file = scan JSON from tools/db_scan.py, API owner with a fresh code -> 200
  GET  /admin/v1/discovery        -> {suggestions:[{ref, kind, evidence:[..]}]}, the session company only
  GET  /admin/v1/discovery/graph  -> {nodes:[{id, kind}], edges:[..]}, the session company only
  GET  /admin/v1/access-rules     -> {version, items:[..]} (unchanged by the upload)
"""
import io
import json

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from tests.test_import import USERS, P  # same accounts as the import tests

SCAN_PATH = P + "/discovery/scan"
DISCOVERY = P + "/discovery"
GRAPH = P + "/discovery/graph"
RULES = P + "/access-rules"


def scan_file(company: str, user: str, order: str) -> dict:
    return {
        "tables": [
            {"name": "users", "columns": [{"name": "id", "type": "TEXT"}], "primary_key": ["id"], "foreign_keys": []},
            {"name": "orders", "columns": [{"name": "id", "type": "TEXT"}, {"name": "user_id", "type": "TEXT"}],
             "primary_key": ["id"],
             "foreign_keys": [{"columns": ["user_id"], "references": {"table": "users", "columns": ["id"]}}]},
        ],
        "suggested_owner_paths": [{"table": "orders", "path": ["orders", "users"]}],
        "identities": [{"id": user, "company": company}],
        "records": [{"type": "order", "id": order, "owner": user, "company": company}],
    }


def upload(payload: dict) -> dict:
    return {"file": ("scan.json", io.BytesIO(json.dumps(payload).encode()), "application/json")}


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, pg):
    app = create_app(redis=redis, **pg.dsns(), users=USERS)
    await routes_rules.on_startup(app)
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company, role: str) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def owner(app):
    return await session(app, "api-owner", None, "api_owner")


@pytest.fixture
async def acme_admin(app):
    return await session(app, "acme-admin", "acme", "admin")


async def test_upload_changes_no_published_rule(client, owner, acme_admin):
    before = (await client.get(RULES, headers=acme_admin)).json()

    r = await client.post(SCAN_PATH, headers=owner, files=upload(scan_file("acme", "u-acme-c1", "ord-1001")))
    assert r.status_code == 200

    after = (await client.get(RULES, headers=acme_admin)).json()
    assert after["items"] == before["items"]
    assert after["version"] == before["version"]


async def test_every_suggested_ref_carries_its_evidence(client, owner, acme_admin):
    await client.post(SCAN_PATH, headers=owner, files=upload(scan_file("acme", "u-acme-c1", "ord-1001")))

    r = await client.get(DISCOVERY, headers=acme_admin)
    assert r.status_code == 200
    suggestions = r.json()["suggestions"]
    assert suggestions, "the scan has a foreign key and an owner path, so something must be suggested"
    for s in suggestions:
        assert s["kind"] in {"path_parameter", "body_field", "foreign_key"}
        assert s["evidence"], f"suggestion without evidence: {s.get('ref')}"


async def test_graph_contains_only_the_session_companys_users_and_records(client, app, owner, acme_admin):
    await client.post(SCAN_PATH, headers=owner, files=upload(scan_file("acme", "u-acme-c1", "ord-1001")))
    await client.post(SCAN_PATH, headers=owner, files=upload(scan_file("globex", "u-globex-c1", "ord-7001")))
    globex_admin = await session(app, "globex-admin", "globex", "admin")

    acme_graph = (await client.get(GRAPH, headers=acme_admin)).json()
    acme_ids = {n["id"] for n in acme_graph["nodes"]}
    assert "ord-1001" in acme_ids
    assert "u-globex-c1" not in acme_ids and "ord-7001" not in acme_ids

    globex_graph = (await client.get(GRAPH, headers=globex_admin)).json()
    globex_ids = {n["id"] for n in globex_graph["nodes"]}
    assert "ord-7001" in globex_ids and "ord-1001" not in globex_ids


async def test_discovery_is_refused_without_a_session(client):
    assert (await client.get(DISCOVERY)).status_code == 401
    assert (await client.get(GRAPH)).status_code == 401
