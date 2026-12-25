"""API owner read of one company's ID mappings and unmapped identifiers (#47, BRD FR-03, FR-04, FR-18).

GET /admin/v1/identifiers?company=<name> for the API owner: company-scoped, fresh second factor, audited in that
company's log. Company admins keep their own read. In process, fakeredis; PostgreSQL is the `pg` fixture of conftest.py.
The query parameter name and the audit action name are the ones in docs/contracts.md (GET /identifiers?company=,
identifier.read).
"""
import json

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "owner", "company": None, "role": "api_owner", "password": "pw-owner-1"},
]
P = "/admin/v1"
SECURED = [{"HTTPBearer": []}]
OK = {"200": {"description": "ok"}}
AUDIT_ACTION = "identifier.read"  # as docs/contracts.md

SPEC = {"paths": {
    "/projects/{project_id}": {"get": {"security": SECURED, "responses": OK}},
}}


@pytest.fixture
async def app(redis, tmp_path, monkeypatch, pg):
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    monkeypatch.setattr(routes_rules, "DEMO_SPEC", spec)
    app = create_app(redis=redis, **pg.dsns(), users=USERS)
    await routes_rules.on_startup(app)
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username, company, role, fresh=True):
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    if not fresh:
        await app.state.redis.set(auth._key(rec["token"]), json.dumps({**rec["record"], "mfa_at": 0}), keepttl=True)
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def owner(app):
    return await session(app, "owner", None, "api_owner")


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


def actions(app, company):
    return [row["action"] for row in app.state.store.audit_list(company, None, 500)]


async def put(client, headers, name, body, company="acme"):
    return await client.put(f"{P}/identifiers/{name}", headers=headers, json={"company": company, **body})


async def test_owner_reads_a_companys_unmapped_and_mapped_identifiers(client, owner):
    r = await client.get(P + "/identifiers", headers=owner, params={"company": "acme"})
    assert r.status_code == 200
    body = r.json()
    assert body["path_ids"] == [{"operation": "GET /projects/{project_id}", "name": "project_id"}]
    assert body["fields"] == []
    assert body["names"] == []


async def test_owner_read_shows_the_mapping_it_made(client, owner):
    assert (await put(client, owner, "project_id", {"type": "project"})).status_code == 200
    body = (await client.get(P + "/identifiers", headers=owner, params={"company": "acme"})).json()
    assert body["names"] == [{"name": "project_id", "type": "project"}]
    assert body["path_ids"] == []


async def test_owner_read_is_scoped_to_the_named_company(client, owner, app):
    await put(client, owner, "project_id", {"type": "project"}, company="globex")
    acme = (await client.get(P + "/identifiers", headers=owner, params={"company": "acme"})).json()
    globex = (await client.get(P + "/identifiers", headers=owner, params={"company": "globex"})).json()
    assert acme["names"] == []
    assert globex["names"] == [{"name": "project_id", "type": "project"}]


async def test_owner_read_needs_a_known_company(client, owner):
    assert (await client.get(P + "/identifiers", headers=owner)).status_code == 422
    assert (await client.get(P + "/identifiers", headers=owner, params={"company": "nowhere"})).status_code == 422


async def test_owner_read_needs_a_fresh_second_factor(client, app):
    stale = await session(app, "owner", None, "api_owner", fresh=False)
    assert (await client.get(P + "/identifiers", headers=stale, params={"company": "acme"})).status_code == 403


async def test_owner_read_is_audited_in_that_companys_log(client, owner, app):
    await client.get(P + "/identifiers", headers=owner, params={"company": "acme"})
    rows = app.state.store.audit_list("acme", None, 500)
    entry = next((row for row in rows if row["action"] == AUDIT_ACTION), None)
    assert entry is not None and entry["actor"] == "owner"
    assert "password" not in json.dumps(entry).lower()


async def test_company_admin_cannot_pick_another_company_with_the_parameter(client, app):
    globex_owner = await session(app, "owner", None, "api_owner")
    await put(client, globex_owner, "project_id", {"type": "project"}, company="globex")
    admin = await session(app, "acme-admin", "acme", "admin")
    r = await client.get(P + "/identifiers", headers=admin, params={"company": "globex"})
    assert r.status_code in (200, 422)  # refused, or the parameter is ignored
    if r.status_code == 200:
        assert r.json()["names"] == []


async def test_company_admin_read_is_unchanged(client, admin):
    r = await client.get(P + "/identifiers", headers=admin)
    assert r.status_code == 200
    assert set(r.json()) == {"path_ids", "fields", "names"}


async def test_owner_read_lists_path_ids_of_the_pending_draft_company_admin_does_not(client, owner, admin, app):
    draft = {"paths": {**SPEC["paths"], "/tickets/{ticket_ref}": {"get": {"security": SECURED, "responses": OK}}}}
    r = await client.post(P + "/specs", headers=owner,
                          files={"file": ("spec.json", json.dumps(draft).encode(), "application/json")})
    assert r.status_code == 200
    names = [p["name"] for p in (await client.get(P + "/identifiers", headers=owner,
                                                  params={"company": "acme"})).json()["path_ids"]]
    assert "ticket_ref" in names
    assert "ticket_ref" not in [p["name"] for p in (await client.get(P + "/identifiers", headers=admin)).json()["path_ids"]]
