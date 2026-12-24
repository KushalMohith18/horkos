"""Access table, spec upload, approval and ownership import (admin/routes_rules.py). In process, fakeredis."""
import json
from pathlib import Path

import fakeredis
import httpx
import pytest

from admin import auth, mfa, routes_rules
from admin.app import create_app
from common import keys
from gateway.app import create_app as gateway_app

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
]
P = "/admin/v1"
DEMO = Path(__file__).resolve().parents[1] / "specs" / "demo-openapi.json"


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "rules.db"), users=USERS)
    await routes_rules.on_startup(app)
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company: str, role: str, fresh: bool = True) -> dict:
    """A server-side session with a passed second factor (fresh) or one whose step-up has expired."""
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    if not fresh:
        await app.state.redis.set(auth._key(rec["token"]), json.dumps({**rec["record"], "mfa_at": 0}), keepttl=True)
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


async def rows(client, headers) -> dict:
    r = await client.get(P + "/access-rules", headers=headers)
    assert r.status_code == 200
    return r.json()


def demo() -> dict:
    return json.loads(DEMO.read_bytes())


def upload(client, headers, data: bytes, name: str = "spec.json"):
    return client.post(P + "/specs", headers=headers, files={"file": (name, data, "application/json")})


def actions(app, company: str = "acme") -> list[str]:
    return [row["action"] for row in app.state.store.audit_list(company, None, 500)]


async def test_startup_drafts_demo_and_publishes_both_companies(app, redis):
    routes = json.loads(await redis.get(keys.routes()))
    assert "GET /products" in {r["operation"] for r in routes}
    assert await redis.get(keys.routes_version()) == "1"
    for company in ("acme", "globex"):
        published = json.loads(await redis.get(keys.rules(company)))
        assert published and all(r["approved"] is False for r in published)
        assert await redis.hget(keys.settings(company), "config_version") == "1"


async def test_startup_does_not_redraft_an_existing_table(app, redis, admin, client):
    before = await rows(client, admin)
    await routes_rules.on_startup(app)
    assert await rows(client, admin) == before


async def test_list_shows_only_own_company_rows(client, admin):
    data = await rows(client, admin)
    assert data["version"] == 0 and data["items"]
    assert all(item["change"] == "added" and item["approved"] is False for item in data["items"])


async def test_patch_refuses_fields_outside_company_fields(client, admin):
    row = (await rows(client, admin))["items"][0]
    for field, value in (("sensitivity", "normal"), ("object_refs", []), ("creates", None), ("prev_step", "x")):
        r = await client.patch(f"{P}/access-rules/{row['id']}", headers=admin, json={"version": 0, field: value})
        assert r.status_code == 422, field


async def test_patch_rate_above_route_value_is_refused(client, admin):
    rule = next(i for i in (await rows(client, admin))["items"] if not i["public"])
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin,
                           json={"version": 0, "rate_limit_per_min": 100000})
    assert r.status_code == 422
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin,
                           json={"version": 0, "rate_limit_per_min": 60})
    assert r.status_code == 200 and r.json()["rate_limit_per_min"] == 60


async def test_patch_public_row_is_refused(client, admin):
    public = next(i for i in (await rows(client, admin))["items"] if i["public"])
    r = await client.patch(f"{P}/access-rules/{public['id']}", headers=admin, json={"version": 0, "roles": []})
    assert r.status_code == 422


async def test_patch_admin_operation_cannot_open_to_customers(client, admin):
    rule = next(i for i in (await rows(client, admin))["items"] if "/admin/" in i["path"])
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin,
                           json={"version": 0, "roles": ["customer", "admin"]})
    assert r.status_code == 422


async def test_patch_with_stale_version_is_409_and_audited_edit_is_kept(client, admin, app):
    rule = next(i for i in (await rows(client, admin))["items"] if not i["public"])
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin, json={"version": 7, "roles": ["admin"]})
    assert r.status_code == 409
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin, json={"version": 0, "roles": ["admin"]})
    assert r.status_code == 200 and r.json()["roles"] == ["admin"] and r.json()["approved"] is False
    assert "access_rule.edit" in actions(app)


async def test_another_companys_row_is_404(client, app):
    globex = await session(app, "globex-admin", "globex", "admin")
    acme_row = next(i for i in (await rows(client, await session(app, "acme-admin", "acme", "admin")))["items"]
                    if not i["public"])
    r = await client.patch(f"{P}/access-rules/{acme_row['id']}", headers=globex, json={"version": 0, "roles": []})
    assert r.status_code == 404
    r = await client.post(P + "/access-rules/approve", headers=globex, json={"version": 0, "ids": [acme_row["id"]]})
    assert r.json() == {"applied": False}


async def test_viewer_is_refused_and_no_session_is_401(client, app):
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    r = await client.patch(f"{P}/access-rules/1", headers=viewer, json={"version": 0})
    assert r.status_code == 403
    r = await client.patch(f"{P}/access-rules/1", json={"version": 0})
    assert r.status_code == 401


async def test_writes_need_a_fresh_second_factor(client, app):
    stale = await session(app, "acme-admin", "acme", "admin", fresh=False)
    r = await client.patch(f"{P}/access-rules/1", headers=stale, json={"version": 0, "roles": ["admin"]})
    assert r.status_code == 403
    r = await client.post(P + "/access-rules/approve", headers=stale, json={"version": 0, "ids": [1]})
    assert r.status_code == 403
    r = await upload(client, stale, json.dumps(demo()).encode())
    assert r.status_code == 403


async def test_approve_publishes_and_stale_or_foreign_ids_apply_nothing(client, admin, app, redis):
    items = [i for i in (await rows(client, admin))["items"] if not i["public"]]
    ids = [items[0]["id"], items[1]["id"]]
    assert (await client.post(P + "/access-rules/approve", headers=admin,
                              json={"version": 9, "ids": ids})).status_code == 409
    assert (await client.post(P + "/access-rules/approve", headers=admin,
                              json={"version": 0, "ids": ids + [999999]})).json() == {"applied": False}
    assert all(i["approved"] is False for i in (await rows(client, admin))["items"])
    r = await client.post(P + "/access-rules/approve", headers=admin, json={"version": 0, "ids": ids})
    assert r.json() == {"applied": True}
    after = await rows(client, admin)
    approved = {i["id"] for i in after["items"] if i["approved"]}
    assert set(ids) <= approved and after["version"] == 1
    published = {r["operation"]: r for r in json.loads(await redis.get(keys.rules("acme")))}
    assert published[items[0]["operation"]]["approved"] is True
    assert "access_rule.approve" in actions(app)


async def test_bad_specs_are_refused_and_the_old_table_stays(client, admin, app):
    before = await rows(client, admin)
    remote = demo()
    remote["paths"]["/products"]["get"]["responses"] = {"200": {"$ref": "https://evil.test/schema.json"}}
    for data in (b"{not json and not yaml: [", json.dumps(remote).encode(), b"x" * (1024 * 1024 + 1),
                 json.dumps({"info": {}}).encode()):
        r = await upload(client, admin, data)
        assert r.status_code == 422
    assert await rows(client, admin) == before
    assert "spec.upload" not in actions(app)


async def test_upload_keeps_approved_settings_for_unchanged_rows_and_marks_changes(client, admin, app):
    ids = [i["id"] for i in (await rows(client, admin))["items"] if not i["public"]]
    v = (await rows(client, admin))["version"]
    await client.post(P + "/access-rules/approve", headers=admin, json={"version": v, "ids": ids})
    spec = demo()
    spec["paths"]["/products"]["get"]["security"] = [{"bearer": []}]  # public -> signed in: changed
    spec["paths"]["/extra"] = {"get": {"responses": {"200": {"description": "ok"}}}}  # added
    r = await upload(client, admin, json.dumps(spec).encode())
    assert r.status_code == 200
    assert r.json()["changed"] == ["GET /products"] and r.json()["added"] == ["GET /extra"]
    items = {i["operation"]: i for i in (await rows(client, admin))["items"]}
    assert items["GET /products"]["change"] == "changed" and items["GET /products"]["approved"] is False
    assert items["GET /products"]["sensitivity"] == "sensitive"
    assert items["GET /extra"]["change"] == "added" and items["GET /extra"]["approved"] is False
    kept = [i for op, i in items.items() if i["change"] == "unchanged" and not i["public"]]
    assert kept and all(i["approved"] is True for i in kept)
    assert "spec.upload" in actions(app)


async def test_import_rejects_wrong_company_existing_owners_and_foreign_mappings(client, admin, app, redis):
    await redis.hset(keys.owner("order", "ord-1009"), mapping={"company": "globex", "owner": "u-globex-c1"})
    body = {"objects": [
        {"type": "order", "id": "ord-1001", "owner": "u-acme-c1"},       # accepted
        {"type": "order", "id": "ord-1001", "owner": "u-acme-c1"},       # second claim refused
        {"type": "order", "id": "ord-1009", "owner": "u-acme-c1"},       # owned by another company
        {"type": "order", "id": "ord-1002", "owner": "u-globex-c1"},     # owner from another company
    ], "accounts": [
        {"email": "c1@acme.test", "user_id": "u-acme-c1"},
        {"email": "c2@acme.test", "user_id": "u-globex-c1"},
    ]}
    r = await client.post(P + "/ownership/import", headers=admin, json=body)
    assert r.status_code == 200
    assert r.json()["imported"] == 2
    assert [x["id"] for x in r.json()["rejected"]] == ["ord-1001", "ord-1009", "ord-1002", "accounts[1]"]
    assert await redis.hget(keys.owner("order", "ord-1001"), "owner") == "u-acme-c1"
    assert await redis.hget(keys.owner("order", "ord-1009"), "owner") == "u-globex-c1"  # not overwritten
    assert "ownership.import" in actions(app)
    assert "c2@acme.test" not in json.dumps(app.state.store.audit_list("acme", None, 50))


async def test_import_validates_ids_and_refuses_unknown_types(client, admin):
    for body in ({"objects": [{"type": "secret", "id": "x", "owner": "u-acme-c1"}]},
                 {"objects": [{"type": "order", "id": "bad id!", "owner": "u-acme-c1"}]},
                 {"accounts": [{"email": "not-an-email", "user_id": "u-acme-c1"}]},
                 {"objects": [{"type": "order", "id": "ord-9", "owner": "u-acme-c1", "company": "globex"}]}):
        r = await client.post(P + "/ownership/import", headers=admin, json=body)
        assert r.status_code == 422


async def test_import_needs_admin_and_fresh_second_factor(client, app):
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    stale = await session(app, "acme-admin", "acme", "admin", fresh=False)
    body = {"objects": [{"type": "order", "id": "ord-1001", "owner": "u-acme-c1"}]}
    assert (await client.post(P + "/ownership/import", headers=viewer, json=body)).status_code == 403
    assert (await client.post(P + "/ownership/import", headers=stale, json=body)).status_code == 403


async def test_block_gate_stays_shut_for_changed_or_edited_rows_even_after_a_second_upload(client, admin):
    async def approve_all():
        data = await rows(client, admin)
        r = await client.post(P + "/access-rules/approve", headers=admin,
                              json={"version": data["version"], "ids": [i["id"] for i in data["items"]]})
        assert r.json() == {"applied": True}

    async def block() -> int:
        return (await client.put(P + "/settings/mode", headers=admin, json={"mode": "block"})).status_code

    await approve_all()
    spec = demo()
    spec["paths"]["/products"]["get"]["security"] = [{"bearer": []}]
    for _ in range(2):  # the same file again must not clear the pending change
        assert (await upload(client, admin, json.dumps(spec).encode())).status_code == 200
        items = {i["operation"]: i for i in (await rows(client, admin))["items"]}
        assert items["GET /products"]["change"] == "changed" and items["GET /products"]["approved"] is False
        assert await block() == 409
    await approve_all()
    data = await rows(client, admin)
    rule = next(i for i in data["items"] if not i["public"])
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin,
                           json={"version": data["version"], "roles": ["admin"]})
    assert r.status_code == 200 and await block() == 409  # the published row is still the approved one
    await approve_all()
    assert await block() == 200


async def test_import_cannot_claim_another_companys_user_or_email(client, admin, redis):
    body = {"objects": [{"type": "user", "id": "u-globex-c1", "owner": "u-acme-c1"}],
            "accounts": [{"email": "C1@globex.test", "user_id": "u-acme-c1"}]}
    r = await client.post(P + "/ownership/import", headers=admin, json=body)
    assert r.json()["imported"] == 0 and len(r.json()["rejected"]) == 2
    assert await redis.exists(keys.owner("user", "u-globex-c1"), keys.account("c1@globex.test")) == 0


async def test_public_routes_work_through_the_gateway_after_first_start(app, redis):
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
                                 base_url="http://demo_api")
    gateway = gateway_app(redis=redis, upstream=upstream, public_key=b"unused", hmac_key=b"k" * 32)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway), base_url="http://gateway") as c:
        assert (await c.get("/products")).status_code == 200
        r = await c.post("/auth/login", json={"email": "c1@acme.test", "password": "x"})
        assert r.status_code == 200, r.text
    await upstream.aclose()
