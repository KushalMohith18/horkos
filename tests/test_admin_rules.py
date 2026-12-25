"""Access table, spec upload, approval and ownership import (admin/routes_rules.py). In process, fakeredis."""
import json
import time
from pathlib import Path

import fakeredis
import httpx
import pytest

from admin import auth, mfa, routes_rules, routes_timeline
from admin.app import create_app
from common import keys, seed
from common.events import Event
from gateway import rebuild
from gateway.app import create_app as gateway_app
from tests import pg as pgdb

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "api-owner", "company": None, "role": "api_owner", "password": "pw-api-owner-1"},
]
P = "/admin/v1"
DEMO = Path(__file__).resolve().parents[1] / "specs" / "demo-openapi.json"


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


@pytest.fixture
async def owner(app):
    return await session(app, "api-owner", None, "api_owner")


def service_actions() -> list[str]:
    """Entries of the API owner's own log (no company), read as the superuser of the throwaway database."""
    return [row[0] for row in pgdb.query("SELECT action FROM audit_log WHERE company IS NULL ORDER BY id")]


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
    assert "auth.role_refused" in actions(app)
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


async def test_bad_specs_are_refused_and_the_old_table_stays(client, admin, app, owner):
    before = await rows(client, admin)
    remote = demo()
    remote["paths"]["/products"]["get"]["responses"] = {"200": {"$ref": "https://evil.test/schema.json"}}
    for data in (b"{not json and not yaml: [", json.dumps(remote).encode(), b"x" * (1024 * 1024 + 1),
                 json.dumps({"info": {}}).encode()):
        r = await upload(client, owner, data)
        assert r.status_code == 422
    assert await rows(client, admin) == before
    assert "spec.upload" not in service_actions()


async def test_import_validates_ids_and_refuses_unknown_types(client, owner):
    for body in ({"objects": [{"type": "secret", "id": "x", "owner": "u-acme-c1", "company": "acme"}]},
                 {"objects": [{"type": "order", "id": "bad id!", "owner": "u-acme-c1", "company": "acme"}]},
                 {"accounts": [{"email": "not-an-email", "user_id": "u-acme-c1", "company": "acme"}]},
                 {"objects": [{"type": "order", "id": "ord-9", "owner": "u-acme-c1"}]}):  # no company: each row names one
        r = await client.post(P + "/ownership/import", headers=owner, json=body)
        assert r.status_code == 422


async def test_import_needs_admin_and_fresh_second_factor(client, app):
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    stale = await session(app, "acme-admin", "acme", "admin", fresh=False)
    body = {"objects": [{"type": "order", "id": "ord-1001", "owner": "u-acme-c1", "company": "acme"}]}
    assert (await client.post(P + "/ownership/import", headers=viewer, json=body)).status_code == 403
    assert (await client.post(P + "/ownership/import", headers=stale, json=body)).status_code == 403


async def test_public_routes_work_through_the_gateway_after_first_start(app, redis):
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
                                 base_url="http://demo_api")
    gateway = gateway_app(redis=redis, upstream=upstream, public_key=b"unused", hmac_key=b"k" * 32)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway), base_url="http://gateway") as c:
        assert (await c.get("/products")).status_code == 200
        r = await c.post("/auth/login", json={"email": "c1@acme.test", "password": "x"})
        assert r.status_code == 200, r.text
    await upstream.aclose()


async def test_startup_seeds_demo_owners_and_never_overwrites(app, redis):
    assert await redis.hget(keys.owner("order", "ord-1001"), "owner") == "u-acme-c1"
    assert await redis.hget(keys.owner("order", "ord-1001"), "company") == "acme"
    await redis.hset(keys.owner("order", "ord-1001"), "owner", "someone-else")
    await routes_rules.on_startup(app)
    assert await redis.hget(keys.owner("order", "ord-1001"), "owner") == "someone-else"


async def test_upload_of_the_published_routes_is_accepted_and_changes_nothing(client, admin, app, owner):
    before = await rows(client, admin)
    r = await upload(client, owner, json.dumps(demo()).encode())
    assert r.status_code == 200
    assert {k: r.json()[k] for k in ("added", "changed", "removed")} == {"added": [], "changed": [], "removed": []}
    assert (await rows(client, admin))["items"] == before["items"]
    assert "spec.upload" in service_actions()


@pytest.mark.parametrize("change", ["public_to_signed", "added", "removed", "repeated_parameter"])
async def test_route_changes_are_drafts_and_the_gateway_is_not_touched(client, admin, app, redis, owner, change):
    before_rows, before_routes = await rows(client, admin), await redis.get(keys.routes())
    spec = demo()
    if change == "public_to_signed":
        spec["paths"]["/products"]["get"]["security"] = [{"bearer": []}]
    elif change == "added":
        spec["paths"]["/extra"] = {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}}
    elif change == "removed":
        del spec["paths"]["/products"]
    else:
        spec["paths"]["/a/{x}/{x}"] = {"get": {"responses": {"200": {"description": "ok"}}}}
    r = await upload(client, owner, json.dumps(spec).encode())
    assert r.status_code == (422 if change == "repeated_parameter" else 200)
    if change != "repeated_parameter":  # the draft says what would change, and nothing the gateway uses has
        expected = {"public_to_signed": ("changed", ["GET /products"]), "added": ("added", ["GET /extra"]),
                    "removed": ("removed", ["GET /products"])}[change]
        assert r.json()[expected[0]] == expected[1]
    assert await rows(client, admin) == before_rows
    assert await redis.get(keys.routes()) == before_routes
    assert "spec.upload" not in service_actions() if change == "repeated_parameter" else "spec.upload" in service_actions()


@pytest.mark.parametrize("data", [
    b"paths: {}\n1: x\n",                 # non-string key
    b"paths: &p\n  /a:\n    get: *p\n",      # recursive reference
    b"paths: {}\nx: &a {y: 1}\nz: *a\n",    # shared node: a YAML alias
    b"paths: {}\nx: &a long\ny: [*a, *a]\n",  # aliased scalar: expands when stored
])
async def test_yaml_tricks_are_422_not_500(client, admin, data, owner):
    assert (await upload(client, owner, data)).status_code == 422


async def test_upload_needs_a_session_and_a_csrf_token(client, admin):
    file = {"file": ("spec.json", json.dumps(demo()).encode(), "application/json")}
    assert (await client.post(P + "/specs", files=file)).status_code == 401
    assert (await client.post(P + "/specs", headers={"Cookie": admin["Cookie"]}, files=file)).status_code == 403


async def test_approve_without_csrf_changes_nothing(client, admin, app):
    data = await rows(client, admin)
    ids = [i["id"] for i in data["items"]]
    r = await client.post(P + "/access-rules/approve", headers={"Cookie": admin["Cookie"]},
                          json={"version": data["version"], "ids": ids})
    assert r.status_code == 403
    assert not any(i["approved"] for i in (await rows(client, admin))["items"])
    assert "access_rule.approve" not in actions(app)


async def test_failed_publish_is_audited_and_sent_with_the_next_change(client, admin, app, redis, monkeypatch):
    real = routes_rules.publish_company
    failures = [ConnectionError("redis down")]

    async def flaky(app_, company):
        if failures:
            raise failures.pop()
        await real(app_, company)

    monkeypatch.setattr(routes_rules, "publish_company", flaky)
    data = await rows(client, admin)
    rule = next(i for i in data["items"] if not i["public"])
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin,
                           json={"version": data["version"], "roles": ["admin"]})
    assert r.status_code == 503
    assert "access_rule.edit" in actions(app) and "access_rule.edit.failed" in actions(app)
    data = await rows(client, admin)
    r = await client.post(P + "/access-rules/approve", headers=admin,
                          json={"version": data["version"], "ids": [i["id"] for i in data["items"]]})
    assert r.json() == {"applied": True}
    published = {r["operation"]: r for r in json.loads(await redis.get(keys.rules("acme")))}
    assert published[rule["operation"]]["roles"] == ["admin"] and published[rule["operation"]]["approved"] is True


async def test_block_gate_stays_shut_after_an_edit_until_every_row_is_approved(client, admin):
    async def approve_all():
        data = await rows(client, admin)
        r = await client.post(P + "/access-rules/approve", headers=admin,
                              json={"version": data["version"], "ids": [i["id"] for i in data["items"]]})
        assert r.json() == {"applied": True}

    async def block() -> int:
        return (await client.put(P + "/settings/mode", headers=admin, json={"mode": "block"})).status_code

    await approve_all()
    assert await block() == 200
    data = await rows(client, admin)
    rule = next(i for i in data["items"] if not i["public"])
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin,
                           json={"version": data["version"], "roles": ["admin"]})
    assert r.status_code == 200 and await block() == 409  # the edit is not approved yet
    await approve_all()
    assert await block() == 200


async def test_import_is_refused_for_company_admins_and_writes_nothing(client, admin, app, redis):
    before = await redis.hgetall(keys.owner("order", "ord-1001"))
    body = {"objects": [{"type": "order", "id": "ord-1001", "owner": "u-globex-c1"},
                        {"type": "order", "id": "ord-9001", "owner": "u-acme-c1"}],
            "accounts": [{"email": "c2@acme.test", "user_id": "u-acme-c2"}]}
    r = await client.post(P + "/ownership/import", headers=admin, json=body)
    assert r.status_code == 403
    assert await redis.hgetall(keys.owner("order", "ord-1001")) == before
    assert await redis.exists(keys.owner("order", "ord-9001")) == 0
    assert "auth.role_refused" in actions(app)
    assert "c2@acme.test" not in json.dumps(app.state.store.audit_list("acme", None, 50))


async def test_startup_publishes_a_mode_so_the_gateway_serves_signed_in_requests(app, redis, keypair, token,
                                                                             monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    for company in ("acme", "globex"):
        assert await redis.hget(keys.settings(company), "mode") == "alert"
        assert "settings.mode.published" in actions(app, company)
        await redis.set(rebuild.ready_key(company), await rebuild.run_id(redis))   # as a completed rebuild leaves it (#32)
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])),
                                 base_url="http://demo_api")
    gateway = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway), base_url="http://gateway") as c:
        r = await c.get("/orders", headers={"Authorization": f"Bearer {token()}"})
        assert r.status_code == 200, r.text
    await upstream.aclose()


async def test_restart_restores_the_chosen_mode_and_never_overwrites(app, redis):
    routes_rules.save_mode(app.state.store, "acme", "block")
    await redis.delete(keys.settings("acme"))
    await redis.hset(keys.settings("globex"), "mode", "block")
    await routes_rules.on_startup(app)
    assert await redis.hget(keys.settings("acme"), "mode") == "block"      # not downgraded to alert
    assert await redis.hget(keys.settings("globex"), "mode") == "block"    # live value kept


async def test_startup_keeps_a_mode_chosen_before_the_db_record_existed(app, redis, pg):
    await redis.hset(keys.settings("acme"), "mode", "block")          # chosen before this change, no DB row
    await routes_rules.on_startup(app)
    assert pg.query("SELECT mode FROM company_mode WHERE company = 'acme'") == [("block",)]
    await redis.delete(keys.settings("acme"))                         # Redis then loses it
    await routes_rules.on_startup(app)
    assert await redis.hget(keys.settings("acme"), "mode") == "block"  # not published as alert


async def test_approve_with_a_foreign_or_missing_id_is_audited_and_applies_nothing(client, admin, app):
    items = [i for i in (await rows(client, admin))["items"] if not i["public"]]
    r = await client.post(P + "/access-rules/approve", headers=admin,
                          json={"version": 0, "ids": [items[0]["id"], 999999]})
    assert r.json() == {"applied": False}
    assert all(i["approved"] is False for i in (await rows(client, admin))["items"])
    entry = [row for row in app.state.store.audit_list("acme", None, 50) if row["action"] == "access_rule.approve.refused"]
    assert entry and entry[0]["detail"] == "missing ids: 1"


async def test_upload_declared_over_the_limit_is_413_before_parsing(client, admin, app, owner):
    r = await upload(client, owner, b"x" * (2 * 1024 * 1024))
    assert r.status_code == 413
    assert "spec.upload" not in service_actions()


async def test_edit_of_a_foreign_or_missing_rule_is_404_and_audited(client, admin, app):
    r = await client.patch(P + "/access-rules/999999", headers=admin, json={"version": 0, "roles": ["admin"]})
    assert r.status_code == 404
    assert "access_rule.edit.refused" in actions(app)


async def test_upload_without_a_declared_length_is_411(client, owner, app):
    async def body():
        yield b"x" * 1024

    headers = {**owner, "Content-Type": "multipart/form-data; boundary=b"}
    r = await client.post(P + "/specs", headers=headers, content=body())
    assert r.status_code == 411
    assert "spec.upload" not in service_actions()


async def test_startup_mode_publish_is_audited_once_and_not_repeated(app, redis):
    await redis.delete(keys.settings("acme"))
    before = actions(app, "acme").count("settings.mode.published")
    await routes_rules._publish_mode(app, "acme")
    await routes_rules._publish_mode(app, "acme")
    assert await redis.hget(keys.settings("acme"), "mode") == "alert"
    assert actions(app, "acme").count("settings.mode.published") == before + 1


async def test_repair_restores_gateway_keys_lost_while_admin_runs(app, redis):
    obj = seed.ownership_import("acme")["objects"][0]
    routes_rules.save_mode(app.state.store, "acme", "block")
    await redis.delete(keys.routes(), keys.rules("acme"), keys.settings("acme"), keys.owner(obj["type"], obj["id"]))
    await routes_rules.repair(app)
    assert await redis.hget(keys.owner(obj["type"], obj["id"]), "owner") == obj["owner"]
    assert await redis.exists(keys.routes())
    assert await redis.exists(keys.rules("acme"))
    assert await redis.hget(keys.settings("acme"), "mode") == "block"  # lost data never weakens the mode


async def test_repair_restores_only_unexpired_unrevoked_session_revocations(app, redis, pg):
    store, now = app.state.store, time.time()
    with store.transaction("acme"):
        store.audit("acme", "admin", "session.revoke", "session:s-live", "reason")
        store.audit("acme", "admin", "session.revoke", "session:s-unblocked", "reason")
        store.audit("acme", "admin", "session.unblock", "session:s-unblocked", "reason")
        store.audit("acme", "admin", "session.revoke", "session:s-expired", "reason")
    pg.backdate("session:s-expired", now - routes_timeline.SESSION_TTL - 10)
    await redis.delete(keys.routes())
    await routes_rules.repair(app)
    assert await redis.exists(keys.revoked("acme", "s-live"))
    assert await redis.ttl(keys.revoked("acme", "s-live")) > 0
    assert not await redis.exists(keys.revoked("acme", "s-unblocked"))
    assert not await redis.exists(keys.revoked("acme", "s-expired"))


def auto_revoke(store, sid: str, user: str, ts: float, company: str = "acme") -> None:
    store._apply(Event(request_id=sid, company=company, user_id=user, role="customer", session_ref=sid,
                       operation="GET /orders/{id}", decision="revoke", ts=ts).model_dump_json(), f"{sid}:{ts}")


@pytest.mark.parametrize("restore", [routes_rules.repair, routes_rules.on_startup])
async def test_automatic_revocations_and_locks_survive_redis_loss(app, redis, restore, pg):
    store, now = app.state.store, time.time()
    auto_revoke(store, "s-1", "u-locked", now - 100)
    auto_revoke(store, "s-2", "u-locked", now - 50)
    auto_revoke(store, "s-3", "u-once", now - 50)
    auto_revoke(store, "s-3", "u-once", now - 49)  # a parallel denial is not a second revocation
    auto_revoke(store, "s-old", "u-old", now - keys.REVOKE_TTL - 10)
    auto_revoke(store, "s-4", "u-cleared", now - 100)
    auto_revoke(store, "s-5", "u-cleared", now - 90)
    with store.transaction("acme"):
        store.audit("acme", "admin", "user.unblock", "user:u-cleared", "reason")
        store.audit("acme", "admin", "session.unblock", "session:s-5", "reason")
    pg.backdate("user:u-cleared", now - 10)
    pg.backdate("session:s-5", now - 10)
    await redis.flushall()
    await restore(app)
    for sid in ("s-1", "s-2", "s-3", "s-4"):
        assert 0 < await redis.ttl(keys.revoked("acme", sid)) <= keys.REVOKE_TTL
    assert not await redis.exists(keys.revoked("acme", "s-old"), keys.revoked("acme", "s-5"))
    assert 0 < await redis.ttl(keys.lock("acme", "u-locked")) <= keys.LOCK_TTL
    assert not await redis.exists(keys.lock("acme", "u-once"), keys.lock("acme", "u-old"),
                                  keys.lock("acme", "u-cleared"))
    assert not await redis.exists(keys.revoked("globex", "s-1"), keys.lock("globex", "u-locked"))


async def test_repair_leaves_healthy_redis_and_config_version_alone(app, redis):
    before = await redis.hget(keys.settings("acme"), "config_version")
    await routes_rules.repair(app)
    assert await redis.hget(keys.settings("acme"), "config_version") == before


async def test_repair_retries_a_failed_publish(app, redis):
    app.state.pending_publish.add("acme")
    await routes_rules.repair(app)
    assert app.state.pending_publish == set()
