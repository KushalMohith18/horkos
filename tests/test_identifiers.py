"""Record types for ID names and the unmapped-ID approval check (admin/routes_identifiers.py, admin/drafting.py).
In process, fakeredis."""
import json

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from admin.drafting import SpecError, draft, load_spec, unresolved
from common import keys
from common.rules import ObjectRef
from gateway import rebuild
from gateway.app import create_app as gateway_app

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "owner", "company": None, "role": "api_owner", "password": "pw-owner-1"},
]
P = "/admin/v1"
SECURED = [{"HTTPBearer": []}]
OK = {"200": {"description": "ok"}}


def _json(schema):
    return {"content": {"application/json": {"schema": schema}}}


SPEC = {"paths": {
    "/projects/{project_id}": {"get": {"security": SECURED, "responses": OK}},
    "/projects/{project_id}/tickets": {"post": {
        "security": SECURED,
        "parameters": [{"in": "query", "name": "owner_id", "schema": {"type": "string"}}],
        "requestBody": _json({"type": "object", "properties": {"widget_id": {"type": "string"}}}),
        "responses": OK}},
}}


def _rule(rules, operation):
    return next(r for r in rules if r.operation == operation)


def test_path_ids_need_a_type_or_unowned_mark():
    assert unresolved(SPEC)["path_ids"] == [{"operation": "GET /projects/{project_id}", "name": "project_id"},
                                           {"operation": "POST /projects/{project_id}/tickets", "name": "project_id"}]
    assert unresolved(SPEC, {"project_id": "project"})["path_ids"] == []
    assert unresolved(SPEC, {"project_id": None})["path_ids"] == []


def test_unmatched_query_and_body_ids_are_listed():
    found = unresolved(SPEC)["fields"]
    assert found == [{"operation": "POST /projects/{project_id}/tickets", "location": "query", "name": "owner_id"},
                     {"operation": "POST /projects/{project_id}/tickets", "location": "body", "name": "widget_id"}]
    assert unresolved(SPEC, {"owner_id": "user", "widget_id": None})["fields"] == []


def test_mapped_type_gives_object_ref():
    rule = _rule(draft(SPEC, {"project_id": "project"}), "GET /projects/{project_id}")
    assert rule.object_refs == [ObjectRef(type="project", location="path", name="project_id")]


def test_built_in_type_cannot_be_unmapped():
    spec = {"paths": {"/orders/{order_id}": {"get": {"security": SECURED, "responses": OK}}}}
    rule = _rule(draft(spec, {"order_id": None}), "GET /orders/{order_id}")
    assert rule.object_refs == [ObjectRef(type="order", location="path", name="order_id")]


def test_flow_comes_from_the_specification_and_unknown_flow_is_refused():
    def spec(flow):
        return {"paths": {"/pay": {"post": {"security": SECURED, "responses": OK, "x-horkos-flow": flow}}}}
    assert draft(spec("checkout"))[0].flow == "checkout"
    for bad in ("bogus", ["checkout"], 1):
        with pytest.raises(SpecError):
            draft(spec(bad))


# Endpoints. The demo route table and rows are replaced with SPEC's, as if the platform had started from it.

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
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


@pytest.fixture
async def owner(app):
    return await session(app, "owner", None, "api_owner")


def actions(app):
    return [row["action"] for row in app.state.store.audit_list("acme", None, 500)]


async def approve_all(client, headers):
    table = (await client.get(P + "/access-rules", headers=headers)).json()
    return await client.post(P + "/access-rules/approve", headers=headers,
                             json={"version": table["version"], "ids": [i["id"] for i in table["items"]]})


async def put(client, headers, name, body):
    return await client.put(f"{P}/identifiers/{name}", headers=headers, json={"company": "acme", **body})


@pytest.mark.parametrize("body", [{"type": "project"}, {"unowned": True}])
async def test_approval_is_refused_until_the_path_id_is_mapped_or_unowned(client, admin, owner, app, body):
    r = await approve_all(client, admin)
    assert r.status_code == 422 and "project_id" in r.json()["error"]
    assert "access_rule.approve.refused" in actions(app) and "access_rule.approve" not in actions(app)
    assert (await put(client, owner, "project_id", body)).status_code == 200
    assert (await approve_all(client, admin)).json() == {"applied": True}


async def test_public_path_ids_do_not_block_the_demo_approval(pg):
    app = create_app(redis=fakeredis.FakeAsyncRedis(decode_responses=True), **pg.dsns(),
                     users=USERS)
    await routes_rules.on_startup(app)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as client:
        assert (await approve_all(client, await session(app, "acme-admin", "acme", "admin"))).status_code == 200


async def test_after_mapping_another_users_project_is_refused_at_the_gateway(client, admin, owner, redis, keypair, token,
                                                                             monkeypatch):
    assert (await put(client, owner, "project_id", {"type": "project"})).status_code == 200
    assert (await approve_all(client, admin)).status_code == 200
    await redis.hset(keys.owner("project", "p1"), mapping={"company": "acme", "owner": "u1"})
    await redis.hset(keys.settings("acme"), "mode", "block")
    await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))   # the durable-state rebuild marker (#32)
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
                                 base_url="http://backend")
    gw = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw), base_url="http://gateway") as c:
        async def get(user):
            return await c.get("/projects/p1", headers={"Authorization": f"Bearer {token(user=user)}"})
        own, other = await get("u1"), await get("u2")
    assert own.status_code == 200 and other.status_code == 403


async def test_mapping_is_the_companys_own(client, admin, owner, app, redis):
    routes = await redis.get(keys.routes())
    globex = await redis.get(keys.rules("globex"))
    assert (await put(client, owner, "project_id", {"type": "project"})).status_code == 200
    assert await redis.get(keys.routes()) == routes and await redis.get(keys.rules("globex")) == globex
    other = await session(app, "globex-admin", "globex", "admin")
    assert (await client.get(P + "/identifiers", headers=other)).json()["names"] == []
    assert (await approve_all(client, other)).status_code == 422


async def test_removing_a_mapped_check_needs_approval(client, admin, owner, redis):
    await put(client, owner, "project_id", {"type": "project"})
    await approve_all(client, admin)
    stale = (await client.get(P + "/access-rules", headers=admin)).json()["version"]
    await put(client, owner, "project_id", {"unowned": True})
    published = json.loads(await redis.get(keys.rules("acme")))
    assert all(r["object_refs"] for r in published if "{project_id}" in r["path"])  # approved version stays
    r = await client.post(P + "/access-rules/approve", headers=admin, json={"version": stale, "ids": [1]})
    assert r.status_code == 409


async def test_mapping_needs_admin_and_fresh_second_factor(client, app):
    for user, role, fresh in (("acme-viewer", "viewer", True), ("acme-admin", "admin", False)):
        headers = await session(app, user, "acme", role, fresh)
        assert (await put(client, headers, "project_id", {"unowned": True})).status_code == 403
    assert "identifier.map" not in actions(app)


async def test_invalid_mappings_are_refused(client, admin, owner):
    for name, body in [("order_id", {"type": "x"}), ("project_id", {"type": "x", "unowned": True}),
                       ("project_id", {}), ("1project-id", {"type": "project"}), ("project_id", {"type": "Bad Type"}),
                       ("project_id", {"type": "project", "company": "nowhere"})]:
        assert (await put(client, owner, name, body)).status_code == 422, (name, body)


async def test_plain_path_parameter_names_can_be_mapped(client, admin, owner):
    assert (await put(client, owner, "id", {"type": "project"})).status_code == 200
    assert (await put(client, owner, "orderId", {"type": "order"})).status_code == 200


async def test_path_parameter_names_with_a_dash_can_be_mapped(client, admin, owner):
    assert (await put(client, owner, "order-id", {"type": "order"})).status_code == 200
    assert (await client.get(P + "/identifiers", headers=admin)).json()["names"] == [
        {"name": "order-id", "type": "order"}]


async def test_listing_audit_and_broken_upload(client, admin, owner, app):
    assert (await put(client, owner, "project_id", {"type": "project"})).status_code == 200
    before = (await client.get(P + "/access-rules", headers=admin)).json()
    r = await client.post(P + "/specs", headers=owner, files={"file": ("s.json", b"{broken", "application/json")})
    assert r.status_code == 422
    assert (await client.get(P + "/access-rules", headers=admin)).json() == before
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    body = (await client.get(P + "/identifiers", headers=viewer)).json()
    assert body["names"] == [{"name": "project_id", "type": "project"}] and body["path_ids"] == []
    assert [f["name"] for f in body["fields"]] == ["owner_id", "widget_id"]
    assert "identifier.map" in actions(app)


async def test_admin_writes_need_a_session(client):
    assert (await client.put(P + "/identifiers/project_id", json={"unowned": True})).status_code == 401


async def test_upload_adds_the_check_for_a_new_field_with_a_mapped_name(client, admin, owner):
    assert (await put(client, owner, "extra_id", {"type": "project"})).status_code == 200
    spec = json.loads(json.dumps(SPEC))
    body = spec["paths"]["/projects/{project_id}/tickets"]["post"]["requestBody"]["content"]["application/json"]
    body["schema"]["properties"]["extra_id"] = {"type": "string"}
    r = await client.post(P + "/specs", headers=owner, files={"file": ("s.json", json.dumps(spec), "application/json")})
    assert r.status_code == 200
    assert (await client.post(P + "/specs/publish", headers=owner,
                              json={"version": r.json()["version"], "confirm": []})).status_code == 200
    rows = (await client.get(P + "/access-rules", headers=admin)).json()["items"]
    row = next(i for i in rows if i["operation"] == "POST /projects/{project_id}/tickets")
    assert [ref["name"] for ref in row["object_refs"]] == ["extra_id"] and row["approved"] is False


def test_gateway_matches_a_dash_path_parameter_by_its_spec_name():
    from common.rules import Rule
    from gateway import routing
    rule = Rule(operation="GET /orders/{order-id}", method="GET", path="/orders/{order-id}", roles=["customer"])
    table = routing.compile_table([rule])
    assert routing.match(table, "GET", "/orders/o-1") == (rule, {"order-id": "o-1"})
    assert routing.match(table, "GET", "/orders/o.1")[0] is None


@pytest.mark.parametrize("ids, status", [(["p1"], 200), (["p1", "p2"], 403), (["p1", ["p1"]], 403)])
async def test_gateway_checks_every_item_of_a_top_level_array_body(redis, keypair, token, monkeypatch, ids, status):
    from common.rules import Rule
    rule = Rule(operation="POST /bulk", method="POST", path="/bulk", roles=["customer"], approved=True,
                object_refs=[ObjectRef(type="project", location="body", name="[].project_id")])
    await redis.set(keys.routes(), json.dumps([rule.model_dump()]))
    await redis.set(keys.rules("acme"), json.dumps([rule.model_dump()]))
    await redis.hset(keys.settings("acme"), "mode", "block")
    await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))   # the durable-state rebuild marker (#32)
    for id_, owner in (("p1", "u1"), ("p2", "u2")):
        await redis.hset(keys.owner("project", id_), mapping={"company": "acme", "owner": owner})
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
                                 base_url="http://backend")
    gw = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw), base_url="http://gateway") as c:
        r = await c.post("/bulk", json=[{"project_id": i} for i in ids],
                         headers={"Authorization": f"Bearer {token(user='u1')}"})
    assert r.status_code == status


async def test_owner_names_the_company_and_only_a_known_company_is_mapped(client, owner, app):
    r = await client.put(P + "/identifiers/project_id", headers=owner, json={"type": "project"})
    assert r.status_code == 422, r.text  # the company is required on this route
    assert (await put(client, owner, "project_id", {"type": "project", "company": "nowhere"})).status_code == 422
    assert (await put(client, owner, "project_id", {"type": "project", "company": "globex"})).status_code == 200
    globex = [row["actor"] for row in app.state.store.audit_list("globex", None, 50) if row["action"] == "identifier.map"]
    assert globex == ["owner"]  # the API owner is the actor in the named company's log
    assert "identifier.map" not in actions(app)  # acme's log is untouched


async def test_owner_mapping_needs_a_fresh_second_factor(client, app):
    headers = await session(app, "owner", None, "api_owner", fresh=False)
    assert (await put(client, headers, "project_id", {"type": "project"})).status_code == 403
