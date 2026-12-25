"""Specification draft and publish: field split between API owner and company admin (issue #41, contracts section 11).

In process, fakeredis and the throwaway Postgres from conftest. Upload only drafts, as the API owner. Publish is
POST /admin/v1/specs/publish {version, confirm}: confirm lists every newly public operation, every removed
operation as `removed: <operation>`, and every surviving operation that loses or retypes a record check.
"""
import json
from pathlib import Path

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common import keys

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "api-owner", "company": None, "role": "api_owner", "password": "pw-api-owner-1"},
]
P = "/admin/v1"
DEMO = Path(__file__).resolve().parents[1] / "specs" / "demo-openapi.json"
PUBLIC_STATUS = {"get": {"security": [], "responses": {"200": {"description": "ok"}}}}
COMPANIES = ("acme", "globex")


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


async def session(app, username: str, company, role: str, fresh: bool = True) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    if not fresh:
        await app.state.redis.set(auth._key(rec["token"]), json.dumps({**rec["record"], "mfa_at": 0}), keepttl=True)
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def owner(app):
    return await session(app, "api-owner", None, "api_owner")


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


def demo() -> dict:
    return json.loads(DEMO.read_bytes())


def upload(client, headers, spec: dict):
    return client.post(P + "/specs", headers=headers,
                       files={"file": ("spec.json", json.dumps(spec).encode(), "application/json")})


def publish(client, headers, version: int, confirm: list[str]):
    return client.post(P + "/specs/publish", headers=headers, json={"version": version, "confirm": confirm})


async def map_name(client, owner, name: str, type_: str | None = None, unowned: bool = False) -> None:
    for company in COMPANIES:
        body = {"company": company, "type": type_, "unowned": unowned}
        assert (await client.put(f"{P}/identifiers/{name}", headers=owner, json=body)).status_code == 200


async def map_demo_ids(client, owner) -> None:
    """The demo's public operations carry ID names no company has mapped; the API owner marks them unowned."""
    await map_name(client, owner, "product_id", unowned=True)
    await map_name(client, owner, "challenge_id", unowned=True)


def with_public_status(spec: dict) -> dict:
    spec = json.loads(json.dumps(spec))
    spec["paths"]["/status"] = PUBLIC_STATUS
    return spec


def without_path(spec: dict, path: str) -> dict:
    spec = json.loads(json.dumps(spec))
    del spec["paths"][path]
    return spec


async def published_routes(redis) -> str:
    return await redis.get(keys.routes())


def service_actions(pg) -> list[str]:
    return [row[0] for row in pg.query("SELECT action FROM audit_log WHERE company IS NULL ORDER BY id")]


def actions(app, company: str) -> list[str]:
    return [row["action"] for row in app.state.store.audit_list(company, None, 500)]


async def test_upload_is_a_draft_and_changes_nothing_the_gateway_enforces(client, owner, app, redis, pg):
    routes_before = await published_routes(redis)
    rules_before = await redis.get(keys.rules("acme"))

    r = await upload(client, owner, without_path(with_public_status(demo()), "/products"))

    assert r.status_code == 200
    body = r.json()
    assert "GET /status" in body["added"]
    assert "GET /products" in body["removed"]
    assert body["version"] == 1
    assert await published_routes(redis) == routes_before
    assert await redis.get(keys.rules("acme")) == rules_before
    assert "spec.upload" in service_actions(pg)


async def test_company_admin_cannot_upload_and_the_refusal_is_audited(client, admin, app, redis):
    routes_before = await published_routes(redis)

    r = await upload(client, admin, with_public_status(demo()))

    assert r.status_code == 403
    assert await published_routes(redis) == routes_before
    assert "auth.role_refused" in actions(app, "acme")


async def test_publish_without_confirming_the_new_public_op_is_refused(client, owner, app, redis):
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200
    routes_before = await published_routes(redis)

    r = await publish(client, owner, version=1, confirm=[])

    assert r.status_code == 422
    assert await published_routes(redis) == routes_before


async def test_publish_without_confirming_the_removed_op_is_refused(client, owner, app, redis):
    spec = without_path(with_public_status(demo()), "/products")
    assert (await upload(client, owner, spec)).status_code == 200
    routes_before = await published_routes(redis)

    r = await publish(client, owner, version=1, confirm=["GET /status"])  # the removed operation is not confirmed

    assert r.status_code == 422
    assert "removed: GET /products" in r.json()["error"]
    assert await published_routes(redis) == routes_before


async def test_publish_with_every_confirmation_applies_and_audits_each_company(client, owner, app, redis, pg):
    await map_demo_ids(client, owner)
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200

    r = await publish(client, owner, version=1, confirm=["GET /status"])

    assert r.status_code == 200
    routes = json.loads(await published_routes(redis))
    status = next(route for route in routes if route["operation"] == "GET /status")
    assert status["public"] is True
    for company in COMPANIES:
        assert "spec.publish" in actions(app, company), company


async def test_a_second_publish_of_the_same_draft_is_409(client, owner, app):
    await map_demo_ids(client, owner)
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200
    assert (await publish(client, owner, version=1, confirm=["GET /status"])).status_code == 200

    assert (await publish(client, owner, version=1, confirm=["GET /status"])).status_code == 409


async def test_publish_of_a_replaced_draft_with_the_old_version_is_409(client, owner, app):
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200
    assert (await upload(client, owner, demo())).status_code == 200  # version 2 replaces version 1

    assert (await publish(client, owner, version=1, confirm=["GET /status"])).status_code == 409


async def test_company_admin_cannot_publish_and_gateway_is_untouched(client, owner, admin, app, redis):
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200
    routes_before = await published_routes(redis)

    r = await publish(client, admin, version=1, confirm=["GET /status"])

    assert r.status_code == 403
    assert await published_routes(redis) == routes_before


async def test_publish_needs_a_fresh_api_owner_code(client, app, redis):
    stale_owner = await session(app, "api-owner", None, "api_owner", fresh=False)
    owner = await session(app, "api-owner", None, "api_owner")
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200
    routes_before = await published_routes(redis)

    r = await publish(client, stale_owner, version=1, confirm=["GET /status"])

    assert r.status_code == 403
    assert await published_routes(redis) == routes_before


async def test_publish_with_a_stale_version_is_409(client, owner, app):
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200

    r = await publish(client, owner, version=99, confirm=["GET /status"])

    assert r.status_code == 409


async def test_unmapped_path_id_on_a_public_operation_blocks_publish_until_mapped(client, owner, app, redis):
    spec = demo()
    spec["paths"]["/lookup/{thing_id}"] = {"get": {"security": [], "parameters": [
        {"name": "thing_id", "in": "path", "required": True, "schema": {"type": "string"}}],
        "responses": {"200": {"description": "ok"}}}}
    await map_demo_ids(client, owner)
    assert (await upload(client, owner, spec)).status_code == 200
    routes_before = await published_routes(redis)

    r = await publish(client, owner, version=1, confirm=["GET /lookup/{thing_id}"])

    assert r.status_code == 422  # the API owner must decide: map the ID or mark it unowned first
    assert "thing_id" in r.json()["error"]
    assert await published_routes(redis) == routes_before
    await map_name(client, owner, "thing_id", unowned=True)
    assert (await publish(client, owner, version=1, confirm=["GET /lookup/{thing_id}"])).status_code == 200


async def test_republishing_the_same_spec_keeps_an_approved_private_row(client, owner, admin, app, redis):
    await map_demo_ids(client, owner)
    full = with_public_status(demo())
    for spec, confirm in ((without_path(full, "/me"), ["GET /status", "removed: GET /me", "removed: PATCH /me"]),
                                  (full, ["GET /status"])):
        version = (await upload(client, owner, spec)).json()["version"]  # drop GET /me, then publish it again: it is added
        r = await publish(client, owner, version=version, confirm=confirm)
        assert r.status_code == 200, r.text
    await approve_one(client, admin, "GET /me")  # a normal, private operation, so its drafted sensitivity is not forced
    version = (await upload(client, owner, full)).json()["version"]

    assert (await publish(client, owner, version=version, confirm=["GET /status"])).status_code == 200

    me = next(i for i in await items(client, admin) if i["operation"] == "GET /me")
    assert me["change"] == "unchanged" and me["approved"] is True


async def test_company_admin_cannot_edit_api_owner_fields(client, admin, app):
    rows = await client.get(P + "/access-rules", headers=admin)
    rule = next(i for i in rows.json()["items"] if not i["public"] and "/admin/" not in i["path"])
    for field, value in (("flow", "payment_webhook"), ("path", "/other"), ("operation", "GET /other"),
                         ("public", True), ("sensitivity", "public_read")):
        r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=admin, json={"version": 0, field: value})
        assert r.status_code == 422, field


async def items(client, headers) -> list[dict]:
    r = await client.get(P + "/access-rules", headers=headers)
    assert r.status_code == 200
    return r.json()["items"]


async def approve_one(client, headers, operation: str) -> None:
    rows = await client.get(P + "/access-rules", headers=headers)
    row = next(i for i in rows.json()["items"] if i["operation"] == operation)
    r = await client.post(P + "/access-rules/approve", headers=headers,
                          json={"version": rows.json()["version"], "ids": [row["id"]]})
    assert r.json() == {"applied": True}


async def test_route_change_keeps_the_company_fields_and_leaves_the_row_pending(client, owner, admin, app, redis):
    await map_demo_ids(client, owner)
    before = await client.get(P + "/access-rules", headers=admin)
    row = next(i for i in before.json()["items"] if i["operation"] == "GET /orders/{order_id}")
    r = await client.patch(f"{P}/access-rules/{row['id']}", headers=admin,
                           json={"version": before.json()["version"], "rate_limit_per_min": 60})
    assert r.status_code == 200
    await approve_one(client, admin, "GET /orders/{order_id}")
    spec = demo()
    spec["paths"]["/orders/{order_id}"]["get"]["parameters"] = [
        {"name": "invoice_id", "in": "query", "schema": {"type": "string"}}]  # a new record check: not a confirmation
    assert (await upload(client, owner, spec)).status_code == 200

    r = await publish(client, owner, version=1, confirm=[])

    assert r.status_code == 200
    after = next(i for i in await items(client, admin) if i["operation"] == "GET /orders/{order_id}")
    assert after["rate_limit_per_min"] == 60  # the company's own setting survives the route change
    assert after["change"] == "changed" and after["approved"] is False


async def test_public_to_private_drops_the_old_approval(client, owner, admin, app, redis):
    await map_demo_ids(client, owner)
    await approve_one(client, admin, "GET /products")
    before = json.loads(await redis.get(keys.rules("acme")))
    assert next(r for r in before if r["operation"] == "GET /products")["public"] is True
    spec = demo()
    spec["paths"]["/products"]["get"]["security"] = [{"bearer": []}]  # public to private
    assert (await upload(client, owner, spec)).status_code == 200

    assert (await publish(client, owner, version=1, confirm=[])).status_code == 200

    now = next(r for r in json.loads(await redis.get(keys.rules("acme"))) if r["operation"] == "GET /products")
    assert now["public"] is False and now["approved"] is False  # the public-era approval is not reused


async def test_removed_record_check_needs_its_own_confirmation(client, owner, redis):
    await map_demo_ids(client, owner)
    await map_name(client, owner, "thing_id", type_="order")
    with_check = demo()
    with_check["paths"]["/lookup"] = {"get": {"security": [{"bearer": []}], "parameters": [
        {"name": "thing_id", "in": "query", "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}}
    assert (await upload(client, owner, with_check)).status_code == 200
    assert (await publish(client, owner, version=1, confirm=[])).status_code == 200
    without_check = json.loads(json.dumps(with_check))
    del without_check["paths"]["/lookup"]["get"]["parameters"]
    assert (await upload(client, owner, without_check)).status_code == 200

    assert (await publish(client, owner, version=2, confirm=[])).status_code == 422
    assert (await publish(client, owner, version=2, confirm=["removed: GET /lookup"])).status_code == 200


async def test_publish_is_all_or_nothing_across_companies(client, owner, admin, app, redis, monkeypatch):
    await map_demo_ids(client, owner)
    assert (await upload(client, owner, with_public_status(demo()))).status_code == 200
    routes_before = await published_routes(redis)
    real_apply, calls = routes_rules._apply, []

    def fail_second_company(c, company, spec, ceilings):
        calls.append(company)
        if len(calls) == 2:
            raise RuntimeError("disk full")
        real_apply(c, company, spec, ceilings)

    monkeypatch.setattr(routes_rules, "_apply", fail_second_company)
    with pytest.raises(RuntimeError):
        await publish(client, owner, version=1, confirm=["GET /status"])
    monkeypatch.setattr(routes_rules, "_apply", real_apply)

    assert await published_routes(redis) == routes_before
    assert "GET /status" not in [i["operation"] for i in await items(client, admin)]  # acme's rows did not change
    assert (await publish(client, owner, version=1, confirm=["GET /status"])).status_code == 200  # the draft survived
