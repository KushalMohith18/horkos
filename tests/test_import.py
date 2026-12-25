"""User and owner import by the API owner only, with preview (issue #42, decision D9, contracts section 11).

In process, fakeredis and the throwaway Postgres from conftest. Import is POST /admin/v1/ownership/import with
{objects:[{type,id,owner,company}], accounts:[{email,user_id,company}]}, and ?dry_run=1 previews without writing.
Every row names its company and writes only for that company. The response is {imported, rejected:[{row, reason}]}.
Assumed contract, not yet in docs/contracts.md: the product owner of this route confirms the body shape.
"""
import json

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common import keys, seed

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "api-owner", "company": None, "role": "api_owner", "password": "pw-api-owner-1"},
]
P = "/admin/v1"
IMPORT = P + "/ownership/import"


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
async def acme_admin(app):
    return await session(app, "acme-admin", "acme", "admin")


def seeded_order(company: str) -> dict:
    """An order the demo already owns, so a conflicting row is a real conflict."""
    return next(o for o in seed.ownership_import(company)["objects"] if o["type"] == "order")


def row(company: str, id_: str, owner: str, type_: str = "order") -> dict:
    return {"type": type_, "id": id_, "owner": owner, "company": company}


async def import_(client, headers, objects=(), accounts=(), dry_run: bool = False):
    query = "?dry_run=1" if dry_run else ""
    return await client.post(IMPORT + query, headers=headers,
                             json={"objects": list(objects), "accounts": list(accounts)})


async def test_company_admin_gets_403_and_nothing_is_written(client, acme_admin, app, redis):
    r = await import_(client, acme_admin, [row("acme", "ord-new-1", seed.ownership_import("acme")["objects"][0]["owner"])])

    assert r.status_code == 403
    assert await redis.exists(keys.owner("order", "ord-new-1")) == 0
    assert "auth.role_refused" in [a["action"] for a in app.state.store.audit_list("acme", None, 500)]


async def test_stale_api_owner_code_is_403_and_nothing_is_written(client, app, redis):
    stale = await session(app, "api-owner", None, "api_owner", fresh=False)

    r = await import_(client, stale, [row("acme", "ord-new-2", "u-acme-c1")])

    assert r.status_code == 403
    assert await redis.exists(keys.owner("order", "ord-new-2")) == 0


async def test_dry_run_writes_nothing_and_reports_the_conflict(client, owner, redis):
    existing = seeded_order("acme")
    before = await redis.hgetall(keys.owner("order", existing["id"]))

    r = await import_(client, owner, [row("acme", "ord-new-3", "u-acme-c1"),
                                      row("acme", existing["id"], "u-other-user")], dry_run=True)

    assert r.status_code == 200
    body = r.json()
    assert len(body["rejected"]) == 1 and existing["id"] in json.dumps(body["rejected"][0])
    assert await redis.exists(keys.owner("order", "ord-new-3")) == 0
    assert await redis.hgetall(keys.owner("order", existing["id"])) == before


async def test_existing_owner_is_never_overwritten(client, owner, redis):
    existing = seeded_order("acme")
    before = await redis.hgetall(keys.owner("order", existing["id"]))

    r = await import_(client, owner, [row("acme", existing["id"], "u-other-user")])

    assert r.status_code == 200
    assert len(r.json()["rejected"]) == 1
    assert await redis.hgetall(keys.owner("order", existing["id"])) == before


async def test_unknown_user_or_company_is_rejected_and_nothing_written(client, owner, redis):
    r = await import_(client, owner, [row("acme", "ord-new-4", "u-ghost-999"),
                                      row("nope-co", "ord-new-5", "u-acme-c1")])

    assert r.status_code == 200
    assert r.json()["imported"] == 0
    assert len(r.json()["rejected"]) == 2
    assert await redis.exists(keys.owner("order", "ord-new-4")) == 0
    assert await redis.exists(keys.owner("order", "ord-new-5")) == 0


async def test_each_row_writes_only_for_the_company_it_names(client, owner, redis):
    r = await import_(client, owner, [row("globex", "ord-new-6", "u-globex-c1")])

    assert r.status_code == 200 and r.json()["imported"] == 1
    assert await redis.hget(keys.owner("order", "ord-new-6"), "company") == "globex"
    assert await redis.hget(keys.owner("order", "ord-new-6"), "owner") == "u-globex-c1"


async def test_owner_named_only_by_a_rejected_account_is_refused(client, owner, redis):
    taken = seed.ownership_import("acme")["accounts"][0]  # its email is already mapped, so this row is rejected
    claim = {"email": taken["email"], "user_id": "u-acme-ghost", "company": "acme"}

    r = await import_(client, owner, [row("acme", "ord-new-8", "u-acme-ghost")], accounts=[claim])

    assert r.status_code == 200
    assert sorted(x["reason"] for x in r.json()["rejected"]) == ["already mapped", "owner not known for this company"]
    assert await redis.exists(keys.owner("order", "ord-new-8")) == 0
    assert await redis.hget(keys.account(taken["email"]), "user_id") != "u-acme-ghost"


async def test_valid_import_is_audited_for_the_company_it_names(client, owner, app):
    r = await import_(client, owner, [row("globex", "ord-new-7", "u-globex-c1")])

    assert r.status_code == 200
    assert "ownership.import" in [a["action"] for a in app.state.store.audit_list("globex", None, 500)]
