"""#194: GET /admin/v1/blocks lists the user of a session revoked by an admin, as it does for automatic revocations.

Real admin app and real PostgreSQL (tests/pg.py), fakeredis for sessions, in process. Rows are checked with the
superuser (tests/pg.py query), so the service roles are not trusted to report on themselves.
"""
import json
import time

import httpx
import pytest

from admin import auth, routes_rules, routes_timeline
from admin.app import create_app
from admin.routes_timeline import _lift as real_lift
from common.events import Event, session_ref
from tests import pg as pgdb

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
]
SID = "sid-194"
REF = session_ref(SID)
USER = "u-acme-c194"
BLOCKS = "/admin/v1/blocks"


@pytest.fixture(autouse=True)
def real_database(pg, fake_pg, monkeypatch):
    """Revocation rows go to the real PostgreSQL of the throwaway server, as the Blocks screen reads them.
    The autouse fake (tests/pg_fake.py) is replaced here; the connection uses that server's secrets."""
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(pg.server.secrets_dir))
    monkeypatch.setenv("PGHOST", "127.0.0.1")
    monkeypatch.setenv("PGPORT", str(pg.server.port))
    monkeypatch.setattr(routes_timeline, "_lift", real_lift)


@pytest.fixture
def app(redis, pg):
    return create_app(redis=redis, **pg.dsns(), users=USERS)


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company: str, role: str) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    await app.state.redis.set(auth._key(rec["token"]), json.dumps({**rec["record"], "mfa_at": 0}), keepttl=True)
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


async def seen_session(app) -> None:
    """The gateway saw this session belong to USER, so the admin revoke has a known session to act on."""
    await routes_rules.on_startup(app)
    event = Event(id="e194", request_id="r194", company="acme", user_id=USER, role="customer", session_ref=REF,
                  operation="GET /orders/{order_id}", decision="allow", reasons=[], ts=time.time())
    app.state.store.ingest([event.model_dump_json()], "194-0")


async def test_admin_revoked_session_lists_its_user(client, app):
    await seen_session(app)
    admin = await session(app, "acme-admin", "acme", "admin")
    assert (await client.post(f"/admin/v1/sessions/{REF}/revoke", headers=admin,
                              json={"reason": "stolen"})).status_code == 204

    body = (await client.get(BLOCKS, headers=admin)).json()
    listed = [s for s in body["revoked_sessions"] if s["session_ref"] == REF]
    assert len(listed) == 1
    assert listed[0]["user_id"] == USER
    assert listed[0]["reason"] == "stolen"


async def test_admin_revoke_stores_the_user_of_the_session(client, app):
    await seen_session(app)
    admin = await session(app, "acme-admin", "acme", "admin")
    assert (await client.post(f"/admin/v1/sessions/{REF}/revoke", headers=admin,
                              json={"reason": "stolen"})).status_code == 204

    rows = pgdb.query("SELECT user_id FROM revocations WHERE company = %s AND session_ref = %s "
                      "AND lifted_at IS NULL", ("acme", REF))
    assert rows == [(USER,)]


async def test_viewer_sees_the_user_of_an_admin_revoked_session(client, app):
    await seen_session(app)
    admin = await session(app, "acme-admin", "acme", "admin")
    assert (await client.post(f"/admin/v1/sessions/{REF}/revoke", headers=admin,
                              json={"reason": "stolen"})).status_code == 204

    viewer = await session(app, "acme-viewer", "acme", "viewer")
    body = (await client.get(BLOCKS, headers=viewer)).json()
    assert [s["user_id"] for s in body["revoked_sessions"] if s["session_ref"] == REF] == [USER]
