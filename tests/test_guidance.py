"""Suggestions per denial reason and rule templates (admin/guidance.py, admin/routes_guidance.py). In process, fakeredis."""
import json

import fakeredis
import httpx
import pytest

from admin import auth, guidance, routes_rules
from admin.app import create_app
from common.reasons import Reason

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
]
P = "/admin/v1"
NO_AI_ATTRIBUTION = tuple(w.lower() for w in ("cl" + "aude", "anthro" + "pic", "ai assistant", "ai model", "ai agent"))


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


async def session(app, username: str, company: str, role: str) -> dict:
    """A server-side session with a fresh second factor."""
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


async def access_rows(client, headers) -> dict:
    r = await client.get(P + "/access-rules", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def admin_any_object_row(body: dict) -> dict:
    """A company row that the admin template switches off (it is on in the seeded draft)."""
    return next(i for i in body["items"] if i["admin_any_object"] and not i["public"])


# --- every denial reason has a suggestion -------------------------------------------------------

def test_every_reason_code_has_a_non_empty_suggestion_without_ai_attribution():
    assert set(guidance.SUGGESTIONS) == set(Reason)
    for code, text in guidance.SUGGESTIONS.items():
        assert text.strip(), code
        assert not any(word in text.lower() for word in NO_AI_ATTRIBUTION), code


async def test_reasons_endpoint_returns_a_suggestion_for_every_code(client, admin):
    r = await client.get(P + "/guidance/reasons", headers=admin)
    assert r.status_code == 200, r.text
    items = {item["code"]: item for item in r.json()["items"]}
    assert set(items) == {code.value for code in Reason}
    assert all(item["suggestion"].strip() and item["message"].strip() for item in items.values())


# --- applying a template only creates an unapproved draft ---------------------------------------

def test_every_template_is_a_tightening_edit_with_known_fields():
    allowed = {"admin_any_object", "rate_limit_per_min", "roles"}
    assert guidance.TEMPLATES, "at least one template"
    for template in guidance.TEMPLATES:
        assert set(template["edits"]) <= allowed, template["id"]


async def test_applying_a_template_leaves_the_row_unapproved_and_audited(client, app, admin):
    before = await access_rows(client, admin)
    row = admin_any_object_row(before)
    r = await client.post(f"{P}/guidance/templates/no-admin-any-object/apply", headers=admin,
                          json={"version": before["version"], "rule_id": row["id"]})
    assert r.status_code == 200, r.text

    after = await access_rows(client, admin)
    changed = next(i for i in after["items"] if i["id"] == row["id"])
    assert changed["admin_any_object"] is False
    assert changed["approved"] is False
    assert after["version"] == before["version"] + 1

    edits = [e for e in app.state.store.audit_list("acme", None, 500) if e["action"] == "access_rule.edit"]
    assert edits and json.loads(edits[0]["detail"]) == {"admin_any_object": False}


async def test_applying_a_template_with_a_stale_version_is_refused(client, admin):
    before = await access_rows(client, admin)
    row = admin_any_object_row(before)
    r = await client.post(f"{P}/guidance/templates/no-admin-any-object/apply", headers=admin,
                          json={"version": before["version"] - 1, "rule_id": row["id"]})
    assert r.status_code == 409


async def test_unknown_template_is_not_found(client, admin):
    before = await access_rows(client, admin)
    r = await client.post(f"{P}/guidance/templates/does-not-exist/apply", headers=admin,
                          json={"version": before["version"], "rule_id": before["items"][0]["id"]})
    assert r.status_code == 404


async def test_viewer_cannot_apply_a_template(client, app, admin):
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    before = await access_rows(client, admin)
    row = admin_any_object_row(before)
    r = await client.post(f"{P}/guidance/templates/no-admin-any-object/apply", headers=viewer,
                          json={"version": before["version"], "rule_id": row["id"]})
    assert r.status_code == 403
    assert (await access_rows(client, admin))["version"] == before["version"]


async def test_another_company_cannot_apply_a_template_to_this_company_row(client, app, admin):
    globex = await session(app, "globex-admin", "globex", "admin")
    before = await access_rows(client, admin)
    row = admin_any_object_row(before)
    r = await client.post(f"{P}/guidance/templates/no-admin-any-object/apply", headers=globex,
                          json={"version": before["version"], "rule_id": row["id"]})
    assert r.status_code == 404      # same answer as a missing id: no cross-company disclosure
    assert (await access_rows(client, admin))["version"] == before["version"]
