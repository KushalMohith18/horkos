"""API owner role and account management (#40), through the admin API with real sign-in and PostgreSQL (tests/pg.py).

Covers the success criteria of #40:
- the API owner is refused on company events, timeline, summary and settings;
- company admins and viewers are refused on account endpoints, and nobody changes their own role;
- every account change needs a fresh code, and reset or disable ends the target's sessions at once;
- account changes appear in the affected company's audit view.

Account route paths and audit action names are not in docs/contracts.md yet (#40 asks for them there).
ACCOUNTS and the "account." action prefix below are the assumed names; change them only with the contract.
"""
import httpx
import pytest
from cryptography.fernet import Fernet

from admin import mfa
from admin.app import create_app
from tests import pg

P = "/admin/v1"
ACCOUNTS = P + "/accounts"
COOKIE = "__Host-horkos_session"
BASE = "https://admin.test"

USERS = [
    {"username": "ops-owner", "company": None, "role": "api_owner", "password": "pw-owner-1", "setup_code": "setup-o"},
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1", "setup_code": "setup-a"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-viewer-1",
     "setup_code": "setup-v"},
]
SEEDED = {u["username"]: u["password"] for u in USERS}
SETUP = {u["username"]: u["setup_code"] for u in USERS}
NEW = {"ops-owner": "owner-password-new-1", "acme-admin": "admin-password-new-1",
       "acme-viewer": "viewer-password-new-1"}


class Clock:
    def __init__(self, now: int):
        self.now = now

    def time(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch):
    from admin import auth

    c = Clock(1_900_000_010)
    monkeypatch.setattr(auth, "time", c)
    monkeypatch.setattr(mfa, "time", c)
    return c


@pytest.fixture
def app(pg, clock, tmp_path, monkeypatch):
    import fakeredis

    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    (tmp_path / "admin_mfa_key").write_bytes(Fernet.generate_key())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    return create_app(redis=fakeredis.FakeAsyncRedis(decode_responses=True), **pg.dsns(), users=USERS)


def _code(secret: str, clock: Clock, offset: int = 0) -> str:
    return mfa._code(secret, clock.now // mfa.STEP + offset)


def _client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE)


async def open_session(app, clock, username: str):
    """First sign-in: seeded password, new password, TOTP enrolment. Returns (client, secret, csrf token)."""
    client = _client(app)
    r = await client.post(P + "/auth/login", json={"username": username, "password": SEEDED[username]})
    assert r.json() == {"next": "password"}, r.text
    r = await client.post(P + "/auth/password", json={"new_password": NEW[username], "setup_code": SETUP[username]})
    assert r.json() == {"next": "enroll"}, r.text
    secret = (await client.post(P + "/auth/mfa/enroll")).json()["secret"]
    r = await client.post(P + "/auth/mfa/enroll/confirm", json={"code": _code(secret, clock)})
    assert r.status_code == 200, r.text
    return client, secret, r.json()["csrf_token"]


async def fresh(client, secret: str, clock: Clock, csrf: str) -> None:
    """A fresh code, from the next time step, so the step is not a replay."""
    clock.now += mfa.STEP
    r = await client.post(P + "/auth/step-up", json={"code": _code(secret, clock)}, headers=_csrf(csrf))
    assert r.status_code == 204, r.text


def _csrf(token: str) -> dict:
    return {"X-CSRF-Token": token}


async def test_api_owner_is_refused_on_company_events_timeline_summary_and_settings(app, clock):
    owner, _, csrf = await open_session(app, clock, "ops-owner")

    reads = [P + "/events", P + "/events/evt-1", P + "/timeline", P + "/summary", P + "/settings"]
    for path in reads:
        r = await owner.get(path)
        assert r.status_code == 403, (path, r.text)
        assert "items" not in r.text and "buckets" not in r.text and "mode" not in r.text

    r = await owner.put(P + "/settings/mode", json={"mode": "block"}, headers=_csrf(csrf))
    assert r.status_code == 403, r.text


@pytest.mark.parametrize("username", ["acme-admin", "acme-viewer"])
async def test_company_admin_and_viewer_are_refused_on_account_endpoints(app, clock, username):
    client, secret, csrf = await open_session(app, clock, username)
    await fresh(client, secret, clock, csrf)  # a fresh code does not make a company user an API owner

    assert (await client.get(ACCOUNTS)).status_code == 403
    assert (await client.post(ACCOUNTS, json={"username": "new-user", "company": "acme", "role": "viewer"},
                              headers=_csrf(csrf))).status_code == 403
    assert (await client.patch(ACCOUNTS + "/acme-viewer", json={"role": "admin"},
                               headers=_csrf(csrf))).status_code == 403
    assert (await client.post(ACCOUNTS + "/acme-viewer/reset", headers=_csrf(csrf))).status_code == 403
    assert (await client.post(ACCOUNTS + "/acme-viewer/disable", headers=_csrf(csrf))).status_code == 403


async def test_api_owner_cannot_change_own_role(app, clock):
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)

    r = await owner.patch(ACCOUNTS + "/ops-owner", json={"role": "viewer"}, headers=_csrf(csrf))
    assert r.status_code == 403, r.text
    assert (await owner.get(P + "/auth/me")).json()["role"] == "api_owner"


async def test_account_change_without_fresh_code_is_refused(app, clock):
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)
    clock.now += mfa.FRESH_SECONDS + 1  # the step-up is now stale

    r = await owner.patch(ACCOUNTS + "/acme-viewer", json={"role": "admin"}, headers=_csrf(csrf))
    assert r.status_code == 403, r.text
    assert "fresh code required" in r.text
    assert (await owner.get(P + "/auth/me")).status_code == 200


async def test_reset_ends_the_target_sessions_at_once_and_forces_password_again(app, clock):
    admin, _, _ = await open_session(app, clock, "acme-admin")
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    assert (await admin.get(P + "/auth/me")).status_code == 200
    await fresh(owner, secret, clock, csrf)

    r = await owner.post(ACCOUNTS + "/acme-admin/reset", headers=_csrf(csrf))
    assert r.status_code == 200, r.text  # docs/contracts.md: one-time setup code is returned
    setup_code = r.json()["setup_code"]
    assert setup_code

    assert (await admin.get(P + "/auth/me")).status_code == 401
    assert (await admin.get(P + "/events")).status_code == 401
    # The old password is revoked at once: it gets 401, and the setup code is the password that signs in.
    old = await _client(app).post(P + "/auth/login", json={"username": "acme-admin", "password": NEW["acme-admin"]})
    assert old.status_code == 401, old.text
    again = _client(app)
    r = await again.post(P + "/auth/login", json={"username": "acme-admin", "password": setup_code})
    assert r.json() == {"next": "password"}, r.text
    r = await again.post(P + "/auth/password", json={"new_password": "admin-password-reset-1",
                                                     "setup_code": setup_code})
    assert r.json() == {"next": "enroll"}, r.text


async def test_disable_ends_the_target_session_and_blocks_sign_in(app, clock):
    viewer, _, _ = await open_session(app, clock, "acme-viewer")
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    assert (await viewer.get(P + "/auth/me")).status_code == 200
    await fresh(owner, secret, clock, csrf)

    r = await owner.post(ACCOUNTS + "/acme-viewer/disable", headers=_csrf(csrf))
    assert r.status_code == 204, r.text

    assert (await viewer.get(P + "/auth/me")).status_code == 401
    refused = await _client(app).post(P + "/auth/login",
                                      json={"username": "acme-viewer", "password": NEW["acme-viewer"]})
    assert refused.status_code in (401, 403), refused.text  # no session for a disabled account


async def test_account_changes_are_audited_in_the_affected_company(app, clock):
    admin, _, _ = await open_session(app, clock, "acme-admin")
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)

    r = await owner.patch(ACCOUNTS + "/acme-viewer", json={"role": "admin"}, headers=_csrf(csrf))
    assert r.status_code in (200, 204), r.text

    r = await admin.get(P + "/audit?limit=50")
    assert r.status_code == 200, r.text
    changes = [i for i in r.json()["items"] if i["action"].startswith("account.") and "acme-viewer" in i["target"]]
    assert changes, r.text
    assert all(NEW["acme-viewer"] not in str(i) for i in changes)  # never a password in the audit row


async def test_company_admin_cannot_change_identifier_mappings(app, clock):
    # #40 moves PUT /identifiers/{name} from company admin to the API owner role.
    admin, secret, csrf = await open_session(app, clock, "acme-admin")
    await fresh(admin, secret, clock, csrf)

    r = await admin.put(P + "/identifiers/customer_ref", json={"type": "order"}, headers=_csrf(csrf))
    assert r.status_code == 403, r.text


async def test_create_account_then_first_sign_in_forces_a_password_change(app, clock):
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)

    r = await owner.post(ACCOUNTS, json={"username": "new-viewer", "company": "acme", "role": "viewer"},
                         headers=_csrf(csrf))
    assert r.status_code == 201, r.text
    setup_code = r.json()["setup_code"]

    client = _client(app)
    r = await client.post(P + "/auth/login", json={"username": "new-viewer", "password": setup_code})
    assert r.json() == {"next": "password"}, r.text  # the setup code is the first password, and must change
    r = await client.post(P + "/auth/password", json={"new_password": "viewer-password-created-1",
                                                      "setup_code": setup_code})
    assert r.json() == {"next": "enroll"}, r.text

    admin, _, _ = await open_session(app, clock, "acme-admin")
    audit = (await admin.get(P + "/audit?limit=50")).json()["items"]
    created = [i for i in audit if i["action"] == "account.created" and i["target"] == "user:new-viewer"]
    assert created and "role=viewer" in created[0]["detail"], audit
    assert setup_code not in str(audit)  # the audit row never holds the setup code


async def test_create_account_refuses_a_taken_name_and_a_wrong_role_company_pair(app, clock):
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)
    body = {"username": "new-viewer", "company": "acme", "role": "viewer"}
    assert (await owner.post(ACCOUNTS, json=body, headers=_csrf(csrf))).status_code == 201

    assert (await owner.post(ACCOUNTS, json=body, headers=_csrf(csrf))).status_code == 409  # created earlier
    assert (await owner.post(ACCOUNTS, json={**body, "username": "acme-viewer"},
                             headers=_csrf(csrf))).status_code == 409  # a name from the secret file

    for wrong in ({"username": "x-owner", "company": "acme", "role": "api_owner"},
                  {"username": "x-viewer", "company": None, "role": "viewer"}):
        assert (await owner.post(ACCOUNTS, json=wrong, headers=_csrf(csrf))).status_code == 422


async def test_create_account_refuses_an_unknown_company_with_422(app, clock):
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)

    r = await owner.post(ACCOUNTS, json={"username": "ghost-viewer", "company": "no-such-co", "role": "viewer"},
                         headers=_csrf(csrf))

    assert r.status_code == 422, r.text
    items = (await owner.get(ACCOUNTS, headers=_csrf(csrf))).json()["items"]
    assert not [i for i in items if i["username"] == "ghost-viewer"]


async def test_rate_limit_on_a_dashboard_created_account_is_audited_in_its_company(app, clock):
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)
    assert (await owner.post(ACCOUNTS, json={"username": "rl-viewer", "company": "acme", "role": "viewer"},
                             headers=_csrf(csrf))).status_code == 201
    admin, _, _ = await open_session(app, clock, "acme-admin")

    client = _client(app)
    statuses = [(await client.post(P + "/auth/login", json={"username": "rl-viewer", "password": "wrong-pw-1"})).status_code
                for _ in range(6)]
    assert statuses[-1] == 429, statuses  # the sixth attempt in the window is refused

    items = (await admin.get(P + "/audit?limit=50")).json()["items"]
    assert [i for i in items if i["action"] == "auth.rate_limited" and i["target"] == "user:rl-viewer"], items


async def test_promoting_a_company_account_to_api_owner_is_stored_and_audited(app, clock):
    # Ticket #238: a company login cannot write a row without a company, so the promotion runs on the API owner login.
    owner, secret, csrf = await open_session(app, clock, "ops-owner")
    await fresh(owner, secret, clock, csrf)

    r = await owner.patch(ACCOUNTS + "/acme-viewer", json={"role": "api_owner"}, headers=_csrf(csrf))
    assert r.status_code == 200, r.text
    assert r.json() == {"username": "acme-viewer", "company": None, "role": "api_owner"}
    assert pg.query("SELECT company, role FROM accounts WHERE username = 'acme-viewer'") == [(None, "api_owner")]
    entries = pg.query("SELECT company, detail::text FROM audit_log WHERE target = 'user:acme-viewer' "
                       "AND action = 'account.role_changed'")
    assert len(entries) == 1 and entries[0][0] is None and "api_owner" in entries[0][1], entries
