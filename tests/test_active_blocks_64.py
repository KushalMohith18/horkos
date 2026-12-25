"""Active blocks list and claim release, #64: GET /admin/v1/blocks and POST /admin/v1/claims/{id}/release.

Real admin app and real PostgreSQL (tests/pg.py), fakeredis for sessions. Rows are arranged with the superuser
(tests/pg.py query) and checked the same way, so the service roles are not trusted to report on themselves.
"""
import contextlib
import json

import httpx
import psycopg
import pytest

from admin import auth
from admin.app import create_app
from common import keys
from gateway.checks import payment
from tests import pg as pgdb

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "owner", "company": None, "role": "api_owner", "password": "pw-owner-1"},
]
BLOCKS = "/admin/v1/blocks"
CLAIMS = "/admin/v1/claims"


@pytest.fixture
def app(redis, pg):
    return create_app(redis=redis, **pg.dsns(), users=USERS)


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company: str, role: str, fresh: bool = True) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    if not fresh:
        await app.state.redis.set(auth._key(rec["token"]), json.dumps({**rec["record"], "mfa_at": 0}), keepttl=True)
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


def seed_block(company: str, user: str, lifted: bool = False, expired: bool = False) -> None:
    """A session revocation and a user lock, as the gateway and admin write them."""
    when = "now() - interval '1 hour'" if expired else "now() + interval '1 hour'"
    lift = "now()" if lifted else "NULL"
    pgdb.query(f"INSERT INTO revocations (company, session_ref, user_id, reason, created_by, expires_at, lifted_at) "
               f"VALUES (%s, %s, %s, 'reason-{user}', 'test', {when}, {lift})", (company, f"ref-{user}", user))
    pgdb.query(f"INSERT INTO locks (company, user_id, reason, created_by, expires_at, lifted_at) "
             f"VALUES (%s, %s, 'reason-{user}', 'test', {when}, {lift})", (company, user))


def seed_claim(company: str, state: str, reference: str = "ord-pay-1") -> int:
    return pgdb.query("INSERT INTO claims (company, kind, reference, state) VALUES (%s, 'payment', %s, %s) RETURNING id",
                      (company, reference, state))[0][0]


def claim_state(claim_id: int) -> str:
    return pgdb.query("SELECT state FROM claims WHERE id = %s", (claim_id,))[0][0]


def audit_rows(target: str) -> list[tuple[str, str]]:
    return [(company, action) for company, action in pgdb.query(
        "SELECT company, action FROM audit_log WHERE target = %s ORDER BY id", (target,))]


def release_body(reason: str = "stuck attempt") -> dict:
    return {"reason": reason}


def fail_next_commit(store, monkeypatch):
    """The real store, except that the next transaction is lost at commit time: nothing in it is kept."""
    real, armed = store.transaction, [True]

    @contextlib.contextmanager
    def transaction(*args, **kwargs):
        with real(*args, **kwargs) as c:
            yield c
            if armed:
                armed.clear()
                raise psycopg.OperationalError("disk I/O error")
    monkeypatch.setattr(store, "transaction", transaction)


# GET /blocks


async def test_blocks_list_shows_only_the_session_companys_active_blocks(client, app, admin):
    seed_block("acme", "u-acme-blocked")
    seed_block("acme", "u-acme-locked")
    seed_block("globex", "u-globex-blocked")
    seed_block("globex", "u-globex-locked")
    response = await client.get(BLOCKS, headers=admin)
    assert response.status_code == 200
    assert "u-acme-blocked" in response.text and "u-acme-locked" in response.text
    assert "u-globex" not in response.text and "reason-u-globex" not in response.text


async def test_viewer_can_read_the_blocks_of_its_own_company(client, app):
    seed_block("acme", "u-acme-blocked")
    seed_block("globex", "u-globex-blocked")
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    response = await client.get(BLOCKS, headers=viewer)
    assert response.status_code == 200
    assert "u-acme-blocked" in response.text and "u-globex-blocked" not in response.text


async def test_lifted_and_expired_blocks_are_not_listed(client, admin):
    seed_block("acme", "u-lifted", lifted=True)
    seed_block("acme", "u-expired", expired=True)
    seed_block("acme", "u-current")
    response = await client.get(BLOCKS, headers=admin)
    assert "u-current" in response.text
    assert "u-lifted" not in response.text and "u-expired" not in response.text


async def test_blocks_need_a_session(client):
    assert (await client.get(BLOCKS)).status_code == 401


async def test_api_owner_is_refused_on_blocks_and_the_refusal_is_logged(client, app, caplog):
    seed_block("acme", "u-acme-blocked")
    owner = await session(app, "owner", None, "api_owner")
    with caplog.at_level("WARNING", logger="admin.auth"):
        response = await client.get(BLOCKS, headers=owner)
    assert response.status_code == 403
    assert "u-acme-blocked" not in response.text
    assert "auth.role_refused path=/admin/v1/blocks" in caplog.text  # no company, so the service log, not audit_log


# POST /claims/{id}/release


async def test_release_frees_a_claimed_claim_and_is_audited(client, admin):
    claim_id = seed_claim("acme", "claimed")
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 204
    assert claim_state(claim_id) == "released"
    assert audit_rows(f"claim:{claim_id}") == [("acme", "claim.release")]


async def test_another_companys_claim_id_is_not_found_and_unchanged(client, admin):
    claim_id = seed_claim("globex", "claimed")
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 404
    assert claim_state(claim_id) == "claimed"
    assert audit_rows(f"claim:{claim_id}") == []


async def test_viewer_release_is_403_and_audited_as_refused(client, app):
    claim_id = seed_claim("acme", "claimed")
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=viewer)
    assert response.status_code == 403
    assert claim_state(claim_id) == "claimed"
    assert audit_rows(f"path:{CLAIMS}/{claim_id}/release") == [("acme", "auth.role_refused")]


async def test_release_without_fresh_code_is_403_and_changes_nothing(client, app):
    claim_id = seed_claim("acme", "claimed")
    stale = await session(app, "acme-admin", "acme", "admin", fresh=False)
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=stale)
    assert response.status_code == 403
    assert claim_state(claim_id) == "claimed"
    assert audit_rows(f"claim:{claim_id}") == []


async def test_release_without_csrf_token_is_403(client, admin):
    claim_id = seed_claim("acme", "claimed")
    headers = {"Cookie": admin["Cookie"]}
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=headers)
    assert response.status_code == 403
    assert claim_state(claim_id) == "claimed"


async def test_release_needs_a_reason(client, admin):
    claim_id = seed_claim("acme", "claimed")
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json={}, headers=admin)
    assert response.status_code == 422
    assert claim_state(claim_id) == "claimed"


async def test_settled_claim_cannot_be_released(client, admin):
    # settled is final in PostgreSQL (trigger claims_state_final), so the release must be refused, not forced
    claim_id = seed_claim("acme", "settled")
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert 400 <= response.status_code < 500
    assert claim_state(claim_id) == "settled"
    assert audit_rows(f"claim:{claim_id}") == []


async def test_failed_commit_releases_nothing_and_writes_no_audit(client, app, admin, monkeypatch):
    claim_id = seed_claim("acme", "claimed")
    fail_next_commit(app.state.store, monkeypatch)
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 503
    assert claim_state(claim_id) == "claimed"
    assert audit_rows(f"claim:{claim_id}") == []


# Payment claims: the Redis payment hash follows the release (#64 review)


PAY = "pay-held-1"


async def seed_payment(redis, state: str) -> None:
    await redis.hset(keys.payment("acme", PAY), mapping={"state": state, "order_id": "ord-pay-1", "user": "u-acme-c1",
                                                   "amount": "500"})


async def test_released_payment_is_paid_again_in_redis_so_confirm_succeeds(client, app, admin, redis):
    # a 5xx confirm leaves the Redis hash used and the PostgreSQL claim claimed
    await seed_payment(redis, "used")
    claim_id = seed_claim("acme", "claimed", reference=PAY)
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 204
    assert claim_state(claim_id) == "released"
    assert await redis.hget(keys.payment("acme", PAY), "state") == "paid"
    # the gate the gateway runs on confirm (payment.CONFIRM_LUA) accepts the payment again
    assert await redis.eval(payment.CONFIRM_LUA, 1, keys.payment("acme", PAY), "ord-pay-1", "u-acme-c1") == "OK"


async def test_redis_failure_after_release_is_not_204_and_a_retry_finishes_it(client, app, admin, redis, monkeypatch):
    await seed_payment(redis, "used")
    claim_id = seed_claim("acme", "claimed", reference=PAY)
    real_eval, failing = redis.eval, [True]

    async def eval_once_down(*args, **kwargs):
        if failing:
            failing.clear()
            raise ConnectionError("redis down")
        return await real_eval(*args, **kwargs)
    monkeypatch.setattr(redis, "eval", eval_once_down)

    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 503
    assert claim_state(claim_id) == "released"
    assert await redis.hget(keys.payment("acme", PAY), "state") == "used"

    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 204
    assert await redis.hget(keys.payment("acme", PAY), "state") == "paid"
    assert audit_rows(f"claim:{claim_id}") == [("acme", "claim.release")]  # the retry adds no second audit row


async def test_release_never_creates_a_missing_payment_key(client, admin, redis):
    claim_id = seed_claim("acme", "claimed", reference="pay-gone")
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 204
    assert await redis.exists(keys.payment("acme", "pay-gone")) == 0


async def test_settled_payment_stays_refused_and_redis_is_untouched(client, admin, redis):
    await seed_payment(redis, "used")
    claim_id = seed_claim("acme", "settled", reference=PAY)
    response = await client.post(f"{CLAIMS}/{claim_id}/release", json=release_body(), headers=admin)
    assert response.status_code == 409
    assert await redis.hget(keys.payment("acme", PAY), "state") == "used"
