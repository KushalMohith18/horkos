"""Severity and alerts to external tools (ticket #53), in process, no Docker, no network.

Interfaces under test: admin/severity.py severity(decision, reasons) and admin/notify.py send(company, event),
dispatch(company, event), PER_MINUTE. Destinations come from the secret file alert_destinations (JSON {company: url});
the signing key is the secret file alert_hmac. The outbound POST is replaced by a recorder (notify._post), so the
tests check what would be sent without a TLS server. The https-only rule is checked separately.
"""
import asyncio
import json
import socket
import time
import types
import uuid

import httpx
import pytest
from fastapi import FastAPI

from common import keys, signing
from common.events import Event

from admin.auth import User, require_step_up, require_user
from admin.store import Store

severity_mod = pytest.importorskip("admin.severity")
notify = pytest.importorskip("admin.notify")
from admin import event_writer, routes_timeline  # noqa: E402

HMAC_KEY = uuid.uuid4().hex.encode()
DEST = "https://alerts.example.test/hook"
RAW_TOKEN = "eyJhbGciOiJSUzI1NiJ9.secret-payload-token"
RAW_EMAIL = "victim@example.test"


def make_event(decision="block", reasons=("NOT_OWNER",), company="acme"):
    # Carries token and email fields on purpose: they must never reach the payload.
    return types.SimpleNamespace(id=uuid.uuid4().hex, ts=int(time.time()), company=company, decision=decision,
                                 reasons=list(reasons), operation="GET /orders/{order_id}", status=403,
                                 token=RAW_TOKEN, email=RAW_EMAIL, user_id="u-acme-c1", role="customer")


@pytest.fixture
def secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    (tmp_path / "alert_hmac").write_bytes(HMAC_KEY)

    def configure(destinations):
        (tmp_path / "alert_destinations").write_text(json.dumps(destinations))
    return configure


@pytest.fixture
def posts(monkeypatch):
    """Records every outbound POST instead of sending it."""
    calls = []

    def fake_post(url, body, headers):
        calls.append((url, body, headers))
        return 204
    monkeypatch.setattr(notify, "_post", fake_post)
    notify._window.clear()
    return calls


# Severity derivation.

def test_block_and_revoke_are_high():
    assert severity_mod.severity("block", ["NOT_OWNER"]) == "high"
    assert severity_mod.severity("revoke", ["SEQUENCE_LOOP"]) == "high"


def test_high_reason_code_is_high_even_when_allowed():
    assert severity_mod.severity("allow", ["ID_ENUMERATION"]) == "high"


def test_would_block_and_flag_are_medium():
    assert severity_mod.severity("would_block", ["NOT_OWNER"]) == "medium"
    assert severity_mod.severity("flag", []) == "medium"


def test_clean_allow_is_low():
    assert severity_mod.severity("allow", []) == "low"


# Delivery.

async def test_high_event_posts_one_signed_payload(secrets, posts):
    secrets({"acme": DEST})
    assert await notify.send("acme", make_event()) is True

    assert len(posts) == 1
    url, body, headers = posts[0]
    assert url == DEST
    ts = headers["x-horkos-alert-timestamp"]
    sig = headers["x-horkos-alert-signature"]
    assert signing.verify_webhook(HMAC_KEY, sig, ts, body)
    assert not signing.verify_webhook(b"other-key", sig, ts, body)


async def test_payload_has_no_tokens_bodies_or_emails(secrets, posts):
    secrets({"acme": DEST})
    await notify.send("acme", make_event())

    _, body, _ = posts[0]
    text = body.decode()
    assert RAW_TOKEN not in text
    assert RAW_EMAIL not in text
    assert json.loads(body)["severity"] == "high"


async def test_low_event_sends_nothing(secrets, posts):
    secrets({"acme": DEST})
    assert await notify.send("acme", make_event(decision="allow", reasons=())) is False
    assert posts == []


@pytest.mark.parametrize("decision,reasons", [("flag", []), ("would_block", ["NOT_OWNER"])])
async def test_medium_event_sends_nothing(secrets, posts, decision, reasons):
    secrets({"acme": DEST})
    assert await notify.send("acme", make_event(decision=decision, reasons=reasons)) is False
    assert posts == []


async def test_missing_signing_key_sends_nothing(tmp_path, monkeypatch, posts):
    # Destination set, alert_hmac absent: the alert is not sent unsigned, and nothing raises.
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    (tmp_path / "alert_destinations").write_text(json.dumps({"acme": DEST}))
    assert await notify.send("acme", make_event()) is False
    assert posts == []


async def test_missing_destination_sends_nothing_and_does_not_raise(secrets, posts):
    # No alert_destinations file: alerts stay off.
    assert await notify.send("acme", make_event()) is False
    assert posts == []


async def test_plain_http_destination_is_refused(secrets, posts):
    secrets({"acme": "http://alerts.example.test/hook"})
    assert await notify.send("acme", make_event()) is False
    assert posts == []


async def test_one_company_never_reaches_another_destination(secrets, posts):
    secrets({"acme": DEST, "globex": "https://alerts.globex.example.test/hook"})
    assert await notify.send("acme", make_event(company="acme")) is True
    assert await notify.send("globex", make_event(company="globex")) is True
    assert [url for url, _, _ in posts] == [DEST, "https://alerts.globex.example.test/hook"]
    # the destination follows the company argument, never the event's own company field
    posts.clear()
    assert await notify.send("acme", make_event(company="globex")) is True
    assert [url for url, _, _ in posts] == [DEST]


async def test_burst_is_rate_limited_per_company(secrets, posts):
    secrets({"acme": DEST})
    for _ in range(notify.PER_MINUTE + 20):
        await notify.send("acme", make_event())
    assert len(posts) == notify.PER_MINUTE


async def test_rate_limited_alert_is_logged_without_payload(secrets, posts, caplog):
    secrets({"acme": DEST})
    for _ in range(notify.PER_MINUTE):
        await notify.send("acme", make_event())
    caplog.clear()
    assert await notify.send("acme", make_event()) is False
    assert "rate limited" in caplog.text
    assert DEST not in caplog.text


async def test_unreachable_target_does_not_delay_the_caller(secrets, monkeypatch):
    # A real POST to a port that refuses connections: the caller must not wait for it.
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead_port = s.getsockname()[1]
    s.close()
    secrets({"acme": f"https://127.0.0.1:{dead_port}/hook"})
    notify._window.clear()

    started = time.monotonic()
    notify.dispatch("acme", make_event())
    assert time.monotonic() - started < 0.5

    await asyncio.sleep(0)  # let the background task run to its end without failing the test
    await asyncio.gather(*list(notify._tasks), return_exceptions=True)


# Wiring: the event writer alerts from parsed stored events, once per event id.

PREFIX = "/admin/v1"


def ev_json(id, company="acme", decision="block", reasons=("NOT_OWNER",)) -> str:
    return Event(id=id, request_id="r1", company=company, user_id="u-acme-c1", role="customer",
                 operation="GET /orders/{order_id}", decision=decision, reasons=list(reasons)).model_dump_json()


@pytest.fixture
def store(pg):
    return Store(**pg.dsns())


async def drain_writer(redis, store, last):
    task = asyncio.create_task(event_writer.run(redis, store))
    for _ in range(100):
        if store.position() == last:
            break
        await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(*list(notify._tasks), return_exceptions=True)


async def test_writer_alerts_only_the_high_event(redis, store, secrets, posts):
    secrets({"acme": DEST})
    await redis.xadd(keys.EVENTS, {"e": ev_json("h1", decision="block")})
    last = await redis.xadd(keys.EVENTS, {"e": ev_json("l1", decision="allow", reasons=[])})
    await drain_writer(redis, store, last)
    assert [json.loads(body)["event_id"] for _, body, _ in posts] == ["h1"]


async def test_writer_skips_events_without_company(redis, store, secrets, posts):
    secrets({"acme": DEST})
    last = await redis.xadd(keys.EVENTS, {"e": ev_json("n1", company=None, decision="block")})
    await drain_writer(redis, store, last)
    assert posts == []


async def test_redelivered_event_is_alerted_once(redis, store, secrets, posts):
    secrets({"acme": DEST})
    await redis.xadd(keys.EVENTS, {"e": ev_json("h2", decision="block")})
    last = await redis.xadd(keys.EVENTS, {"e": ev_json("h2", decision="block")})  # same event id delivered again
    await drain_writer(redis, store, last)
    assert [json.loads(body)["event_id"] for _, body, _ in posts] == ["h2"]


# Severity on the timeline routes.

@pytest.fixture
def app(redis, store):
    app = FastAPI()
    app.include_router(routes_timeline.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = store
    app.state.rules_lock = asyncio.Lock()
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def as_user(app, company="acme", role="viewer", username="v1"):
    for dependency in (require_user, require_step_up):
        app.dependency_overrides[dependency] = lambda: User(username, company, role)


async def test_events_expose_severity(store, app, client):
    store.ingest([ev_json("s-high", decision="block"), ev_json("s-med", decision="flag", reasons=[]),
                  ev_json("s-low", decision="allow", reasons=[])], "9-0")
    as_user(app)
    items = {i["id"]: i["severity"] for i in (await client.get(f"{PREFIX}/events")).json()["items"]}
    assert items == {"s-high": "high", "s-med": "medium", "s-low": "low"}


async def test_event_detail_exposes_severity(store, app, client):
    store.ingest([ev_json("d-high", decision="revoke")], "9-0")
    as_user(app)
    assert (await client.get(f"{PREFIX}/events/d-high")).json()["severity"] == "high"
