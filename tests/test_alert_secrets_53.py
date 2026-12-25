"""Ticket #53 gaps: the alert signing key is generated for record_writer only, and an outcome event never alerts.

Complements tests/test_notify.py. In process, no Docker, no network.
"""
import asyncio
import json
import uuid

import fakeredis
import pytest

from admin import event_writer, notify
from common import init_secrets, keys
from common.events import Event
from admin.store import Store


def test_alert_hmac_is_generated_for_record_writer_only(tmp_path):
    # The key signs alert webhooks, so only the writer that sends them may read it.
    init_secrets.main(tmp_path)
    assert (tmp_path / "record_writer" / "alert_hmac").read_bytes()
    assert not (tmp_path / "gateway" / "alert_hmac").exists()
    assert not (tmp_path / "admin" / "alert_hmac").exists()


def test_alert_hmac_survives_a_rerun(tmp_path):
    init_secrets.main(tmp_path)
    before = (tmp_path / "record_writer" / "alert_hmac").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "record_writer" / "alert_hmac").read_bytes() == before


def _event(kind: str, eid: str) -> str:
    return Event(kind=kind, id=eid, request_id="r1", company="acme", user_id="u-acme-c1", role="customer",
                 operation="GET /orders/{order_id}", decision="block", reasons=["NOT_OWNER"]).model_dump_json()


async def test_outcome_event_with_a_high_decision_never_alerts(tmp_path, monkeypatch, pg):
    # An outcome repeats its decision's id: alerting on it would send the same alert twice.
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    (tmp_path / "alert_destinations").write_text(json.dumps({"acme": "https://alerts.example.test/hook"}))
    (tmp_path / "alert_hmac").write_bytes(uuid.uuid4().hex.encode())
    posts = []
    monkeypatch.setattr(notify, "_post", lambda url, body, headers: posts.append(url) or 204)
    notify._window.clear()
    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    store = Store(**pg.dsns())
    last = await redis.xadd(keys.EVENTS, {"e": _event("outcome", "o1")})
    task = asyncio.create_task(event_writer.run(redis, store))
    for _ in range(100):
        if store.position() == last:
            break
        await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(*list(notify._tasks), return_exceptions=True)
    assert posts == []
