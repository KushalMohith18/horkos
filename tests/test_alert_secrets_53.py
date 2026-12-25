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


async def _write_and_collect_posts(tmp_path, monkeypatch, pg, records: list[str]) -> list[str]:
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    (tmp_path / "alert_destinations").write_text(json.dumps({"acme": "https://alerts.example.test/hook"}))
    (tmp_path / "alert_hmac").write_bytes(uuid.uuid4().hex.encode())
    posts = []
    monkeypatch.setattr(notify, "_post", lambda url, body, headers: posts.append(url) or 204)
    notify._window.clear()
    notify._sent.clear()
    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    store = Store(**pg.dsns())
    for record in records:
        last = await redis.xadd(keys.EVENTS, {"e": record})
    task = asyncio.create_task(event_writer.run(redis, store))
    for _ in range(100):
        if store.position() == last:
            break
        await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(*list(notify._tasks), return_exceptions=True)
    return posts


async def test_response_leak_outcome_after_an_allow_decision_alerts_once(tmp_path, monkeypatch, pg):
    # RESPONSE_LEAK is added by an after hook, so it exists only on the outcome record, which repeats the decision id.
    decision = Event(request_id="r1", company="acme", operation="GET /orders/{order_id}", decision="allow", id="leak1")
    outcome = Event(kind="outcome", request_id="r1", company="acme", operation="GET /orders/{order_id}",
                    decision="allow", reasons=["RESPONSE_LEAK"], id="leak1")
    posts = await _write_and_collect_posts(tmp_path, monkeypatch, pg,
                                           [decision.model_dump_json(), outcome.model_dump_json()])
    assert posts == ["https://alerts.example.test/hook"]


async def test_high_decision_with_high_outcome_alerts_once(tmp_path, monkeypatch, pg):
    # Both records are high and share an id: the second must not send the alert again.
    decision = Event(request_id="r2", company="acme", operation="GET /orders/{order_id}", decision="block",
                     reasons=["NOT_OWNER"], id="leak2")
    outcome = Event(kind="outcome", request_id="r2", company="acme", operation="GET /orders/{order_id}",
                    decision="block", reasons=["NOT_OWNER", "RESPONSE_LEAK"], id="leak2")
    posts = await _write_and_collect_posts(tmp_path, monkeypatch, pg,
                                           [decision.model_dump_json(), outcome.model_dump_json()])
    assert posts == ["https://alerts.example.test/hook"]
