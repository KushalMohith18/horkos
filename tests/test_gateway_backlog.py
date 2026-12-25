"""Gateway backlog warning (#39): the warning comes before the limit, and no token or body reaches the log.

In process with fakeredis. The stream length stands in for a stopped writer, as in tests/test_record_writer.py.
"""
import logging

from common import keys
from gateway import app as gateway_module
from tests.test_record_writer import ORDER, RULE

SECRET_BODY_MARK = "BODY-MARK-7431"


async def test_warning_is_logged_before_the_limit_refuses(client, redis, publish, token, monkeypatch, caplog):
    monkeypatch.setattr(gateway_module, "MAX_BACKLOG", 10)
    await publish([RULE], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token()}"}
    for _ in range(8):  # below the limit, at the early warning
        await redis.xadd(keys.EVENTS, {"e": "{}"})

    with caplog.at_level(logging.WARNING, logger="horkos.gateway"):
        r = await client.post("/orders", json=ORDER, headers=headers)
    assert r.status_code == 201, r.text
    assert any("backlog" in rec.getMessage().lower() for rec in caplog.records)

    for _ in range(2):  # now at the limit
        await redis.xadd(keys.EVENTS, {"e": "{}"})
    r = await client.post("/orders", json=ORDER, headers=headers)
    assert r.status_code == 503, r.text  # sensitive request still refused at the limit


async def test_backlog_log_has_no_token_or_body(client, redis, publish, token, monkeypatch, caplog):
    monkeypatch.setattr(gateway_module, "MAX_BACKLOG", 10)
    await publish([RULE], company="acme", mode="block")
    bearer = token()
    for _ in range(9):  # at the early warning, below the limit
        await redis.xadd(keys.EVENTS, {"e": "{}"})

    with caplog.at_level(logging.DEBUG):
        body = {"items": [{"product_id": SECRET_BODY_MARK, "qty": 1}]}
        r = await client.post("/orders", json=body,
                              headers={"Authorization": f"Bearer {bearer}"})
    assert r.status_code in (201, 400, 503), r.text  # 400: the demo shop rejects the unknown product id, body still handled
    logged = "\n".join(rec.getMessage() for rec in caplog.records)
    assert bearer not in logged
    assert SECRET_BODY_MARK not in logged
