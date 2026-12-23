"""Sequence model maths, the trainer and the learning routes. No Docker: fakeredis and a fake store."""
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from admin.routes_learning import make_router
from admin.trainer import train as train_company
from common import keys
from gateway import model as m

LOGIN, LIST, VIEW, BUY = "login|2xx", "list|2xx", "view|2xx", "buy|2xx"
FLOWS = [
    [LOGIN, LIST, VIEW, BUY],
    [LOGIN, LIST, VIEW, LIST, VIEW, BUY],
    [LOGIN, VIEW, BUY],
]


def normal(i: int) -> list[str]:
    return list(FLOWS[i % 3])


def fit(n: int = 30) -> dict:
    return m.train([normal(i) for i in range(n)])


def test_token_uses_status_class():
    assert m.token("GET /orders/{order_id}", 200) == "GET /orders/{order_id}|2xx"
    assert m.token("POST /checkout", 404) == "POST /checkout|4xx"
    assert m.token("GET /x", None) == "GET /x|none"


def test_model_is_plain_json_and_round_trips():
    model = fit()
    assert json.loads(json.dumps(model)) == model


def test_held_out_normal_sessions_stay_under_thresholds():
    model = fit()
    for i in range(4, 30, 5):  # the held-out sessions the thresholds were built from
        for j in range(1, len(normal(i)) + 1):
            assert m.score(model, normal(i)[:j])[0] <= model["high"]
    assert model["low"] <= model["high"]


def test_abnormal_order_scores_above_low():
    model = fit()
    abnormal = [BUY, LOGIN, BUY]
    assert m.score(model, abnormal)[0] > model["low"]


def test_repeated_loop_scores_above_low_and_breaks_loop_limit():
    model = fit()
    loop = [LOGIN, LIST, VIEW] + [VIEW] * 8
    assert m.score(model, loop)[0] > model["low"]
    assert model["loop"]["view"] == 2  # a session with more than 2 views is a loop


def test_expected_next_and_unusual_step_are_reported():
    model = fit()
    score, unusual, expected = m.score(model, [LOGIN, LIST])
    assert expected == VIEW
    score, unusual, expected = m.score(model, [LOGIN, LIST, BUY])
    assert unusual == BUY


def test_empty_history_scores_nothing():
    assert m.score(fit(), []) == (0.0, None, None)


def test_too_few_sessions_is_refused():
    with pytest.raises(ValueError):
        m.train([normal(i) for i in range(m.MIN_SESSIONS - 1)])


class FakeStore:
    def __init__(self, rows):
        self.rows = rows
        self.audited = []

    def session_events(self, company):
        return [r for r in self.rows if r["company"] == company]

    def audit(self, company, actor, action, target, detail):
        self.audited.append((company, actor, action, target, detail))


def rows_for(company: str, flows: list[list[str]], role="customer", decision="allow", offset=0):
    out = []
    for i, flow in enumerate(flows):
        for j, tok in enumerate(flow):
            op = tok.rsplit("|", 1)[0]
            out.append({"company": company, "role": role, "session_ref": f"{company}-{offset + i}",
                        "operation": op, "status": 200, "decision": decision, "ts": j})
    return out


async def test_trainer_uses_only_clean_sessions_of_the_company(redis):
    clean = rows_for("acme", [normal(i) for i in range(12)])
    flagged = rows_for("acme", [normal(0)], decision="flag", offset=100)
    other = rows_for("globex", [normal(i) for i in range(12)], offset=200)
    store = FakeStore(clean + flagged + other)

    meta = await train_company(store, redis, "acme")

    assert meta["counts"]["customer"] == {"sessions": 12, "trained": True}
    saved = json.loads(await redis.get(keys.model("acme")))
    assert set(saved) == {"customer", "meta"}
    assert await redis.hget(keys.settings("acme"), "config_version") == "1"
    assert len(meta["data_hash"]) == 64


async def test_trainer_refuses_without_enough_clean_sessions(redis):
    store = FakeStore(rows_for("acme", [normal(i) for i in range(3)]))
    with pytest.raises(ValueError):
        await train_company(store, redis, "acme")
    assert await redis.get(keys.model("acme")) is None


@pytest.fixture
def learning_app(redis):
    user = SimpleNamespace(username="a1", company="acme", role="admin")
    app = FastAPI()
    app.include_router(make_router(lambda: user, lambda: user))
    app.state.redis = redis
    app.state.store = FakeStore(rows_for("acme", [normal(i) for i in range(12)]))
    return app


async def test_learning_status_then_train_audits(learning_app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=learning_app), base_url="http://admin") as c:
        assert (await c.get("/learning")).json() == {"status": "not_trained"}
        body = (await c.post("/learning/train")).json()
        assert body["status"] == "ready"
        assert (await c.get("/learning")).json()["data_hash"] == body["data_hash"]
    store = learning_app.state.store
    assert store.audited == [("acme", "a1", "train", "model", body["data_hash"])]
