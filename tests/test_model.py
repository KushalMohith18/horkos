"""Sequence model maths, the trainer and the learning routes. No Docker: fakeredis and a fake store."""
import asyncio
import json
import random
import threading

import httpx
import pytest

from admin import routes_learning
from admin.app import create_app
from admin.trainer import train as train_company
from common import keys
from common.events import Event
from gateway import model as m
from tests.admin_signin import sign_in, use_mfa_key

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


def random_session(rng) -> list[str]:
    browse = [step for _ in range(rng.choice([1, 1, 1, 2, 2, 3])) for step in (LIST, VIEW)]
    return [LOGIN, *browse, *([BUY] if rng.random() < 0.7 else [])]


def test_unseen_normal_sessions_stay_under_the_flag_threshold():
    train_rng, test_rng = random.Random(1), random.Random(2)
    model = m.train([random_session(train_rng) for _ in range(500)])
    unseen = [random_session(test_rng) for _ in range(500)]  # used for neither counts nor thresholds
    flagged = sum(any(m.score(model, s[:i])[0] > model["low"] for i in range(1, len(s) + 1)) for s in unseen)
    assert flagged / len(unseen) < 0.02
    assert m.score(model, [BUY, LOGIN, BUY])[0] > model["low"]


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
    history = [LOGIN, LIST, BUY]
    score, unusual, expected = m.score(model, history)
    assert history[unusual] == BUY


def test_empty_history_scores_nothing():
    assert m.score(fit(), []) == (0.0, None, None)


def test_too_few_sessions_is_refused():
    with pytest.raises(ValueError):
        m.train([normal(i) for i in range(m.MIN_SESSIONS - 1)])


class FakeStore:
    def __init__(self, rows):
        self.rows = rows

    def session_events(self, company):
        return [r for r in self.rows if r["company"] == company]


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

    meta, save = await train_company(store, redis, "acme")
    assert await redis.get(keys.model("acme")) is None  # nothing is written before save
    await save()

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


async def test_retraining_keeps_the_model_of_a_role_with_too_few_sessions(redis):
    both = rows_for("acme", [normal(i) for i in range(12)]) + rows_for(
        "acme", [normal(i) for i in range(12)], role="admin", offset=50)
    _, save = await train_company(FakeStore(both), redis, "acme")
    await save()
    before = json.loads(await redis.get(keys.model("acme")))["admin"]

    fewer = [r for r in both if r["role"] == "customer"] + rows_for("acme", [normal(0)], role="admin", offset=90)
    meta, save = await train_company(FakeStore(fewer), redis, "acme")
    await save()

    assert json.loads(await redis.get(keys.model("acme")))["admin"] == before
    assert meta["counts"]["admin"] == {"sessions": 1, "trained": True, "kept": True}


async def test_same_data_in_any_row_order_gives_the_same_model(redis):
    rows = rows_for("acme", [normal(i) if i % 7 else [LOGIN, BUY, LIST] for i in range(40)])
    seen = []
    for seed in range(4):
        random.Random(seed).shuffle(rows)
        meta, save = await train_company(FakeStore(list(rows)), redis, "acme")
        await save()
        saved = json.loads(await redis.get(keys.model("acme")))
        seen.append((meta["data_hash"], saved["customer"]))
    assert all(s == seen[0] for s in seen)


USERS = [{"username": "a1", "company": "acme", "role": "admin", "password": "pw-admin-1"},
         {"username": "v1", "company": "acme", "role": "viewer", "password": "pw-viewer-1"}]
TRAIN = "/admin/v1/learning/train"
LEARNING = "/admin/v1/learning"


@pytest.fixture
def admin_app(redis, tmp_path, monkeypatch):
    """The real admin service and store."""
    use_mfa_key(monkeypatch, tmp_path)
    app = create_app(redis=redis, db_path=str(tmp_path / "a.db"), users=USERS)
    events = [Event(id=f"e{n}", ts=n + 1, request_id="r", company=r["company"], role=r["role"],
                    session_ref=r["session_ref"], operation=r["operation"], status=r["status"],
                    decision=r["decision"]).model_dump_json()
              for n, r in enumerate(rows_for("acme", [normal(i) for i in range(12)]))]
    app.state.store.ingest(events, "1-0")
    return app


def browser(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test")


async def login(c, name="a1", password="pw-admin-1") -> dict:
    r = await sign_in(c, name, password)
    return {"X-CSRF-Token": r.json()["csrf_token"]}


async def test_learning_needs_session_csrf_and_admin_role(admin_app, redis):
    async with browser(admin_app) as c:
        assert (await c.get(LEARNING)).status_code == 401
        assert (await c.post(TRAIN)).status_code == 401
        await login(c)
        assert (await c.post(TRAIN)).status_code == 403  # no CSRF header
        headers = await login(c, "v1", "pw-viewer-1")
        assert (await c.post(TRAIN, headers=headers)).status_code == 403
        assert (await c.get(LEARNING)).json() == {"status": "not_trained"}
    assert await redis.get(keys.model("acme")) is None


async def test_train_writes_one_audit_row(admin_app):
    async with browser(admin_app) as c:
        headers = await login(c)
        body = (await c.post(TRAIN, headers=headers)).json()
        assert body["status"] == "ready"
        got = (await c.get(LEARNING)).json()
        assert got["data_hash"] == body["data_hash"]
        assert got["counts"] and all(type(n) is int for n in got["counts"].values())  # LearningBadge renders these
    rows = [r for r in admin_app.state.store.audit_list("acme", None, 10) if r["action"] == "train"]
    assert [(r["actor"], r["action"], r["target"], r["detail"]) for r in rows] == [
        ("a1", "train", "model", body["data_hash"])]


async def test_failed_audit_keeps_the_old_model(admin_app, redis, monkeypatch):
    real = admin_app.state.store.audit

    def broken(company, actor, action, *args):
        if action == "train":  # the login is audited too and must still work
            raise OSError("disk full")
        real(company, actor, action, *args)
    monkeypatch.setattr(admin_app.state.store, "audit", broken)
    async with browser(admin_app) as c:
        headers = await login(c)
        assert (await c.post(TRAIN, headers=headers)).status_code == 503
    assert await redis.get(keys.model("acme")) is None


async def test_training_runs_off_the_loop_and_reports_status(admin_app, monkeypatch):
    release = threading.Event()
    real = m.train

    def slow(sessions):
        assert release.wait(5), "event loop was blocked"
        return real(sessions)
    monkeypatch.setattr(m, "train", slow)
    async with browser(admin_app) as c:
        headers = await login(c)
        running = asyncio.create_task(c.post(TRAIN, headers=headers))
        for _ in range(100):
            if (await c.get(LEARNING)).json()["status"] == "training":
                break
            await asyncio.sleep(0.02)
        assert (await c.get(LEARNING)).json()["status"] == "training"
        assert (await c.post(TRAIN, headers=headers)).status_code == 409
        release.set()
        assert (await running).json()["status"] == "ready"
        assert (await c.get(LEARNING)).json()["status"] == "ready"
    assert routes_learning._training == set()
