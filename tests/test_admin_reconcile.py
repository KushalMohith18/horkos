"""Admin republishes the route table, rules and mode after Redis loses them, while it keeps running. In process, fakeredis."""
import fakeredis
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common import keys, seed


@pytest.fixture
async def app(tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    app = create_app(redis=redis, db_path=str(tmp_path / "s.db"), users=[])
    await routes_rules.on_startup(app)
    with app.state.store.transaction():
        routes_rules.save_mode(app.state.store, seed.COMPANIES[0], "block")
    return app


async def test_lost_redis_data_is_republished_with_the_stored_mode(app):
    redis, company = app.state.redis, seed.COMPANIES[0]
    await redis.flushall()
    await routes_rules.reconcile(app)
    assert await redis.exists(keys.routes())
    assert await redis.exists(keys.rules(company))
    assert await redis.hget(keys.settings(company), "mode") == "block"  # not the alert default


async def test_healthy_redis_is_not_written_to(app):
    redis, company = app.state.redis, seed.COMPANIES[0]
    before = await redis.hget(keys.settings(company), "config_version")
    await routes_rules.reconcile(app)
    assert await redis.hget(keys.settings(company), "config_version") == before
