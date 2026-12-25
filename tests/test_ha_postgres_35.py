"""PostgreSQL high availability (#35): compose and config layout checked statically, client connect behaviour in process.

No Docker and no live database. Live failover (stop the primary, no committed row lost, old primary read-only on rejoin)
is tested by QA.
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_TEXT = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
SERVICES = yaml.safe_load(COMPOSE_TEXT)["services"]
PG_TEXT = "\n".join(p.read_text(encoding="utf-8", errors="replace")
                    for p in (ROOT / "deploy" / "postgres").rglob("*") if p.is_file()).lower()
ALL_TEXT = (PG_TEXT + "\n" + COMPOSE_TEXT).lower()
COORDINATOR_WORDS = ("etcd", "consul", "patroni", "zookeeper", "coordinator")


def blob(name: str) -> str:
    return yaml.safe_dump(SERVICES[name]).lower()


def instances(name: str) -> int:
    return int(SERVICES[name].get("deploy", {}).get("replicas", 1))


def env_of(name: str) -> dict:
    env = SERVICES[name].get("environment") or {}
    if isinstance(env, list):
        env = dict(item.split("=", 1) for item in env)
    return env


def test_postgres_standby_service_exists():
    standbys = [n for n in SERVICES if n.startswith("postgres") and n != "postgres" and "postgres" in blob(n)]
    assert standbys, "no PostgreSQL standby service in docker-compose.yml"


def test_standby_is_synchronous():
    # A commit is acknowledged only after the standby has it, so a failover cannot lose a committed row.
    assert re.search(r"synchronous_standby_names\s*[=:,\s]+['\"]?[a-z0-9_*]", ALL_TEXT), \
        "no synchronous_standby_names setting"
    assert re.search(r"synchronous_commit\s*[=:,\s]+['\"]?(on|remote_apply)\b", ALL_TEXT), \
        "synchronous_commit must wait for the standby (on or remote_apply)"


def test_coordinator_has_at_least_three_members():
    members = [n for n in SERVICES
               if any(w in n.lower() or w in str(SERVICES[n].get("image", "")).lower() for w in COORDINATOR_WORDS)]
    assert sum(instances(n) for n in members) >= 3, f"need a coordinator of three or more members, found {members}"


def test_coordinator_fences_old_primary():
    assert re.search(r"fenc", ALL_TEXT), "no fencing of the old primary in deploy/postgres or compose"


def test_old_primary_rejoins_only_as_standby():
    # A rejoining primary must come back in standby or read-only mode, never accept writes.
    assert re.search(r"standby\.signal|default_transaction_read_only|pg_rewind", PG_TEXT), \
        "deploy/postgres must rejoin the old primary as a standby (standby.signal, pg_rewind or read-only)"


@pytest.mark.parametrize("name", ["gateway", "admin"])
def test_clients_do_not_hard_code_the_primary_host(name):
    # The primary name changes on failover; a fixed "postgres" host would need a restart to follow it.
    env = env_of(name)
    assert "PGHOST" in env, f"{name} must set PGHOST to the coordinator entry point"
    assert env["PGHOST"] != "postgres", f"{name} must not hard-code the PostgreSQL primary host"


@pytest.fixture
def connect_calls(tmp_path, monkeypatch):
    import psycopg

    (tmp_path / "pg_gateway_password").write_text("test-only-password")
    (tmp_path / "ca_cert.pem").write_text("unused")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    calls = []
    monkeypatch.setattr(psycopg, "connect", lambda *a, **kw: calls.append(kw) or object())
    return calls


def test_connect_accepts_only_a_writable_primary(connect_calls):
    from common import db

    db.connect(db.GATEWAY_ROLE)

    assert connect_calls[0].get("target_session_attrs") == "read-write", \
        "clients must refuse a standby, or writes land on a read-only node after failover"


def test_connect_opens_a_new_connection_each_time(connect_calls):
    # No cached connection: after a failover the next call dials the new primary without a restart.
    from common import db

    db.connect(db.GATEWAY_ROLE)
    db.connect(db.GATEWAY_ROLE)

    assert len(connect_calls) == 2
