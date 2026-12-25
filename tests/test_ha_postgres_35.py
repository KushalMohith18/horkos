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


CLUSTER_NODES = {"postgres", "postgres_standby", "etcd1", "etcd2", "etcd3"}


def test_etcd_is_reachable_only_from_the_postgres_nodes():
    # A compromised gateway or demo_api must not reach the coordinator, which decides the primary.
    for name in ("etcd1", "etcd2", "etcd3"):
        assert SERVICES[name]["networks"] == ["pgcluster"], name
    for name, service in SERVICES.items():
        if name not in CLUSTER_NODES:
            assert "pgcluster" not in (service.get("networks") or []), f"{name} can reach the coordinator"


def test_patroni_rest_api_unsafe_endpoints_need_a_login():
    script = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text()
    rest = script.split("restapi:", 1)[1].split("etcd3:", 1)[0]
    assert "authentication:" in rest and 'password: "$api"' in rest
    checked = script.split("for f in", 1)[1].split("; do", 1)[0].split()
    assert "patroni_api_password" in checked, "the API password must pass the same secret check as the others"


def test_migrate_waits_for_both_nodes_and_targets_the_primary():
    assert {"postgres", "postgres_standby"} <= set(SERVICES["migrate"]["depends_on"])
    assert SERVICES["migrate"]["environment"]["PGHOST"] == "postgres,postgres_standby"


def test_migration_connection_refuses_a_standby(tmp_path, monkeypatch):
    import sys
    import types

    from common import migrate

    (tmp_path / "postgres_password").write_text("test-only-password")
    (tmp_path / "ca_cert.pem").write_text("unused")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("PGHOST", "postgres,postgres_standby")
    captured = {}

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda **kw: captured.update(kw) or Conn()))
    monkeypatch.setattr(migrate, "migrate", lambda conn: [])
    monkeypatch.setattr(migrate, "provision_logins", lambda conn, secret_dir: None)  # covered by tests/test_db_upgrade.py
    migrate.main()
    assert captured["target_session_attrs"] == "read-write"
    assert captured["host"] == "postgres,postgres_standby"


def test_existing_single_node_volume_fails_closed_with_the_marker():
    # The marker is written when the first primary is created; a volume without it is refused (see deploy/postgres/README.md).
    script = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text()
    assert "horkos_patroni_cluster" in script and "exit 1" in script
    assert "horkos_patroni_cluster" in (ROOT / "deploy" / "postgres" / "post_bootstrap.sh").read_text()
    assert (ROOT / "deploy" / "postgres" / "README.md").exists()


def test_etcd_members_serve_tls_and_require_client_certificates():
    # Without this, any process on pgcluster can rewrite the leader key and the cluster configuration.
    for n in (1, 2, 3):
        service = SERVICES[f"etcd{n}"]
        command = service["command"]
        assert f"https://etcd{n}:2379" in command and "https://0.0.0.0:2379" in command, n
        assert "http://0.0.0.0:2379" not in command and f"http://etcd{n}:2379" not in command, n
        assert "--client-cert-auth" in command and "--trusted-ca-file" in command, n
        # Peer port 2380 is TLS too, with client certificates required from the other members
        assert f"https://etcd{n}:2380" in command and "https://0.0.0.0:2380" in command, n
        assert "http://0.0.0.0:2380" not in command and f"http://etcd{n}:2380" not in command, n
        assert "--peer-client-cert-auth" in command and "--peer-trusted-ca-file" in command, n
        assert f"./secrets/etcd{n}:/run/horkos:ro" in service["volumes"], n


def test_patroni_presents_its_own_client_certificate_to_etcd():
    script = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text(encoding="utf-8")
    etcd = script.split("etcd3:", 1)[1].split("bootstrap:", 1)[0]
    assert "protocol: https" in etcd
    assert "cacert: /run/horkos/ca_cert.pem" in etcd
    assert "cert: /run/horkos/etcd_client_cert.pem" in etcd
    assert "key: /run/pgtls/etcd_client_key.pem" in etcd
    assert 'install -o postgres -g postgres -m 600 "$secrets/etcd_client_key.pem"' in script


def test_etcd_commands_start_the_binary():
    # quay.io/coreos/etcd has no entrypoint: CMD runs /usr/local/bin/etcd, so a bare "--name" command replaces it and the member never starts.
    for n in (1, 2, 3):
        assert SERVICES[f"etcd{n}"]["command"][0] == "/usr/local/bin/etcd", n


def test_su_exec_is_installed_in_the_postgres_image():
    # postgres:17-alpine ships gosu, not su-exec; patroni.sh, the healthcheck and the README all call su-exec.
    dockerfile = (ROOT / "deploy" / "postgres" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"apk add[^\n]*\bsu-exec\b", dockerfile), "Dockerfile must install su-exec"
    assert "su-exec" in (ROOT / "deploy" / "postgres" / "patroni.sh").read_text(encoding="utf-8")
