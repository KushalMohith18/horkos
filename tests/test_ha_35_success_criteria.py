"""PostgreSQL standby (#35) success criteria, in process. Adds checks the earlier #35 tests do not make:
the failover detection timing that lets Patroni promote a standby, and the TLS settings clients use on reconnect.
No Docker and no live database. Live failover (stop the primary, no committed row lost, old primary read-only on
rejoin, reconnect without restart) is tested by QA.
"""
from pathlib import Path

import pytest

from common import db

ROOT = Path(__file__).resolve().parents[1]


def _patroni_dcs() -> dict:
    import re

    import yaml

    body = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text(encoding="utf-8").split("<<YAML\n", 1)[1].split("\nYAML", 1)[0]
    body = re.sub(r"\$\{?\w+\}?", "x", body)
    return yaml.safe_load(body)["bootstrap"]["dcs"]


def test_failover_detection_timing_lets_patroni_promote_a_standby():
    # Patroni requires loop_wait + 2 * retry_timeout <= ttl. Without it the leader key expires too late or too early,
    # and the standby is never promoted when the primary stops.
    dcs = _patroni_dcs()
    assert dcs["ttl"] > 0 and dcs["loop_wait"] > 0 and dcs["retry_timeout"] > 0
    assert dcs["loop_wait"] + 2 * dcs["retry_timeout"] <= dcs["ttl"]


@pytest.fixture
def connect_kwargs(tmp_path, monkeypatch):
    import psycopg

    (tmp_path / "pg_gateway_password").write_text("test-only-password")
    (tmp_path / "ca_cert.pem").write_text("unused")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("PGHOST", "postgres,postgres_standby")
    calls = []
    monkeypatch.setattr(psycopg, "connect", lambda *a, **kw: calls.append(kw) or object())
    return calls


def test_reconnect_lists_both_nodes_and_verifies_the_server_certificate(connect_kwargs):
    # After a failover the client must try both nodes, take the writable one, and verify its certificate.
    db.connect(db.GATEWAY_ROLE)

    kw = connect_kwargs[0]
    assert kw["host"] == "postgres,postgres_standby"
    assert kw["target_session_attrs"] == "read-write"
    assert kw["sslmode"] == "verify-full"
    assert kw["sslrootcert"]
