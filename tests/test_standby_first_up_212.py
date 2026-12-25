"""Ticket 212: the first 'docker compose up' must not fail while the standby makes its initial copy.

Observed: the replica sat in 'bootstrap from leader in progress' for about 100 s, and the health check allowed
20 x 5 s. Either fix is accepted: a fast base backup checkpoint in the Patroni config, or a health check start period
long enough to cover the copy. The health check itself must not be weakened.
Checked in process on the files; no Docker, no compose run.
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
PATRONI_SH = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text(encoding="utf-8")

OBSERVED_COPY_S = 100
DURATION = re.compile(r"^\s*(\d+)(ms|s|m|h)\s*$")
UNIT = {"ms": 0.001, "s": 1, "m": 60, "h": 3600}


def _seconds(value: str) -> float:
    m = DURATION.match(value)
    assert m, f"not a compose duration: {value!r}"
    return int(m.group(1)) * UNIT[m.group(2)]


def _rendered_patroni_config() -> dict:
    """The YAML that patroni.sh writes, with the shell variables replaced by placeholders."""
    body = PATRONI_SH.split("<<YAML\n", 1)[1].split("\nYAML\n", 1)[0]
    for var in ("$node", "$api", "$sup", "$rep"):
        body = body.replace(var, "placeholder")
    return yaml.safe_load(body)


def _pg_healthcheck() -> dict:
    return COMPOSE["services"]["postgres"]["healthcheck"]


def test_standby_copy_has_time_before_health_check_fails():
    fast_checkpoint = _rendered_patroni_config()["postgresql"].get("basebackup") == [{"checkpoint": "fast"}]
    start_period = _seconds(_pg_healthcheck().get("start_period", "0s"))
    assert fast_checkpoint or start_period >= OBSERVED_COPY_S + 20, (
        "initial standby copy can still outlast the health check: set basebackup checkpoint fast or a start_period"
    )


def test_health_check_is_not_weakened():
    hc = _pg_healthcheck()
    assert hc["test"] == ["CMD-SHELL", "su-exec postgres sh /deploy/postgres/healthcheck.sh"]
    assert hc["retries"] >= 20
    assert _seconds(hc["interval"]) <= 5
    assert _seconds(hc["timeout"]) <= 3


def test_standby_uses_the_same_health_check():
    assert COMPOSE["services"]["postgres_standby"]["healthcheck"] == _pg_healthcheck()


def test_patroni_config_still_renders_with_required_postgresql_settings():
    pg = _rendered_patroni_config()["postgresql"]
    assert pg["data_dir"] == "/var/lib/postgresql/data"
    assert pg["authentication"]["replication"]["username"] == "replicator"
    assert pg["authentication"]["rewind"]["username"] == "postgres"
    if "basebackup" in pg:
        assert pg["basebackup"] == [{"checkpoint": "fast"}]
