"""Ticket #31 success criteria that the other DB tests do not state: data survives a restart, and no password is in git or compose values."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
PG = COMPOSE["services"]["postgres"]
SERVICE_LOGINS = ("horkos_gateway", "horkos_record_writer", "horkos_admin")


def test_postgres_data_lives_in_a_named_volume():
    # A restart re-attaches the same volume; the schema runs only on a new cluster (post_bootstrap.sh).
    assert "postgres_data:/var/lib/postgresql/data" in PG["volumes"]
    assert "postgres_data" in COMPOSE["volumes"]
    assert "./common/schema.sql:/opt/horkos/schema.sql:ro" in PG["volumes"]


def test_postgres_has_no_host_port_and_only_internal_networks():
    assert "ports" not in PG
    assert set(PG["networks"]) == {"internal", "pgcluster"}
    assert set(COMPOSE["services"]["postgres_standby"]["networks"]) == {"internal", "pgcluster"}


def test_no_database_password_value_in_compose_environment():
    # Passwords are read from mounted files (*_FILE); a literal value would show in docker inspect and git.
    for name, service in COMPOSE["services"].items():
        env = service.get("environment", {})
        items = env.items() if isinstance(env, dict) else (e.split("=", 1) for e in env)
        for key, value in items:
            if "PASSWORD" in key.upper() and not key.upper().endswith("_FILE"):
                raise AssertionError(f"{name}: {key} is set as a literal value")
            assert not any(login in str(value) and "password" in str(value).lower() for login in SERVICE_LOGINS), name


def test_generated_secret_directory_is_git_ignored():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "secrets/" in [line.strip() for line in gitignore]


def test_compose_text_has_no_inline_password_literal():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert not re.search(r"(?i)password\s*[:=]\s*['\"]?(?!\$|/)[A-Za-z0-9+/_\-]{8,}", text)
