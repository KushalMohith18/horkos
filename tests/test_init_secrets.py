"""Database passwords reach only their consumers, survive a re-run, and postgres publishes no port."""
from pathlib import Path

from common import init_secrets

ROOT = Path(__file__).resolve().parents[1]


def test_db_passwords_go_only_to_their_consumers(tmp_path):
    init_secrets.main(tmp_path)
    assert (tmp_path / "gateway" / "pg_gateway_password").exists()
    assert not (tmp_path / "gateway" / "pg_admin_password").exists()
    assert (tmp_path / "admin" / "pg_admin_password").exists()
    assert not (tmp_path / "admin" / "pg_gateway_password").exists()
    assert (tmp_path / "postgres" / "postgres_password").exists()


def test_rerun_keeps_existing_db_passwords(tmp_path):
    init_secrets.main(tmp_path)
    before = (tmp_path / "postgres" / "pg_gateway_password").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "postgres" / "pg_gateway_password").read_bytes() == before


def test_postgres_service_is_internal_and_reads_password_from_file():
    text = (ROOT / "docker-compose.yml").read_text()
    pg = text.split("  postgres:", 1)[1].split("\n  redis:", 1)[0]
    assert "ports:" not in pg
    assert "networks: [internal]" in pg
    assert "POSTGRES_PASSWORD_FILE: /run/horkos/postgres_password" in pg
    assert "POSTGRES_PASSWORD:" not in pg
    assert "./common/schema.sql:/docker-entrypoint-initdb.d/10-schema.sql:ro" in pg
    assert "./common/pg_init.sh:/docker-entrypoint-initdb.d/20-logins.sh:ro" in pg
    assert "postgres_data:/var/lib/postgresql/data" in pg
