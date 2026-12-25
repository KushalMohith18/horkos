"""Static checks on common/schema.sql (rights, RLS, append-only audit) and the common/db.py helpers.

The live test against a throwaway server is in tests/test_db_live.py.
"""
import contextlib
import re
import sys
import types
from pathlib import Path

import pytest
import yaml

from common import db, init_secrets, migrate

SQL = db.schema_sql()
COMPANY_TABLES = ["access_rules", "object_owners", "share_grants", "claims", "events", "app_users", "revocations", "locks",
                  "feedback", "company_mode", "rules_state", "access_rows", "id_names"]
# admin_users has its own policy (company IS NULL for the API owner); tests/test_db_live.py covers it.
TABLES = ["api_specs", "access_rules", "object_owners", "share_grants", "claims", "events", "audit_log", "admin_users",
          "app_users", "revocations", "locks", "db_logins", "consumer", "accounts", "feedback", "company_mode", "rules_state",
          "access_rows", "route_table", "id_names"]


def grants_for(role):
    """Each GRANT statement for one role, as (privileges, object)."""
    found = re.findall(rf"^GRANT (.+?) ON (?:FUNCTION )?(.+?) TO {role};$", SQL, re.M)
    return [(privs, obj) for privs, obj in found]


def test_all_tables_defined():
    assert re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SQL) == TABLES


@pytest.mark.parametrize("table", COMPANY_TABLES)
def test_company_tables_have_row_level_security(table):
    assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in SQL
    assert re.search(rf"CREATE POLICY company_isolation ON {table}\n\s+USING \(company = horkos_login_company\(\)\)", SQL)


def test_gateway_cannot_reach_admin_accounts_or_audit():
    objects = {obj for _, obj in grants_for("horkos_gateway")}
    assert not objects & {"admin_users", "audit_log", "api_specs", "events"}


def test_gateway_cannot_overwrite_owners_or_grants():
    owner_privs = " ".join(p for p, o in grants_for("horkos_gateway") if o == "object_owners")
    assert "UPDATE" not in owner_privs and "DELETE" not in owner_privs
    grant_privs = " ".join(p for p, o in grants_for("horkos_gateway") if o == "share_grants")
    assert grant_privs == "SELECT"


def test_writer_cannot_change_rules_owners_or_grants():
    objects = {obj for _, obj in grants_for("horkos_record_writer")}
    assert not objects & {"access_rules", "object_owners", "share_grants", "admin_users", "api_specs"}


def test_writer_has_no_direct_audit_write():
    privs = " ".join(p for p, o in grants_for("horkos_record_writer") if o == "audit_log")
    assert privs == "SELECT"
    assert "append_audit(text, text, text, text, jsonb) TO horkos_record_writer" in SQL


def test_audit_log_is_append_only_for_every_role():
    assert "BEFORE UPDATE OR DELETE ON audit_log" in SQL
    for role in ("horkos_gateway", "horkos_record_writer", "horkos_admin"):
        for privs, obj in grants_for(role):
            if obj == "audit_log":
                assert "UPDATE" not in privs and "DELETE" not in privs


def test_audit_function_runs_as_owner_and_is_not_public():
    assert "SECURITY DEFINER" in SQL
    assert "REVOKE ALL ON FUNCTION append_audit(text, text, text, text, jsonb) FROM PUBLIC;" in SQL


def test_no_public_rights():
    assert not re.search(r"GRANT .+ TO PUBLIC", SQL)


def test_no_company_column_accepts_an_empty_string():
    # An empty company would read as "no company" to unscoped sessions, so every company column refuses it.
    columns = re.findall(r"^  company text[^\n]*,$", SQL, re.M)
    assert len(columns) == 16
    assert all("CHECK (company <> '')" in column for column in columns)


def test_unique_constraints_match_design():
    assert "PRIMARY KEY (company, api, type, id)" in SQL
    assert "UNIQUE (company, kind, reference)" in SQL
    assert "hash bytea NOT NULL UNIQUE" in SQL


def test_audit_log_has_row_level_security_for_admin_and_writer():
    assert "ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;" in SQL
    assert "CREATE POLICY company_isolation ON audit_log FOR SELECT TO horkos_admin" in SQL
    assert "CREATE POLICY writer_read_all ON audit_log FOR SELECT TO horkos_record_writer USING (true);" in SQL


def test_revoked_share_grants_cannot_be_revived():
    assert "CREATE TRIGGER share_grants_revoke_final BEFORE UPDATE OF revoked_at ON share_grants" in SQL
    assert "IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN" in SQL


def test_audit_function_refuses_another_company_than_the_session():
    assert "p_company IS DISTINCT FROM v_session_company" in SQL


def test_admin_store_tables_go_only_to_the_role_that_uses_them():
    admin_tables = {"accounts", "feedback", "company_mode", "rules_state", "access_rows", "route_table", "id_names"}
    assert not admin_tables & {obj for role in ("horkos_gateway", "horkos_record_writer") for _, obj in grants_for(role)}
    assert "consumer" not in {obj for role in ("horkos_gateway", "horkos_admin") for _, obj in grants_for(role)}
    assert "consumer" in {obj for _, obj in grants_for("horkos_record_writer")}


def test_no_secrets_in_schema():
    assert not re.search(r"PASSWORD\s+'", SQL, re.I)


class FakeCursor:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))


def test_apply_schema_sends_the_file():
    cursor = FakeCursor()
    db.apply_schema(cursor)
    assert cursor.calls == [(SQL, None)]


@pytest.mark.parametrize("role", [db.GATEWAY_ROLE, db.WRITER_ROLE, db.ADMIN_ROLE])
def test_connect_reads_the_role_password_from_its_secret_file(role, tmp_path, monkeypatch):
    (tmp_path / db.PASSWORD_FILES[role]).write_text("s3cret\n")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda **kwargs: kwargs))
    kwargs = db.connect(role)
    assert (kwargs["user"], kwargs["password"], kwargs["host"]) == (role, "s3cret", "postgres")


def test_connect_fails_without_the_secret_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda **kwargs: kwargs))
    with pytest.raises(FileNotFoundError):
        db.connect(db.GATEWAY_ROLE)


def test_schema_runs_in_one_transaction():
    assert re.search(r"^BEGIN;$", SQL, re.M) and SQL.rstrip().endswith("COMMIT;")


def test_audit_append_gives_up_on_a_lock_after_two_seconds():
    assert "SET lock_timeout = '2s'" in SQL


def test_login_identifiers_are_unique_across_companies_ignoring_case():
    assert "CREATE UNIQUE INDEX IF NOT EXISTS admin_users_username_ci ON admin_users (lower(username));" in SQL
    assert "CREATE UNIQUE INDEX IF NOT EXISTS app_users_email_ci ON app_users (lower(email));" in SQL
    assert "lower(email) = lower(p_email)" in SQL and "lower(username) = lower(p_username)" in SQL


def test_migration_files_are_numbered_and_have_no_transaction_control():
    names = sorted(p.name for p in migrate.MIGRATIONS.glob("*.sql"))
    assert names and all(n[:4].isdigit() and n[4] == "_" for n in names)
    for path in migrate.MIGRATIONS.glob("*.sql"):
        assert "BEGIN;" not in path.read_text(encoding="utf-8") and "COMMIT;" not in path.read_text(encoding="utf-8")


def test_compose_runs_migrations_once_after_postgres_starts():
    compose = yaml.safe_load((migrate.MIGRATIONS.parents[1] / "docker-compose.yml").read_text(encoding="utf-8"))
    service = compose["services"]["migrate"]
    assert service["command"] == ["python", "-m", "common.migrate"] and service["restart"] == "no"
    healthy = {"condition": "service_healthy"}
    assert service["depends_on"] == {"postgres": healthy, "postgres_standby": healthy} and "ports" not in service


def test_company_less_rows_need_an_api_owner_session():
    assert SQL.count("OR (company IS NULL AND horkos_login_api_owner()") == 4


def test_company_comes_from_the_login_not_a_session_setting():
    assert "current_setting('horkos." not in SQL
    assert "CREATE TABLE IF NOT EXISTS db_logins" in SQL and "WHERE login = session_user" in SQL


def test_compose_healthcheck_requires_all_service_logins():
    root = Path(__file__).resolve().parents[1]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    script = (root / "deploy" / "postgres" / "healthcheck.sh").read_text(encoding="utf-8")
    assert "/deploy/postgres/healthcheck.sh" in compose
    assert "rolcanlogin" in script and "= 3 ]" in script
    for role in ("horkos_gateway", "horkos_record_writer", "horkos_admin"):
        assert role in script


REBUILD_SQL = Path(__file__).resolve().parents[1] / "gateway" / "rebuild.py"
MIGRATION = Path(__file__).resolve().parents[1] / "common" / "migrations" / "0002_gateway_read_durable_state.sql"


def test_gateway_grants_cover_every_table_rebuild_touches():
    # Proves: every table gateway/rebuild.py reads or writes has the grant the gateway role needs (#32 blocker:
    # without SELECT on revocations and locks the rebuild fails and every company stays at 503).
    src = REBUILD_SQL.read_text(encoding="utf-8")
    needed = ({("SELECT", t) for t in re.findall(r'FROM (\w+)(?= WHERE| ")', src)}
              | {("INSERT", t) for t in re.findall(r"INSERT INTO (\w+)", src)}
              | {("UPDATE", t) for t in re.findall(r"UPDATE (\w+) SET", src)}
              | {("SELECT", "claims")})          # RETURNING id and ON CONFLICT read the claims row
    granted = {(privs.split()[0], obj) for privs, obj in grants_for("horkos_gateway")}
    assert needed - granted == set()


def test_migration_grants_gateway_read_on_durable_state_for_existing_databases():
    text = MIGRATION.read_text(encoding="utf-8")
    assert "GRANT SELECT ON revocations TO horkos_gateway;" in text
    assert "GRANT SELECT ON locks TO horkos_gateway;" in text


def test_provision_logins_silences_the_log_before_the_first_password_statement(tmp_path):
    init_secrets.main(tmp_path / "secrets")
    executed = []

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, query, params=None):
            executed.append(str(query))

        def fetchone(self):
            return None

    class Conn:
        def transaction(self):
            return contextlib.nullcontext()

        def cursor(self):
            return Cursor()

    migrate.provision_logins(Conn(), tmp_path / "secrets" / "postgres")
    first_password = next(i for i, q in enumerate(executed) if "PASSWORD" in q)
    assert "SET LOCAL log_statement = 'none'" in executed[:first_password]
    assert "SET LOCAL log_min_error_statement = 'panic'" in executed[:first_password]
