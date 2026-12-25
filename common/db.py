"""PostgreSQL helpers. Cursors are plain DB-API (placeholders are %s); only connect() needs the driver."""
from pathlib import Path

from common import config

SCHEMA_FILE = Path(__file__).with_name("schema.sql")
COMPANY_SETTING = "horkos.company"
API_OWNER_SETTING = "horkos.api_owner"
GATEWAY_ROLE = "horkos_gateway"
WRITER_ROLE = "horkos_record_writer"
ADMIN_ROLE = "horkos_admin"
PASSWORD_FILES = {GATEWAY_ROLE: "pg_gateway_password", WRITER_ROLE: "pg_writer_password",
                  ADMIN_ROLE: "pg_admin_password"}


def connect(role: str):
    """Connection for one service role. The password comes from its secret file, never from the environment."""
    import psycopg

    return psycopg.connect(host=config.env("PGHOST", "postgres"), port=int(config.env("PGPORT", "5432")),
                           dbname=config.env("PGDATABASE", "horkos"), user=role,
                           password=config.secret(PASSWORD_FILES[role]).decode(), connect_timeout=5, target_session_attrs="read-write",
                           sslmode="verify-full", sslrootcert=config.ca_file())


def schema_sql() -> str:
    return SCHEMA_FILE.read_text(encoding="utf-8")


def apply_schema(cursor) -> None:
    """Run once as the table owner. Services never run DDL."""
    cursor.execute(schema_sql())


def set_company(cursor, company: str) -> None:
    """Scope the current transaction to one company for row-level security.

    Call inside a transaction, with the company from the verified token or session only.
    An empty company raises, so a missing value never reads as "all companies".
    """
    if not company:
        raise ValueError("company is required for row-level security")
    cursor.execute("SELECT set_config(%s, %s, true)", (COMPANY_SETTING, company))


def set_api_owner(cursor) -> None:
    """Let the current admin transaction reach rows with no company (API owner accounts and platform entries).

    Call only when the verified session is the API owner, or to look up an API owner account at sign-in.
    """
    cursor.execute("SELECT set_config(%s, %s, true)", (API_OWNER_SETTING, "on"))
