"""PostgreSQL helpers. Cursors are plain DB-API (placeholders are %s); only connect() needs the driver."""
import re
from pathlib import Path

from common import config

SCHEMA_FILE = Path(__file__).with_name("schema.sql")
GATEWAY_ROLE = "horkos_gateway"
WRITER_ROLE = "horkos_record_writer"
ADMIN_ROLE = "horkos_admin"
API_OWNER_LOGIN = "horkos_admin_owner"
PASSWORD_FILES = {GATEWAY_ROLE: "pg_gateway_password", WRITER_ROLE: "pg_writer_password",
                  ADMIN_ROLE: "pg_admin_password"}


COMPANY_ROLES = (GATEWAY_ROLE, ADMIN_ROLE)  # the record writer is one trusted login, not one per company


def login_name(role: str, company: str | None = None) -> str:
    """The login for a service role. Gateway and admin get one login per company, so the database scopes the session."""
    if company is None or role not in COMPANY_ROLES:
        return role
    if not re.fullmatch(r"[a-z0-9_-]{1,64}", company):  # it becomes part of a role name and a secret file name
        raise ValueError("unusable company name")
    return f"{role}_{company}"


def password_file(login: str) -> str:
    return PASSWORD_FILES.get(login) or f"pg_{login}_password"


def connect(role: str, company: str | None = None):
    """Connection for one service role, bound to one company when given. The password comes from its secret file."""
    import psycopg

    login = login_name(role, company)
    return psycopg.connect(host=config.env("PGHOST", "postgres"), port=int(config.env("PGPORT", "5432")),
                           dbname=config.env("PGDATABASE", "horkos"), user=login,
                           password=config.secret(password_file(login)).decode(), connect_timeout=5, target_session_attrs="read-write",
                           sslmode="verify-full", sslrootcert=config.ca_file())


def schema_sql() -> str:
    return SCHEMA_FILE.read_text(encoding="utf-8")


def apply_schema(cursor) -> None:
    """Run once as the table owner. Services never run DDL."""
    cursor.execute(schema_sql())
