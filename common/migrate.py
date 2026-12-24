"""Applies common/migrations/*.sql once each, in name order, as the table owner (postgres).

schema.sql runs only on an empty data directory, so every later schema change goes in a migration file.
Each file runs in its own transaction together with its record, so a failing file leaves nothing behind
and stops the run. Run: python -m common.migrate (PGHOST, PGPORT, PGDATABASE; secret postgres_password).
"""
import re
from pathlib import Path

from common import config, db
from common.seed import COMPANIES

MIGRATIONS = Path(__file__).with_name("migrations")
RECORDS = "schema_migrations"


def migrate(conn, folder: Path = MIGRATIONS) -> list[str]:
    """Returns the names of the files applied now. Files already recorded are skipped."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(f"CREATE TABLE IF NOT EXISTS {RECORDS} (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
        cur.execute(f"SELECT name FROM {RECORDS}")
        done = {row[0] for row in cur.fetchall()}
    applied = []
    for path in sorted(folder.glob("*.sql")):
        if path.name in done:
            continue
        # A concurrent run that records the same file first fails this insert, and this transaction rolls back.
        with conn.transaction(), conn.cursor() as cur:
            cur.execute(path.read_text(encoding="utf-8"))
            cur.execute(f"INSERT INTO {RECORDS} (name) VALUES (%s)", (path.name,))
        applied.append(path.name)
    return applied


def provision_logins(conn, secret_dir: Path, companies=COMPANIES) -> None:
    """Sets the password of every service login and maps company logins in db_logins. Idempotent; run after migrate.

    Passwords come from the same secret files pg_init.sh reads, so a database made by either path gets the same logins.
    """
    from psycopg import sql

    plan = [(db.login_name(role), role, None, False) for role in (db.GATEWAY_ROLE, db.WRITER_ROLE, db.ADMIN_ROLE)]
    plan += [(db.login_name(role, c), role, c, False) for c in companies for role in db.COMPANY_ROLES]
    plan.append((db.API_OWNER_LOGIN, db.ADMIN_ROLE, None, True))
    with conn.transaction(), conn.cursor() as cur:
        # Keeps the password statements out of the server log, also when one fails, as pg_init.sh does.
        cur.execute("SET LOCAL log_statement = 'none'")
        cur.execute("SET LOCAL log_min_error_statement = 'panic'")
        for login, role, company, api_owner in plan:
            password = (secret_dir / db.password_file(login)).read_bytes().strip().decode()
            if not re.fullmatch(r"[A-Za-z0-9_-]+", password):
                raise RuntimeError(f"unusable password file for {login}")
            if login != role:
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (login,))
                if cur.fetchone() is None:
                    cur.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(login)))
                cur.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(role), sql.Identifier(login)))
            cur.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(login), sql.Literal(password)))
            if login != role:
                cur.execute("INSERT INTO db_logins (login, company, api_owner) VALUES (%s, %s, %s) "
                            "ON CONFLICT (login) DO UPDATE SET company = EXCLUDED.company, api_owner = EXCLUDED.api_owner",
                            (login, company, api_owner))


def main() -> None:
    import time

    import psycopg

    # The server may still be starting, so retry the connection for up to about two minutes.
    for attempt in range(60):
        try:
            conn = psycopg.connect(host=config.env("PGHOST", "postgres"), port=int(config.env("PGPORT", "5432")),
                                   dbname=config.env("PGDATABASE", "horkos"), user="postgres",
                                   password=config.secret("postgres_password").decode(), connect_timeout=5)
            break
        except psycopg.OperationalError:
            if attempt == 59:
                raise
            time.sleep(2)
    with conn:
        print("applied:", ", ".join(migrate(conn)) or "none")
        provision_logins(conn, Path(config.env("HORKOS_SECRETS_DIR", "/run/horkos")))


if __name__ == "__main__":
    main()
