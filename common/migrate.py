"""Applies common/migrations/*.sql once each, in name order, as the table owner (postgres).

schema.sql runs only on an empty data directory, so every later schema change goes in a migration file.
Each file runs in its own transaction together with its record, so a failing file leaves nothing behind
and stops the run. Run: python -m common.migrate (PGHOST, PGPORT, PGDATABASE; secret postgres_password). PGHOST lists both nodes;
the connection goes to the one that accepts writes, so a migration never runs against a standby.
"""
from pathlib import Path

from common import config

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


def main() -> None:
    import psycopg

    with psycopg.connect(host=config.env("PGHOST", "postgres"), port=int(config.env("PGPORT", "5432")),
                         dbname=config.env("PGDATABASE", "horkos"), user="postgres",
                         password=config.secret("postgres_password").decode(), connect_timeout=5,
                         target_session_attrs="read-write", sslmode="verify-full", sslrootcert=config.ca_file()) as conn:
        print("applied:", ", ".join(migrate(conn)) or "none")


if __name__ == "__main__":
    main()
