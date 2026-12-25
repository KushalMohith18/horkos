"""The throwaway PostgreSQL server of tests/test_db_live.py for tests of the admin service: one server per run,
emptied before each test. Tests take the `pg` fixture (tests/conftest.py); a restarted app or store sees the same rows."""
import psycopg

from common import db

server = None  # the running server, set by the fixture


def _dsn(role: str) -> str:
    name = "postgres_password" if role == "postgres" else db.password_file(role)
    password = (server.secrets_dir / name).read_text().strip()
    return f"postgresql://{role}:{password}@127.0.0.1:{server.port}/horkos?connect_timeout=5"


def dsns() -> dict:
    """Keyword arguments for Store(...) and create_app(...): every admin login, and the writer."""
    return {"dsn": _dsn, "writer_dsn": _dsn(db.WRITER_ROLE)}


def query(sql: str, args=()) -> list:
    """Runs as the superuser, so a test can see and arrange rows that the service roles cannot."""
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        cur = conn.execute(sql, args)
        return cur.fetchall() if cur.description else []


def backdate(target: str, ts: float) -> None:
    """Moves an audit entry into the past; the database sets the time and refuses updates."""
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE audit_log SET ts = to_timestamp(%s) WHERE target = %s", (ts, target))


def wipe() -> None:
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        # connections left by earlier tests are dropped, or they pile up to max_connections
        conn.execute("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity "
                     "WHERE datname = 'horkos' AND pid <> pg_backend_pid()")
        conn.execute("SET session_replication_role = replica")  # the audit log refuses TRUNCATE otherwise
        tables = [r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'db_logins'")]
        conn.execute(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY")
