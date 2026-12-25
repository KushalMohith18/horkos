"""The real schema and login script on a throwaway PostgreSQL server: what each service role can and cannot do.

Skipped when the PostgreSQL binaries (initdb, pg_ctl, psql) or a POSIX sh are not on PATH.
"""
import contextlib
import os
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from common import db, init_secrets

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {name: shutil.which(name) for name in ("initdb", "pg_ctl", "psql", "sh")}
MISSING = [name for name, path in TOOLS.items() if not path]
# A CI job that sets HORKOS_REQUIRE_LIVE_DB=1 must fail, not report these tests as skipped.
if MISSING and os.environ.get("HORKOS_REQUIRE_LIVE_DB"):
    raise RuntimeError(f"live database tests cannot run, missing on PATH: {', '.join(MISSING)}")
pytestmark = pytest.mark.skipif(bool(MISSING), reason="needs initdb, pg_ctl, psql and sh on PATH")


def run(args, env=None, sql=None):
    return subprocess.run(args, env=env, input=sql, capture_output=True, text=True, timeout=120)


@contextlib.contextmanager
def throwaway_server(base):
    init_secrets.main(base / "secrets")
    secrets_dir = base / "secrets" / "postgres"
    data = base / "data"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    superuser = (secrets_dir / "postgres_password").read_text()
    env = {**os.environ, "PGHOST": "127.0.0.1", "PGPORT": port, "PGPASSWORD": superuser, "PGDATABASE": "postgres"}
    done = run([TOOLS["initdb"], "-D", str(data), "-U", "postgres", "-E", "UTF8", "-A", "scram-sha-256",
                f"--pwfile={secrets_dir / 'postgres_password'}"])
    assert done.returncode == 0, done.stderr
    # Elsewhere than Windows the default socket directory may not be writable.
    sockets = "" if os.name == "nt" else f" -c unix_socket_directories={base}"
    # Clients connect with sslmode=verify-full, so the server must offer TLS with the local certificate.
    sockets += (f" -c ssl=on -c ssl_cert_file={(secrets_dir / 'tls_cert.pem').as_posix()}"
                f" -c ssl_key_file={(secrets_dir / 'tls_key.pem').as_posix()}")
    # No pipes: on Windows the server process would inherit them and the call would never return.
    started = subprocess.run([TOOLS["pg_ctl"], "-D", str(data), "-l", str(base / "server.log"), "-w",
                              "-o", f"-p {port} -c listen_addresses=127.0.0.1{sockets}", "start"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    assert started.returncode == 0, (base / "server.log").read_text(errors="replace")
    try:
        def psql(sql, role="postgres", company=None, api_owner=False):
            password = superuser if role == "postgres" else (secrets_dir / db.PASSWORD_FILES[role]).read_text()
            if company:
                sql = f"SET horkos.company = '{company}';\n{sql}"
            if api_owner:
                sql = f"SET horkos.api_owner = 'on';\n{sql}"
            return run([TOOLS["psql"], "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-U", role, "-d", "horkos"],
                       env={**env, "PGPASSWORD": password}, sql=sql)

        assert run([TOOLS["psql"], "-U", "postgres", "-c", "CREATE DATABASE horkos"], env=env).returncode == 0
        for _ in range(2):  # re-runnable
            done = run([TOOLS["psql"], "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "horkos",
                        "-f", str(db.SCHEMA_FILE)], env=env)
            assert done.returncode == 0, done.stderr
        done = run([TOOLS["sh"], (ROOT / "common" / "pg_init.sh").as_posix()],
                   env={**env, "POSTGRES_DB": "horkos", "HORKOS_SECRET_DIR": secrets_dir.as_posix()})
        assert done.returncode == 0, done.stderr
        psql.port, psql.secrets_dir, psql.env = port, secrets_dir, env
        yield psql
    finally:
        run([TOOLS["pg_ctl"], "-D", str(data), "-m", "immediate", "stop"])


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with throwaway_server(tmp_path_factory.mktemp("pg")) as psql:
        yield psql


def ok(result):
    assert result.returncode == 0, result.stderr
    return result.stdout.split()


def denied(result, why="permission denied"):
    assert result.returncode != 0 and why in result.stderr, result.stdout + result.stderr


GATEWAY, WRITER, ADMIN = db.GATEWAY_ROLE, db.WRITER_ROLE, db.ADMIN_ROLE
AUDIT = "SELECT append_audit('acme', 'a|b', 'c', 't', '{}');"


@pytest.mark.parametrize("sql", [
    "SELECT * FROM admin_users;", "SELECT * FROM audit_log;", AUDIT,
    "UPDATE object_owners SET owner = 'x';", "UPDATE share_grants SET revoked_at = NULL;",
    "UPDATE locks SET lifted_at = now();", "DELETE FROM revocations;",
    "INSERT INTO app_users (company, user_id, email) VALUES ('acme', 'u9', 'x@y.z');",
])
def test_gateway_is_refused(server, sql):
    denied(server(sql, GATEWAY, "acme"))


@pytest.mark.parametrize("sql", [
    "UPDATE access_rules SET roles = '{admin}';",
    "INSERT INTO access_rules (company, operation, roles, sensitivity, rate_limit_per_min) "
    "VALUES ('acme', 'x', '{}', 'normal', 1);",
    "DELETE FROM access_rules;", "SELECT * FROM events;", "SELECT * FROM admin_users;",
    "INSERT INTO audit_log (actor, action, target, prev_hash, hash) VALUES ('a', 'b', 'c', '\\x01', '\\x02');",
])
def test_writer_is_refused(server, sql):
    denied(server(sql, WRITER, "acme"))


def test_company_isolation_and_unset_company_sees_nothing(server):
    ok(server("INSERT INTO object_owners VALUES ('demo', 'order', '1', 'acme', 'u1');", GATEWAY, "acme"))
    count = "SELECT count(*) FROM object_owners;"
    assert ok(server(count, GATEWAY, "acme")) == ["1"]
    assert ok(server(count, GATEWAY, "globex")) == ["0"]
    assert ok(server(count, GATEWAY)) == ["0"]
    denied(server("INSERT INTO object_owners VALUES ('demo', 'order', '2', 'globex', 'u1');", GATEWAY, "acme"),
           "row-level security")


def test_gateway_adds_revocations_locks_users_and_claims_once(server):
    ok(server("INSERT INTO app_users (company, user_id) VALUES ('acme', 'u1');"
              "INSERT INTO revocations (company, session_ref, reason, created_by, expires_at) "
              "VALUES ('acme', 's', 'r', 'gateway', now());"
              "INSERT INTO locks (company, user_id, reason, created_by, expires_at) "
              "VALUES ('acme', 'u1', 'r', 'gateway', now());", GATEWAY, "acme"))
    claim = "INSERT INTO claims (company, kind, reference, state) VALUES ('acme', 'coupon', 'c', 'claimed');"
    ok(server(claim, GATEWAY, "acme"))
    denied(server(claim, GATEWAY, "acme"), "duplicate key")


def test_audit_chain_stays_linked_under_parallel_appends(server):
    with ThreadPoolExecutor(8) as pool:
        for result in pool.map(lambda i: server(AUDIT, WRITER if i % 2 else ADMIN, "acme"), range(16)):
            ok(result)
    linked = ("SELECT count(*), count(*) FILTER (WHERE prev_hash = COALESCE(p, '\\x')) FROM "
              "(SELECT prev_hash, lag(hash) OVER (ORDER BY id) AS p FROM audit_log) x;")
    # The integrity check runs as the table owner: admin reads are company-scoped, so the whole chain is not visible to it.
    assert ok(server(linked)) == ["16|16"]
    for sql in ("UPDATE audit_log SET actor = 'x';", "DELETE FROM audit_log;", "TRUNCATE audit_log;"):
        denied(server(sql), "append-only")  # even for the table owner
    denied(server("DELETE FROM audit_log;", ADMIN))


def test_admin_cannot_change_an_account_role_or_company(server):
    denied(server("UPDATE admin_users SET role = 'api_owner', company = NULL;", ADMIN))
    denied(server("UPDATE admin_users SET company = 'globex';", ADMIN))
    ok(server("UPDATE admin_users SET disabled = false WHERE false;", ADMIN))


def test_admin_sees_only_the_accounts_of_the_session_company(server):
    add = "INSERT INTO admin_users (company, username, role, password_hash) VALUES "
    ok(server(add + "('acme', 'a-acme', 'viewer', 'h');", ADMIN, "acme"))
    ok(server(add + "('globex', 'a-globex', 'viewer', 'h');", ADMIN, "globex"))
    ok(server(add + "(NULL, 'a-owner', 'api_owner', 'h');", ADMIN, api_owner=True))
    names = "SELECT username FROM admin_users ORDER BY username;"
    assert ok(server(names, ADMIN, "acme")) == ["a-acme"]
    assert ok(server(names, ADMIN, api_owner=True)) == ["a-owner"]
    # A code path that forgot to set a scope reaches no API owner account, and a company session cannot widen itself.
    assert ok(server(names, ADMIN)) == []
    assert ok(server(names, ADMIN, "acme", api_owner=True)) == ["a-acme"]
    assert ok(server("UPDATE admin_users SET password_hash = 'x' WHERE username = 'a-owner' RETURNING 1;", ADMIN)) == []
    denied(server(add + "(NULL, 'a-owner-2', 'api_owner', 'h');", ADMIN), "row-level security")
    denied(server(add + "('globex', 'a-x', 'viewer', 'h');", ADMIN, "acme"), "row-level security")
    assert ok(server("UPDATE admin_users SET disabled = true WHERE username = 'a-globex' RETURNING 1;",
                     ADMIN, "acme")) == []
    assert ok(server("SELECT company_for_username('a-globex');", ADMIN)) == ["globex"]
    denied(server("SELECT company_for_username('a-globex');", GATEWAY))


def test_claim_state_is_final_once_settled(server):
    ok(server("INSERT INTO claims (company, kind, reference, state) VALUES ('acme', 'payment', 'p-1', 'claimed');",
              GATEWAY, "acme"))
    ok(server("UPDATE claims SET state = 'settled' WHERE reference = 'p-1';", GATEWAY, "acme"))
    denied(server("UPDATE claims SET state = 'released' WHERE reference = 'p-1';", GATEWAY, "acme"),
           "claim state is final")
    denied(server("UPDATE claims SET state = 'claimed' WHERE reference = 'p-1';", GATEWAY, "acme"),
           "claim state is final")


def test_released_claim_can_be_claimed_again_but_not_settled_directly(server):
    ok(server("INSERT INTO claims (company, kind, reference, state) VALUES ('acme', 'coupon', 'r-1', 'claimed');",
              GATEWAY, "acme"))
    ok(server("UPDATE claims SET state = 'released' WHERE reference = 'r-1';", ADMIN, "acme"))
    denied(server("UPDATE claims SET state = 'settled' WHERE reference = 'r-1';", GATEWAY, "acme"),
           "claimed again")
    reclaim = "UPDATE claims SET state = 'claimed' WHERE reference = 'r-1' AND state = 'released' RETURNING state;"
    assert ok(server(reclaim, GATEWAY, "acme")) == ["claimed"]
    assert ok(server(reclaim, GATEWAY, "acme")) == []  # only one caller wins


def test_failed_login_setup_changes_no_login(server, tmp_path):
    init_secrets.main(tmp_path)  # new passwords; the last role is missing, so the third statement fails
    ok(server("ALTER ROLE horkos_admin RENAME TO horkos_admin_away;"))
    try:
        done = run([TOOLS["sh"], (ROOT / "common" / "pg_init.sh").as_posix()],
                   env={**server.env, "POSTGRES_DB": "horkos", "HORKOS_SECRET_DIR": (tmp_path / "postgres").as_posix()})
        assert done.returncode != 0, done.stdout
        ok(server("SELECT 1;", GATEWAY))  # still the old password
    finally:
        server("ALTER ROLE horkos_admin_away RENAME TO horkos_admin;")


def test_writer_raises_count_and_nothing_else(server):
    ok(server("INSERT INTO events (stream_position, event_id, kind, request_id, ts, decision, company) "
              "VALUES ('s-1', 'e-1', 'decision', 'r-1', now(), 'allow', 'acme');", WRITER))
    ok(server("UPDATE events SET count = count + 1 WHERE stream_position = 's-1';", WRITER))
    assert ok(server("SELECT count FROM events WHERE stream_position = 's-1';", ADMIN, "acme")) == ["2"]
    denied(server("UPDATE events SET decision = 'block' WHERE stream_position = 's-1';", WRITER))


def test_gateway_maps_a_login_email_to_its_company(server):
    ok(server("INSERT INTO app_users (company, user_id, email) VALUES ('acme', 'u-mail', 'lookup@acme.example');",
              ADMIN, "acme"))
    assert ok(server("SELECT company_for_email('lookup@acme.example');", GATEWAY)) == ["acme"]
    assert ok(server("SELECT company_for_email('nobody@acme.example');", GATEWAY)) == []


def test_audit_entry_must_name_actor_action_and_target(server):
    denied(server("SELECT append_audit('acme', '', 'c', 't', '{}');", ADMIN), "audit entries need")
    denied(server("SELECT append_audit('acme', 'a', '', 't', '{}');", ADMIN), "audit entries need")


def test_session_company_binds_the_audit_company(server):
    denied(server("SELECT append_audit('globex', 'a', 'c', 't', '{}');", ADMIN, "acme"),
           "must match the session company")


def test_admin_reads_only_its_company_audit_entries(server):
    ok(server("SELECT append_audit('globex', 'a', 'c', 't', '{}');", WRITER, "globex"))
    count = "SELECT count(*) FROM audit_log WHERE company = 'globex';"
    assert ok(server(count, ADMIN, "globex")) == ["1"]
    assert ok(server(count, ADMIN, "acme")) == ["0"]
    assert ok(server(count, WRITER)) != ["0"]  # the record writer copies every entry


def test_revoked_share_grant_cannot_be_revived(server):
    ok(server("INSERT INTO share_grants (company, type, object_id, grantee, actions, expires_at, reason, created_by) "
              "VALUES ('acme', 'order', 'sg-1', 'u1', '{read}', now() + interval '1 day', 'r', 'admin');", ADMIN, "acme"))
    ok(server("UPDATE share_grants SET revoked_at = now() WHERE object_id = 'sg-1';", ADMIN, "acme"))
    denied(server("UPDATE share_grants SET revoked_at = NULL WHERE object_id = 'sg-1';", ADMIN, "acme"),
           "cannot be revived")


def test_same_object_id_in_another_company_is_no_conflict(server):
    ok(server("INSERT INTO object_owners VALUES ('demo', 'order', '1', 'globex', 'u2');", GATEWAY, "globex"))
    denied(server("INSERT INTO object_owners VALUES ('demo', 'order', '1', 'acme', 'u1');", GATEWAY, "acme"),
           "duplicate key")


def test_db_connect_with_the_real_driver(server, monkeypatch):
    if not os.environ.get("HORKOS_REQUIRE_LIVE_DB"):
        pytest.importorskip("psycopg")
    monkeypatch.setenv("PGHOST", "127.0.0.1")
    monkeypatch.setenv("PGPORT", str(server.port))
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(server.secrets_dir))
    with db.connect(GATEWAY) as conn, conn.cursor() as cur:
        db.set_company(cur, "acme")
        cur.execute("SELECT current_user")
        assert cur.fetchone()[0] == GATEWAY


def test_failed_schema_run_leaves_no_tables(server, tmp_path):
    ok(run([TOOLS["psql"], "-U", "postgres", "-c", "CREATE DATABASE scratch"], env=server.env))
    broken = tmp_path / "broken.sql"
    # The failing statement goes just before COMMIT, so everything before it has run.
    broken.write_text(db.schema_sql().replace("\nCOMMIT;", "\nSELECT no_such_function();\nCOMMIT;"), encoding="utf-8")
    failed = run([TOOLS["psql"], "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "scratch", "-f", str(broken)],
                 env=server.env)
    assert failed.returncode != 0
    counted = run([TOOLS["psql"], "-tA", "-U", "postgres", "-d", "scratch", "-c",
                   "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'"], env=server.env)
    assert ok(counted) == ["0"]


def test_another_company_cannot_take_a_login_identifier(server):
    user = "INSERT INTO app_users (company, user_id, email) VALUES "
    ok(server(user + "('acme', 'dup-a', 'dup@shared.example');", ADMIN, "acme"))
    denied(server(user + "('globex', 'dup-g', 'dup@shared.example');", ADMIN, "globex"), "duplicate key")
    assert ok(server("SELECT company_for_email('dup@shared.example');", GATEWAY)) == ["acme"]
    add = "INSERT INTO admin_users (company, username, role, password_hash) VALUES "
    ok(server(add + "('acme', 'shared-name', 'viewer', 'h');", ADMIN, "acme"))
    denied(server(add + "('globex', 'shared-name', 'viewer', 'h');", ADMIN, "globex"), "duplicate key")
    assert ok(server("SELECT company_for_username('shared-name');", ADMIN)) == ["acme"]


def test_waiting_audit_append_gives_up_on_a_lock(server):
    holder = subprocess.Popen([TOOLS["psql"], "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "horkos"],
                              env=server.env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              text=True)
    holder.stdin.write("BEGIN;\nLOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE;\nSELECT pg_sleep(8);\nCOMMIT;\n")
    holder.stdin.close()
    try:
        time.sleep(2)  # let the holder take the lock
        started = time.monotonic()
        waited = server(AUDIT, ADMIN, "acme")
        assert time.monotonic() - started < 6
        denied(waited, "lock timeout")
    finally:
        # Not communicate(): it flushes the stdin closed above, which raises outside Windows.
        holder.wait(timeout=60)
        holder.stderr.close()


def test_admin_reads_company_less_audit_and_events_only_as_api_owner(server):
    entry = "SELECT append_audit(NULL, 'owner', 'set', 'o-1', '{}');"
    denied(server(entry, ADMIN), "must match the session company")
    denied(server("SELECT append_audit('acme', 'a', 'c', 't', '{}');", ADMIN), "must match the session company")
    ok(server(entry, ADMIN, api_owner=True))
    ok(server("INSERT INTO events (stream_position, event_id, kind, request_id, ts, decision) "
              "VALUES ('s-null', 'e-n', 'decision', 'r-n', now(), 'allow');", WRITER))
    assert ok(server("SELECT count(*) FROM audit_log WHERE target = 'o-1';", ADMIN, api_owner=True)) == ["1"]
    assert ok(server("SELECT count(*) FROM events WHERE stream_position = 's-null';", ADMIN, api_owner=True)) == ["1"]
    assert ok(server("SELECT count(*) FROM audit_log WHERE target = 'o-1';", ADMIN)) == ["0"]
    assert ok(server("SELECT count(*) FROM events WHERE stream_position = 's-null';", ADMIN)) == ["0"]
    assert ok(server("SELECT count(*) FROM audit_log WHERE target = 'o-1';", ADMIN, "acme")) == ["0"]
    assert ok(server("SELECT count(*) FROM events WHERE stream_position = 's-null';", ADMIN, "acme")) == ["0"]


def test_usernames_and_emails_are_unique_ignoring_case(server):
    add = "INSERT INTO admin_users (company, username, role, password_hash) VALUES "
    ok(server(add + "('acme', 'Case-Name', 'viewer', 'h');", ADMIN, "acme"))
    denied(server(add + "('acme', 'case-name', 'viewer', 'h');", ADMIN, "acme"), "duplicate key")
    assert ok(server("SELECT company_for_username('CASE-NAME');", ADMIN)) == ["acme"]
    user = "INSERT INTO app_users (company, user_id, email) VALUES "
    ok(server(user + "('acme', 'ci-1', 'Mixed@Case.example');", ADMIN, "acme"))
    denied(server(user + "('globex', 'ci-2', 'mixed@case.example');", ADMIN, "globex"), "duplicate key")
    assert ok(server("SELECT company_for_email('MIXED@case.example');", GATEWAY)) == ["acme"]


def test_migrations_apply_once_and_a_failed_file_leaves_nothing(server, tmp_path):
    psycopg = pytest.importorskip("psycopg")
    from common import migrate

    folder = tmp_path / "migrations"
    folder.mkdir()
    (folder / "0001_probe.sql").write_text("CREATE TABLE probe_one (id int);")
    (folder / "0002_broken.sql").write_text("CREATE TABLE probe_two (id int); SELECT nope;")

    def connect():
        return psycopg.connect(host="127.0.0.1", port=server.port, dbname="horkos", user="postgres",
                               password=server.env["PGPASSWORD"])

    with connect() as conn, pytest.raises(psycopg.Error):
        migrate.migrate(conn, folder)
    assert ok(server("SELECT name FROM schema_migrations ORDER BY name;")) == ["0001_probe.sql"]
    assert ok(server("SELECT to_regclass('probe_two');")) == []
    (folder / "0002_broken.sql").write_text("CREATE TABLE probe_two (id int);")
    with connect() as conn:
        assert migrate.migrate(conn, folder) == ["0002_broken.sql"]
        assert migrate.migrate(conn, folder) == []
    assert ok(server("SELECT name FROM schema_migrations ORDER BY name;")) == ["0001_probe.sql", "0002_broken.sql"]


def test_shipped_migration_is_idempotent_on_the_built_schema(server):
    psycopg = pytest.importorskip("psycopg")
    from common import migrate

    with psycopg.connect(host="127.0.0.1", port=server.port, dbname="horkos", user="postgres",
                         password=server.env["PGPASSWORD"]) as conn:
        migrate.migrate(conn)
        assert migrate.migrate(conn) == []
    assert ok(server("SELECT count(*) FROM pg_indexes WHERE indexname = 'app_users_email_ci';")) == ["1"]
