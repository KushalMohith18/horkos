"""Ticket #118 upgrade: a database made before the company logins gets them, and the legacy writer logins are disabled.

Runs migrate and provision_logins on a throwaway PostgreSQL server, the way the migrate service does on an existing
database. Skipped when the PostgreSQL binaries (initdb, pg_ctl, psql) or a POSIX sh are not on PATH.
"""
import os
import subprocess
import shutil
import socket
from pathlib import Path

import psycopg
import pytest

from common import db, init_secrets, migrate
from tests.test_db_live import TOOLS, run

MISSING = [name for name, path in TOOLS.items() if not path]
pytestmark = pytest.mark.skipif(bool(MISSING), reason="needs initdb, pg_ctl, psql and sh on PATH")
LEGACY_WRITER = "horkos_record_writer_acme"


@pytest.fixture(scope="module")
def upgraded(tmp_path_factory):
    base = tmp_path_factory.mktemp("upgrade")
    init_secrets.main(base / "secrets")
    secrets_dir = base / "secrets" / "postgres"
    superuser = (secrets_dir / "postgres_password").read_text().strip()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    env = {**os.environ, "PGHOST": "127.0.0.1", "PGPORT": port, "PGPASSWORD": superuser, "PGDATABASE": "postgres"}
    data = base / "data"
    assert run([TOOLS["initdb"], "-D", str(data), "-U", "postgres", "-E", "UTF8", "-A", "scram-sha-256",
                f"--pwfile={secrets_dir / 'postgres_password'}"]).returncode == 0
    sockets = "" if os.name == "nt" else f" -c unix_socket_directories={base}"
    # No pipes: on Windows the server process would inherit them and the call would never return.
    started = subprocess.run([TOOLS["pg_ctl"], "-D", str(data), "-l", str(base / "server.log"), "-w",
                              "-o", f"-p {port} -c listen_addresses=127.0.0.1{sockets}", "start"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    assert started.returncode == 0, (base / "server.log").read_text(errors="replace")
    try:
        assert run([TOOLS["psql"], "-U", "postgres", "-c", "CREATE DATABASE horkos"], env=env).returncode == 0
        # The schema is in place, but the logins are not: the state before this change's logins existed.
        assert run([TOOLS["psql"], "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "horkos", "-f", str(db.SCHEMA_FILE)],
                   env=env).returncode == 0
        # A per-company record writer login, as created before the writer was made one login.
        legacy = (f"CREATE ROLE {LEGACY_WRITER} LOGIN PASSWORD 'legacy-only';"
                  f"GRANT {db.WRITER_ROLE} TO {LEGACY_WRITER};"
                  f"INSERT INTO db_logins (login, company, api_owner) VALUES ('{LEGACY_WRITER}', 'acme', false);")
        assert run([TOOLS["psql"], "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "horkos"], env=env,
                   sql=legacy).returncode == 0

        def as_login(login, sql, password=None):
            if password is None:
                password = superuser if login == "postgres" else (secrets_dir / db.password_file(login)).read_text().strip()
            return run([TOOLS["psql"], "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-U", login, "-d", "horkos"],
                       env={**env, "PGPASSWORD": password}, sql=sql)

        with psycopg.connect(host="127.0.0.1", port=int(port), dbname="horkos", user="postgres",
                             password=superuser) as conn:
            applied = migrate.migrate(conn)
            migrate.provision_logins(conn, secrets_dir)
            migrate.provision_logins(conn, secrets_dir)  # a second run changes nothing
        assert applied == sorted(path.name for path in migrate.MIGRATIONS.glob("*.sql"))
        yield as_login
    finally:
        run([TOOLS["pg_ctl"], "-D", str(data), "-m", "immediate", "stop"])


def ok(result):
    assert result.returncode == 0, result.stderr
    return result.stdout.split()


def test_upgrade_gives_every_gateway_admin_and_owner_login_its_password(upgraded):
    assert ok(upgraded("postgres", "SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname LIKE 'horkos%';")) == ["8"]
    for login in ("horkos_gateway_acme", "horkos_gateway_globex", "horkos_admin_acme", "horkos_admin_globex",
                  db.API_OWNER_LOGIN, db.GATEWAY_ROLE, db.WRITER_ROLE, db.ADMIN_ROLE):
        assert ok(upgraded(login, "SELECT 1;")) == ["1"], login


def test_upgrade_disables_the_legacy_writer_login_and_its_mapping(upgraded):
    assert ok(upgraded("postgres", f"SELECT rolcanlogin FROM pg_roles WHERE rolname = '{LEGACY_WRITER}';")) == ["f"]
    assert ok(upgraded("postgres", f"SELECT count(*) FROM db_logins WHERE login = '{LEGACY_WRITER}';")) == ["0"]
    assert upgraded(LEGACY_WRITER, "SELECT 1;", password="legacy-only").returncode != 0


def test_upgraded_company_login_sees_only_its_company(upgraded):
    ok(upgraded("postgres", "INSERT INTO object_owners VALUES ('demo', 'order', 'up-acme', 'acme', 'u1'),"
                            "('demo', 'order', 'up-globex', 'globex', 'u1');"))
    count = "SELECT count(*) FROM object_owners WHERE id LIKE 'up-%';"
    assert ok(upgraded("horkos_gateway_acme", count)) == ["1"]
    assert ok(upgraded("horkos_gateway_globex", count)) == ["1"]
    # 0002 scoped the admin store tables by a session setting; after 0006 the setting changes nothing.
    ok(upgraded("postgres", "INSERT INTO id_names VALUES ('globex', 'up_id', NULL);"))
    widened = "SET horkos.company = 'globex'; SELECT count(*) FROM id_names WHERE name = 'up_id';"
    assert ok(upgraded("horkos_admin_acme", widened)) == ["0"]
    assert ok(upgraded("horkos_admin_globex", widened)) == ["1"]


def test_upgraded_owner_login_is_the_api_owner(upgraded):
    assert ok(upgraded(db.API_OWNER_LOGIN, "SELECT horkos_login_api_owner();")) == ["t"]
    assert ok(upgraded("horkos_admin_acme", "SELECT horkos_login_api_owner();")) == ["f"]
