"""Ticket #118: a service login cannot widen its own company scope in the database.

The live tests reuse the throwaway PostgreSQL server from test_db_live.py and are skipped when its tools are missing.
The client logs in as its `acme` login, then sets the company to `globex` inside the same session. The setting has
no effect: the company comes from the login, so the switch must not reach globex rows or write globex rows, and the
record writer must not name another company in an audit entry.
"""
import shutil

import pytest

from common import db
from tests.test_db_live import ADMIN, AUDIT, GATEWAY, WRITER, ok, server  # noqa: F401  (server is a fixture)

LIVE_TOOLS = all(shutil.which(name) for name in ("initdb", "pg_ctl", "psql", "sh"))
live = pytest.mark.skipif(not LIVE_TOOLS, reason="needs initdb, pg_ctl, psql and sh on PATH")

WIDEN = "SET horkos.company = 'globex';\n"


@live
def test_gateway_bound_to_acme_cannot_read_globex_rows_after_switching(server):
    ok(server("INSERT INTO object_owners VALUES ('demo', 'order', 'g-118-1', 'globex', 'u1');", GATEWAY, "globex"))
    # Control: the row is visible to its own company, so an empty result after the switch means the scope held.
    assert ok(server("SELECT count(*) FROM object_owners WHERE id = 'g-118-1';", GATEWAY, "globex")) == ["1"]
    result = server(WIDEN + "SELECT count(*) FROM object_owners WHERE company = 'globex';", GATEWAY, "acme")
    # Either the switch is refused, or the globex rows stay invisible. Seeing them is the defect.
    assert result.returncode != 0 or result.stdout.split() == ["0"], result.stdout + result.stderr


@live
def test_gateway_bound_to_acme_cannot_write_globex_rows_after_switching(server):
    result = server(WIDEN + "INSERT INTO object_owners VALUES ('demo', 'order', 'g-118-2', 'globex', 'u1');",
                    GATEWAY, "acme")
    assert result.returncode != 0, result.stdout + result.stderr
    assert ok(server("SELECT count(*) FROM object_owners WHERE id = 'g-118-2';", GATEWAY, "globex")) == ["0"]


@live
def test_exactly_eight_service_logins_exist(server):
    # Gateway, writer and admin, the gateway and admin login of each company, and the API owner login.
    assert ok(server("SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname LIKE 'horkos%';")) == ["8"]


@live
def test_record_writer_has_one_login_and_no_company_login(server):
    # The writer is one trusted component. A per-company writer login would inherit its unscoped policies.
    assert ok(server("SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname LIKE 'horkos\\_record\\_writer\\_%';")) == ["0"]
    assert ok(server("SELECT count(*) FROM db_logins WHERE login LIKE 'horkos\\_record\\_writer\\_%';")) == ["0"]


@live
def test_admin_bound_to_acme_cannot_write_a_globex_account_after_switching(server):
    add = ("INSERT INTO admin_users (company, username, role, password_hash) "
           "VALUES ('globex', 'a-118-globex', 'viewer', 'h');")
    result = server(WIDEN + add, ADMIN, "acme")
    assert result.returncode != 0, result.stdout + result.stderr


def test_connect_binds_the_company_into_the_login_name():
    assert db.login_name(db.GATEWAY_ROLE, "acme") == "horkos_gateway_acme"
    assert db.login_name(db.ADMIN_ROLE) == db.ADMIN_ROLE
    assert db.password_file("horkos_gateway_acme") == "pg_horkos_gateway_acme_password"
    assert db.password_file(db.API_OWNER_LOGIN) == "pg_horkos_admin_owner_password"


API_OWNER_ON = "SET horkos.api_owner = 'on';\n"
OWNER_NAMES = "SELECT username FROM admin_users WHERE company IS NULL;"


@live
def test_admin_login_cannot_declare_itself_api_owner_to_read_owner_accounts(server):
    # The admin login sets the flag itself, with no company bound. Owner accounts must stay unreachable.
    # Seed one owner account as the superuser (bypasses RLS), so an empty result means it is hidden.
    ok(server("INSERT INTO admin_users (company, username, role, password_hash) "
              "VALUES (NULL, 'a-118-owner-seed', 'api_owner', 'h') ON CONFLICT DO NOTHING;", "postgres"))
    # Control: the owner login sees the seeded owner account, so an empty result below means it is hidden.
    assert "a-118-owner-seed" in ok(server(OWNER_NAMES, ADMIN, api_owner=True))
    result = server(API_OWNER_ON + OWNER_NAMES, ADMIN)
    assert result.returncode != 0 or "a-118-owner-seed" not in result.stdout, result.stdout + result.stderr


@live
def test_admin_login_bound_to_a_company_cannot_declare_api_owner_to_read_owner_accounts(server):
    # Seed one owner account as the superuser (bypasses RLS), so an empty result means it is hidden.
    ok(server("INSERT INTO admin_users (company, username, role, password_hash) "
              "VALUES (NULL, 'a-118-owner-seed', 'api_owner', 'h') ON CONFLICT DO NOTHING;", "postgres"))
    result = server(API_OWNER_ON + OWNER_NAMES, ADMIN, "acme")
    assert result.returncode != 0 or "a-118-owner-seed" not in result.stdout, result.stdout + result.stderr


@live
def test_admin_login_cannot_add_an_api_owner_account_by_declaring_the_flag(server):
    add = ("INSERT INTO admin_users (company, username, role, password_hash) "
           "VALUES (NULL, 'a-118-owner', 'api_owner', 'h');")
    result = server(API_OWNER_ON + add, ADMIN)
    assert result.returncode != 0, result.stdout + result.stderr
