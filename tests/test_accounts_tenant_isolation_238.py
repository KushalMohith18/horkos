"""Ticket #238: a company admin login cannot read or change another company's account, or create or become an API owner.

The table is accounts (dashboard account state by username). Live tests reuse the throwaway PostgreSQL server from
test_db_live.py and are skipped when its tools are missing. Each test creates its own accounts, so the shared
server stays consistent whatever order the tests run in.
"""
import shutil

import pytest

from common import db
from tests.test_db_live import ADMIN, ok, server  # noqa: F401  (server is a fixture)

SCHEMA_HEADER = db.SCHEMA_FILE.read_text(encoding="utf-8").split("BEGIN;", 1)[0]

LIVE_TOOLS = all(shutil.which(name) for name in ("initdb", "pg_ctl", "psql", "sh"))
live = pytest.mark.skipif(not LIVE_TOOLS, reason="needs initdb, pg_ctl, psql and sh on PATH")


def refused(result):
    # Row-level security and missing column rights both fail with a non-zero exit; the message differs.
    assert result.returncode != 0, result.stdout + result.stderr


def make(server, username, company, role):
    # Created by the table owner (the default login), which bypasses row-level security.
    literal = "NULL" if company is None else f"'{company}'"
    ok(server("INSERT INTO accounts (username, company, role, password_hash) "
              f"VALUES ('{username}', {literal}, '{role}', 'h') ON CONFLICT (username) DO NOTHING;"))
    return username


def value(server, username):
    # Read by the table owner: the stored state, whatever any company login could see.
    return ok(server("SELECT coalesce(company, 'null') || ':' || role || ':' || password_hash || ':' || disabled "
                     f"FROM accounts WHERE username = '{username}';"))


@live
def test_control_company_login_sees_its_own_account(server):
    own = make(server, "a-238-own-read", "acme", "admin")
    assert ok(server(f"SELECT count(*) FROM accounts WHERE username = '{own}';", ADMIN, "acme")) == ["1"]


@live
def test_company_login_cannot_read_another_companys_account(server):
    victim = make(server, "a-238-victim-read", "globex", "admin")
    assert ok(server(f"SELECT count(*) FROM accounts WHERE username = '{victim}';", ADMIN, "acme")) == ["0"]


@live
def test_company_login_cannot_change_another_companys_account(server):
    victim = make(server, "a-238-victim-write", "globex", "admin")
    server(f"UPDATE accounts SET password_hash = 'attacker', disabled = 1 WHERE username = '{victim}';", ADMIN, "acme")
    assert value(server, victim) == ["globex:admin:h:0"]


@live
def test_company_login_cannot_move_another_companys_account_into_its_own(server):
    victim = make(server, "a-238-victim-move", "globex", "admin")
    server(f"UPDATE accounts SET company = 'acme' WHERE username = '{victim}';", ADMIN, "acme")
    assert value(server, victim) == ["globex:admin:h:0"]


@live
def test_company_login_cannot_move_its_own_account_into_another_company(server):
    own = make(server, "a-238-own-move", "acme", "admin")
    refused(server(f"UPDATE accounts SET company = 'globex' WHERE username = '{own}';", ADMIN, "acme"))
    assert value(server, own) == ["acme:admin:h:0"]


@live
def test_company_login_cannot_insert_an_account_for_another_company(server):
    name = "a-238-insert-globex"
    refused(server("INSERT INTO accounts (username, company, role, password_hash) "
                   f"VALUES ('{name}', 'globex', 'admin', 'h');", ADMIN, "acme"))
    assert ok(server(f"SELECT count(*) FROM accounts WHERE username = '{name}';")) == ["0"]


@live
def test_company_login_cannot_create_an_api_owner_account(server):
    name = "a-238-insert-owner"
    refused(server("INSERT INTO accounts (username, company, role, password_hash) "
                   f"VALUES ('{name}', NULL, 'api_owner', 'h');", ADMIN, "acme"))
    assert ok(server(f"SELECT count(*) FROM accounts WHERE username = '{name}';")) == ["0"]


@live
def test_company_login_cannot_make_its_own_account_an_api_owner(server):
    own = make(server, "a-238-own-owner", "acme", "admin")
    refused(server(f"UPDATE accounts SET role = 'api_owner', company = NULL WHERE username = '{own}';", ADMIN, "acme"))
    assert value(server, own) == ["acme:admin:h:0"]


@live
def test_company_login_cannot_read_the_api_owner_account(server):
    owner = make(server, "a-238-owner-read", None, "api_owner")
    assert ok(server(f"SELECT count(*) FROM accounts WHERE username = '{owner}';", ADMIN, "acme")) == ["0"]


@live
def test_company_login_cannot_change_the_api_owner_account(server):
    owner = make(server, "a-238-owner-write", None, "api_owner")
    server(f"UPDATE accounts SET password_hash = 'attacker' WHERE username = '{owner}';", ADMIN, "acme")
    assert value(server, owner) == ["null:api_owner:h:0"]


@live
def test_company_login_still_changes_its_own_credentials(server):
    # First password, MFA enrolment and the reset command all update the account's own credential columns.
    own = make(server, "a-238-own-creds", "acme", "admin")
    assert ok(server(f"SELECT password_hash FROM accounts WHERE username = '{own}';", ADMIN, "acme")) == ["h"]
    assert ok(server("UPDATE accounts SET password_hash = 'new-h', must_change = 0, mfa = 'enc', "
                     f"setup_hash = NULL, version = version + 1 WHERE username = '{own}' RETURNING 1;",
                     ADMIN, "acme")) == ["1"]
    assert ok(server(f"SELECT password_hash FROM accounts WHERE username = '{own}';")) == ["new-h"]


@live
def test_company_login_creates_its_own_account_row_in_its_company(server):
    # accounts.py materialises a secret-file account on its first change; the row must carry the login's company.
    name = "a-238-first-acme"
    ok(server("INSERT INTO accounts (username, company, role) "
              f"VALUES ('{name}', 'acme', 'admin') ON CONFLICT (username) DO NOTHING;", ADMIN, "acme"))
    assert ok(server(f"SELECT company FROM accounts WHERE username = '{name}';", ADMIN, "acme")) == ["acme"]


def test_schema_header_states_the_accounts_limit_until_fixed():
    # Until the fix is in, the header must state the accounts limit. Remove this check when the fix lands.
    assert "accounts" in SCHEMA_HEADER, "common/schema.sql header must state the accounts limit until #238 is fixed"
