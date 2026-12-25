"""Ticket #238 (review of #244): rows from before row-level security, and which login a sign-in name gets.

Real PostgreSQL through tests/pg.py; skipped when its tools are missing, like the other live tests.
"""
from admin import accounts, auth, reset_account
from admin.store import Store

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1", "setup_code": "setup-a"},
    {"username": "api-owner", "company": None, "role": "api_owner", "password": "pw-owner-1", "setup_code": "setup-o"},
]


def test_row_from_before_row_security_gets_its_company_and_can_be_reset(pg):
    # As the old _update wrote it: a company NULL row with no role. A company login cannot see it.
    pg.query("INSERT INTO accounts (username, password_hash) VALUES ('acme-admin', 'old-hash')")
    store, users = Store(**pg.dsns()), auth.load_users(USERS)
    try:
        assert accounts.read(store, users, "acme-admin")["password_hash"] is None  # invisible: defaults

        accounts.backfill(store, users)

        assert pg.query("SELECT company FROM accounts WHERE username = 'acme-admin'") == [("acme",)]
        assert accounts.read(store, users, "acme-admin")["password_hash"] == "old-hash"
        _, setup_code = reset_account.reset(store, users, "acme-admin")
        row = accounts.read(store, users, "acme-admin")
        assert row["setup_hash"] == accounts.hash_code(setup_code) and row["must_change"] == 1
        assert pg.query("SELECT company FROM audit_log WHERE target = 'user:acme-admin' AND action = 'account.reset'") \
            == [("acme",)]
    finally:
        store.close()


def test_sign_in_name_gets_the_api_owner_login_only_for_an_api_owner_account(pg):
    pg.query("INSERT INTO accounts (username, company, role, password_hash) VALUES ('db-owner', NULL, 'api_owner', 'h')")
    store, users = Store(**pg.dsns()), auth.load_users(USERS)
    try:
        assert accounts.scope(store, users, "nobody") == accounts.NO_COMPANY
        assert accounts.read(store, users, "nobody")["role"] is None
        assert accounts.scope(store, users, "acme-admin") == "acme"
        assert accounts.scope(store, users, "api-owner") is None  # secret-file API owner
        assert accounts.scope(store, users, "db-owner") is None  # database API owner, not in the secret file
    finally:
        store.close()
