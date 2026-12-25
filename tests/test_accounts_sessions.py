"""Account state that ends sessions (#40): reset and password change void every session at once.

On the real schema, with the admin role (tests/pg.py).
"""
import pytest

from admin import accounts
from admin.store import Store


@pytest.fixture
def store(pg):
    # As in production, accounts are read and written on their company's login (#238): these tests run as acme.
    s = Store(**pg.dsns())
    with s.account_transaction("acme"):
        yield s


def test_reset_voids_every_session_and_forces_password_and_mfa_again(store):
    accounts.set_password(store, "a1", "old-hash", 0)
    accounts.save_mfa(store, "a1", "mfa-record", None)
    before = accounts.get(store, "a1")["version"]

    accounts.reset(store, "a1", "new-hash", accounts.hash_code("setup-code"))

    after = accounts.get(store, "a1")
    assert after["version"] == before + 1
    assert after["must_change"] == 1
    assert after["mfa"] is None
    assert after["setup_hash"] == accounts.hash_code("setup-code")


def test_password_change_bumps_session_version_and_rejects_a_stale_version(store):
    assert accounts.set_password(store, "a1", "h1", 0) is True
    version = accounts.get(store, "a1")["version"]

    # A session or a second request that read the old version must not win.
    assert accounts.set_password(store, "a1", "h2", 0) is False
    assert accounts.set_password(store, "a1", "h2", version) is True
    assert accounts.get(store, "a1")["version"] == version + 1


def test_stale_mfa_write_after_reset_is_refused(store):
    accounts.set_password(store, "a1", "h1", 0)
    version = accounts.get(store, "a1")["version"]
    accounts.reset(store, "a1", "h2", accounts.hash_code("code"))

    # The second factor saved against the pre-reset version must not survive the reset.
    assert accounts.save_mfa(store, "a1", "stale-record", None, version) is False
    assert accounts.get(store, "a1")["mfa"] is None


def test_bump_version_alone_invalidates_outstanding_version_reads(store):
    accounts.set_password(store, "a1", "h1", 0)
    version = accounts.get(store, "a1")["version"]
    accounts.bump_version(store, "a1")
    assert accounts.set_password(store, "a1", "h2", version) is False
