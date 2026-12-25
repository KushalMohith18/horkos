"""Full dashboard sign-in for tests that only need a session: password, TOTP enrolment, first code."""
import time

from cryptography.fernet import Fernet

from admin import accounts, mfa
from tests import pg

LOGIN = "/admin/v1/auth/login"
MFA = "/admin/v1/auth/mfa"


def use_mfa_key(monkeypatch, tmp_path):
    (tmp_path / "admin_mfa_key").write_bytes(Fernet.generate_key())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))


async def sign_in(client, username, password):
    """The session response, or the refused login response. Starts from a new account every time."""
    state = client._transport.app.state
    pg.query("DELETE FROM accounts WHERE username = %s", (username,))
    r = await client.post(LOGIN, json={"username": username, "password": password})
    if r.status_code != 202:
        return r
    state.users[username]["setup"] = accounts.hash_code("test-setup-code")
    r = await client.post("/admin/v1/auth/password",
                          json={"new_password": "a-new-test-password", "setup_code": "test-setup-code"})
    assert r.json() == {"next": "enroll"}, r.text
    secret = (await client.post(MFA + "/enroll")).json()["secret"]
    code = mfa._code(secret, int(time.time()) // mfa.STEP)
    return await client.post(MFA + "/enroll/confirm", json={"code": code})
