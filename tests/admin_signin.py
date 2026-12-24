"""Full dashboard sign-in for tests that only need a session: password, TOTP enrolment, first code."""
import time

from cryptography.fernet import Fernet

from admin import mfa
from common import keys

LOGIN = "/admin/v1/auth/login"
MFA = "/admin/v1/auth/mfa"


def use_mfa_key(monkeypatch, tmp_path):
    (tmp_path / "admin_mfa_key").write_bytes(Fernet.generate_key())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))


async def sign_in(client, username, password):
    """The session response, or the refused login response. Re-enrols each time so no code is ever replayed."""
    await client._transport.app.state.redis.delete(keys.admin_mfa(username))
    r = await client.post(LOGIN, json={"username": username, "password": password})
    if r.status_code != 202:
        return r
    secret = (await client.post(MFA + "/enroll")).json()["secret"]
    code = mfa._code(secret, int(time.time()) // mfa.STEP)
    return await client.post(MFA + "/enroll/confirm", json={"code": code})
