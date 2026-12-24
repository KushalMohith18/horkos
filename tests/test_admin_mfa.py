"""TOTP, sealed secrets and recovery codes. Pure functions, no HTTP."""
import base64

import pytest
from cryptography.fernet import Fernet

from admin import mfa

# RFC 6238 SHA1 test secret; 6-digit form of the RFC's 8-digit vector at T=59 is 287082.
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_rfc6238_vector():
    assert mfa._code(RFC_SECRET, 59 // 30) == "287082"


def test_match_step_accepts_drift_window_only():
    now = 59
    assert mfa.match_step(RFC_SECRET, "287082", -1, now=now) == 1
    assert mfa.match_step(RFC_SECRET, "287082", -1, now=now + 30) == 1  # one step later: still in window
    assert mfa.match_step(RFC_SECRET, "287082", -1, now=now + 90) is None  # two steps later: refused


def test_match_step_refuses_replay_of_same_or_earlier_step():
    assert mfa.match_step(RFC_SECRET, "287082", 1, now=59) is None
    assert mfa.match_step(RFC_SECRET, "287082", 2, now=59) is None


@pytest.mark.parametrize("bad", [None, 287082, "28708", "2870820", "28708a", " 287082", "", "\u0661\u0662\u0663\u0664\u0665\u0666"])
def test_match_step_refuses_malformed_input(bad):
    assert mfa.match_step(RFC_SECRET, bad, -1, now=59) is None


def test_secret_is_sealed_with_key_file(tmp_path, monkeypatch):
    (tmp_path / "admin_mfa_key").write_bytes(Fernet.generate_key())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    secret = mfa.new_secret()
    token = mfa.seal(secret)
    assert secret not in token
    assert mfa.open_secret(token) == secret
    with pytest.raises(Exception):
        mfa.open_secret(token[:-4] + "AAAA")  # tampered ciphertext is refused


def test_recovery_codes_are_single_use_and_stored_hashed():
    codes = mfa.new_recovery_codes()
    assert len(codes) == mfa.RECOVERY_COUNT == len(set(codes))
    assert all(len(c) == 11 and c[5] == "-" for c in codes)
    record = {"recovery": [mfa.hash_recovery(c) for c in codes]}
    assert codes[0] not in str(record)
    assert mfa.take_recovery(record, codes[0].upper()) is True  # case is not significant
    assert mfa.take_recovery(record, codes[0]) is False
    assert mfa.take_recovery(record, None) is False
    assert len(record["recovery"]) == mfa.RECOVERY_COUNT - 1


def test_otpauth_uri_has_standard_parameters():
    uri = mfa.otpauth_uri(RFC_SECRET, "acme-admin")
    assert uri.startswith("otpauth://totp/Horkos%3Aacme-admin?secret=") and "digits=6" in uri and "period=30" in uri
