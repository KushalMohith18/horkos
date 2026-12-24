"""#48 live acceptance, checked in process (no Docker, no compose ports).

What the live run proves on the stack cannot be shown here. These tests cover what can be shown in process:
- the log scan flags planted secrets in stack logs and passes clean logs (criterion 4, the scanner itself);
- the latency gate must also cover a protected route, not only the public GET /products (QA Lead finding 3).
"""
import pytest

from tools import secret_scan
from traffic import latency

FAKE_TOKEN = "Tk9x2Lq7Rv3Mw8Zp4Ns6Hb1Jd5Gf0Ca"        # not a real secret: planted for the scanner only
FAKE_VALUE = "planted-known-secret-42"                 # stands in for a value under secrets/


@pytest.mark.parametrize("line,rule", [
    (f"authorization: Bearer {FAKE_TOKEN}", "bearer-token"),
    (f"cookie __Host-horkos_session={FAKE_TOKEN}", "session-cookie"),
    ("otp_code=123456", "labelled-otp"),
    ("totp_secret: JBSWY3DPEHPK3PXP", "labelled-password"),
    ("user login alice@example.com", "email-address"),
    (f"debug token {FAKE_TOKEN}2", "opaque-token"),
])
def test_log_scan_flags_planted_leaks(line, rule):
    hits = secret_scan.scan_text("stack-logs", line, [], logs=True)
    assert any(h.endswith(rule) for h in hits), hits


def test_log_scan_flags_a_known_secret_value_and_stays_quiet_on_clean_logs():
    leak = f"gateway forwarded header value {FAKE_VALUE}"
    assert secret_scan.scan_text("stack-logs", leak, [FAKE_VALUE], logs=True) == [
        "stack-logs:1: known-secret-value"]
    clean = "GET /products 200 3.2ms request_id=ab12"
    assert secret_scan.scan_text("stack-logs", clean, [FAKE_VALUE], logs=True) == []


@pytest.mark.xfail(strict=True, reason="latency probes GET /products only; the 20 ms gate also needs a protected route")
def test_latency_run_reports_a_protected_route(capsys):
    assert latency.main(["--n", "20", "--rate", "50"]) == 0
    assert "protected" in capsys.readouterr().out


@pytest.mark.parametrize("line", [
    "otp_code=12345",                     # five digits is not an OTP
    "request took 123456 ms",             # a bare six-digit number is not labelled
])
def test_log_scan_does_not_flag_unlabelled_or_short_numbers(line):
    hits = secret_scan.scan_text("stack-logs", line, [], logs=True)
    assert not any(h.endswith("labelled-otp") for h in hits), hits
