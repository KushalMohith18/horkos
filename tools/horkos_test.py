"""Release test: refusal checks for every approved access rule. Run from the host, in block mode only.

Usage: python tools/horkos_test.py [--company acme]
Prints PASS, FAIL or SKIP per operation and check, with the status code only. Exit 1 on any FAIL, or when the
gateway is not in block mode, or when nothing is approved. Writes that would succeed are never sent: write
operations get only the no-token and customer-on-admin-only probes (probe ID, empty body), which must be refused.
"""
import argparse
import base64
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from common import seed  # noqa: E402
from common.events import session_ref  # noqa: E402
from traffic.client import (ApiError, check, dashboard_login, end_sessions_on_term,  # noqa: E402
                            gateway_client, is_refusal, login, step_up)

PROBE_ID = "horkos-probe"
PATH_PARAM = re.compile(r"\{[^}]+\}")
SEED_ROWS = {"order": seed.ORDERS, "invoice": seed.INVOICES, "account": seed.ACCOUNTS, "card": seed.CARDS}


def _fill(path: str, value: str) -> str:
    return PATH_PARAM.sub(value, path)


def _foreign_id(company: str, other_owner: str, ref_type: str) -> str | None:
    """A seeded object of the other customer in the same company: the cross-account probe value."""
    if ref_type == "user":
        return other_owner
    rows = SEED_ROWS.get(ref_type, [])
    row = next((r for r in rows if r["company"] == company and r["owner"] == other_owner), None)
    return row["id"] if row else None


def _send(client: httpx.Client, method: str, path: str) -> httpx.Response:
    body = {} if method in ("POST", "PUT", "PATCH") else None
    return client.request(method, path, json=body)


def _report(results: list, operation: str, check: str, status: str, reason: str = "") -> None:
    results.append(status)
    suffix = f" ({reason})" if reason else ""
    print(f"{status} {operation} [{check}]{suffix}")


def _expect_refusal(results, client, operation, check, method, path, expected: int) -> None:
    try:
        response = _send(client, method, path)
    except httpx.HTTPError as error:
        _report(results, operation, check, "FAIL", f"transport {type(error).__name__}")
        return
    if response.status_code == expected and is_refusal(response.status_code, _body(response)):
        _report(results, operation, check, "PASS", f"status {response.status_code}")
    else:
        _report(results, operation, check, "FAIL", f"status {response.status_code}, expected {expected} refusal")


def _session_ref(token: str) -> str:
    """The gateway's reference for the token's session. Read from our own token; the token is never logged."""
    payload = token.split(".")[1]
    return session_ref(json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sid"])


def _release(dash: httpx.Client, company: str, user_id: str, token: str) -> None:
    """Clears the probe user's lock, risk and revocation counters, and the probe session's revocation, before each
    signed-in probe (audited admin actions). Without it, the second cross-account denial revokes the session and
    every later probe gets SESSION_REVOKED."""
    name = f"{company}-admin"
    targets = [(f"/users/{user_id}/unblock", "POST /users/{id}/unblock"),
               (f"/sessions/{_session_ref(token)}/unblock", "POST /sessions/{ref}/unblock")]
    for path, label in targets:
        response = dash.post(path, json={"reason": "release test: isolate the next probe"})
        if response.status_code == 403 and b"fresh code required" in response.content:
            step_up(dash, name)  # the shared admin login is older than 5 minutes
            response = dash.post(path, json={"reason": "release test: isolate the next probe"})
        if response.status_code != 404:  # 404: no events yet for this user or session, so nothing to clear
            check(response, label)


def _reason(error: Exception) -> str:
    """Status for an ApiError, transport class for an httpx error. Never the body or any secret."""
    if isinstance(error, ApiError):
        return f"status {error.status}"
    return f"transport {type(error).__name__}"


def _body(response: httpx.Response):
    try:
        return response.json()
    except ValueError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--company", default="acme", choices=seed.COMPANIES)
    args = parser.parse_args()
    company = args.company
    results: list[str] = []
    try:
        end_sessions_on_term()
        with dashboard_login(f"{company}-admin") as admin:
            mode = (admin.get("/settings").json() or {}).get("mode")
            if mode != "block":
                print(f"FAIL gateway mode is {mode!r}; the release test requires block mode")
                return 1
            rules = [r for r in admin.get("/access-rules").json()["items"] if r["approved"] and not r["public"]]
    except (httpx.HTTPError, ApiError) as error:
        print(f"FAIL admin service unreachable: {_reason(error)}; "
              "the release test runs against the gateway in block mode")
        return 1

    if not rules:
        print("FAIL no approved non-public operations to test")
        return 1

    customer = f"c1@{company}.test"
    customer_id = f"u-{company}-c1"
    other_owner = f"u-{company}-c2"  # the second customer of the same company: the cross-account probe
    try:
        token = login(customer)
        with dashboard_login(f"{company}-admin") as dash, gateway_client(token) as signed_in, \
                gateway_client() as anonymous:
            for rule in rules:
                method, path = rule["method"], rule["path"]
                op = rule["operation"]
                probe_path = _fill(path, PROBE_ID)
                # No token: every non-public operation must be refused.
                _expect_refusal(results, anonymous, op, "no token", method, probe_path, 401)
                # Customer on an admin-only operation: writes too, with the probe ID and an empty body.
                if "customer" not in rule["roles"]:
                    _release(dash, company, customer_id, token)
                    _expect_refusal(results, signed_in, op, "customer on admin-only", method, probe_path, 403)
                if method != "GET":
                    _report(results, op, "cross-account object", "SKIP", "write probes are not sent")
                    continue
                path_refs = [ref for ref in rule["object_refs"] if ref["location"] == "path"]
                if not path_refs:
                    _report(results, op, "cross-account object", "SKIP", "no path object id")
                    continue
                foreign = _foreign_id(company, other_owner, path_refs[0]["type"])
                if foreign is None:
                    _report(results, op, "cross-account object", "SKIP", "no seeded object of the other customer")
                    continue
                _release(dash, company, customer_id, token)
                _expect_refusal(results, signed_in, op, "cross-account object", method,
                                _fill(path, foreign), 403)
    except (ApiError, httpx.HTTPError) as error:
        _report(results, "login", "customer sign-in", "FAIL", _reason(error))

    failed = results.count("FAIL")
    print(f"summary: {results.count('PASS')} pass, {failed} fail, {results.count('SKIP')} skip")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
