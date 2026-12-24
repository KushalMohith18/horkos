"""Normal customer, account-owner and admin traffic through the gateway. Prints counts only.

    python traffic/normal.py [--sessions 2000] [--seed 1]
Needs traffic/setup.py run first. Every call is expected to succeed; any non-2xx is counted and exits 1.
"""
import argparse
import random
import re
import sys
import time
import uuid
from collections import Counter, deque
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.seed import COMPANIES, PRODUCTS  # noqa: E402
from traffic.client import (  # noqa: E402
    ApiError, check, dashboard_login, end_sessions_on_term, gateway_client, is_refusal, login)

CUSTOMERS = [f"c1@{co}.test" for co in COMPANIES]   # the c2 customers are reserved for the attacks
ADMINS = [f"a1@{co}.test" for co in COMPANIES]
PRODUCT_IDS = [p["id"] for p in PRODUCTS]
ADDRESSES = ["1 Harbour Road", "22 Lake View", "5 Mill Lane"]
# gateway/checks/risk.py allows 120 requests per user per operation per minute (DEFAULT_LIMIT). Machine-speed sessions
# on 2 customer accounts would exceed that and be refused as RATE_LIMITED, counted as false blocks. 25 sessions per
# minute keeps each operation (at most 3 product reads per session) under the limit.
SESSIONS_PER_MINUTE = 25
ID_LIKE = re.compile(r"/(?:[a-z]+-[^/]+|[^/]*\d[^/]*)")   # object ids, so the counters stay bounded


class JourneyAbort(Exception):
    """A step failed, so the rest of the journey cannot run."""

    def __init__(self, key: str, refused: bool):
        super().__init__(key)
        self.refused = refused


class Pacer:
    """At most SESSIONS_PER_MINUTE session starts per account in any 60 s window. Sleeps when a start would exceed it."""

    def __init__(self, clock=time.monotonic, sleep=time.sleep):
        self.clock, self.sleep = clock, sleep
        self.starts: dict[str, deque] = {}

    def wait(self, account: str) -> None:
        window = self.starts.setdefault(account, deque())
        now = self.clock()
        while window and now - window[0] >= 60:
            window.popleft()
        if len(window) >= SESSIONS_PER_MINUTE:
            self.sleep(60 - (now - window[0]))
            now = self.clock()
            while window and now - window[0] >= 60:
                window.popleft()
        window.append(now)


class Stats:
    def __init__(self):
        self.requests = 0
        self.sessions = 0
        self.aborted = 0
        self.unexpected = Counter()
        self.admins: dict[str, tuple[float, str]] = {}   # company -> (login time, token) for coupon creation


def call(st: Stats, client: httpx.Client, method: str, path: str, **kwargs) -> dict | None:
    response = client.request(method, path, **kwargs)
    st.requests += 1
    key = f"{method} {ID_LIKE.sub('/{id}', path)} {response.status_code}"
    if response.status_code >= 300:
        st.unexpected[key] += 1
        try:
            body = response.json()
        except ValueError:
            body = None
        raise JourneyAbort(key, is_refusal(response.status_code, body))
    return response.json() if response.content else None


def new_coupon(st: Stats, company: str) -> str:
    """A company admin issues a fresh code: coupons are single use per user, so reusing one would be abuse."""
    at, token = st.admins.get(company, (float("-inf"), ""))
    if time.monotonic() - at > 1200:            # tokens live 30 minutes
        token = login(f"a1@{company}.test")
        st.admins[company] = (time.monotonic(), token)
    code = f"N{uuid.uuid4().hex[:12].upper()}"
    with gateway_client(token) as c:
        call(st, c, "POST", "/admin/coupons", json={"code": code, "percent": 10})
    return code


def shop(rng: random.Random, st: Stats, c: httpx.Client, company: str) -> None:
    call(st, c, "GET", "/products")
    for pid in rng.sample(PRODUCT_IDS, rng.randint(1, 3)):
        call(st, c, "GET", f"/products/{pid}")
    items = [{"product_id": pid, "qty": 1} for pid in rng.sample(PRODUCT_IDS, rng.randint(1, 2))]
    order = call(st, c, "POST", "/orders", json={"items": items})["id"]
    if rng.random() < 0.3:   # back and forth: change the quantity before paying
        items[0]["qty"] = 2
        call(st, c, "PATCH", f"/orders/{order}", json={"items": items})
    if rng.random() < 0.2:   # abandons the cart
        call(st, c, "DELETE", f"/orders/{order}")
        return
    if rng.random() < 0.2:
        call(st, c, "POST", "/coupons/apply", json={"order_id": order, "code": new_coupon(st, company)})
    payment = call(st, c, "POST", "/checkout", json={"order_id": order})["payment_id"]
    call(st, c, "POST", f"/payments/{payment}/pay", json={})
    invoice = call(st, c, "POST", f"/orders/{order}/confirm", json={"payment_id": payment})["invoice_id"]
    call(st, c, "GET", f"/invoices/{invoice}")
    call(st, c, "GET", f"/orders/{order}/export")


def account(rng: random.Random, st: Stats, c: httpx.Client) -> None:
    """The normal twin of the abuse sequence: own profile, own objects, an address change."""
    call(st, c, "GET", "/me")
    orders = call(st, c, "GET", "/orders")["items"]
    if orders:
        call(st, c, "GET", f"/orders/{rng.choice(orders)['id']}")
    call(st, c, "GET", "/invoices")
    call(st, c, "GET", "/accounts")
    call(st, c, "GET", "/me/cards")
    if rng.random() < 0.5:
        call(st, c, "PUT", "/me/address", json={"address": rng.choice(ADDRESSES)})


def customer_session(rng: random.Random, st: Stats, email: str) -> None:
    with gateway_client(login(email, resend=rng.random() < 0.1)) as c:   # some customers ask for a new code
        if rng.random() < 0.7:
            shop(rng, st, c, email.split("@")[1].split(".")[0])
        account(rng, st, c)


def admin_session(st: Stats, email: str) -> None:
    with gateway_client(login(email)) as c:
        call(st, c, "GET", "/admin/orders")
        call(st, c, "GET", "/admin/users")


def dashboard_session(rng: random.Random, st: Stats, dash: httpx.Client) -> None:
    call(st, dash, "GET", "/summary", params={"minutes": 60})
    call(st, dash, "GET", "/timeline", params={"minutes": 60, "bucket": 10})
    events = call(st, dash, "GET", "/events", params={"limit": 50})["items"]
    if events and rng.random() < 0.5:
        call(st, dash, "GET", f"/events/{rng.choice(events)['id']}")


def simulate(sessions: int, seed: int, pacer: Pacer | None = None) -> tuple[Stats, list[bool | None]]:
    """Returns the counters and one flag per gateway session: True the gateway refused it, False it completed,
    None it failed for another reason. Dashboard sessions use the admin API, so they get no flag."""
    rng = random.Random(seed)
    pacer = pacer or Pacer()
    st = Stats()
    flags: list[bool | None] = []
    with dashboard_login(f"{COMPANIES[0]}-viewer") as dash:
        for _ in range(sessions):
            roll = rng.random()
            flag = False
            try:
                if roll < 0.9:
                    email = rng.choice(CUSTOMERS)
                    pacer.wait(email)
                    customer_session(rng, st, email)
                elif roll < 0.97:
                    admin_session(st, rng.choice(ADMINS))
                else:
                    dashboard_session(rng, st, dash)
                st.sessions += 1
            except (JourneyAbort, ApiError) as error:
                st.aborted += 1
                if isinstance(error, ApiError):
                    st.unexpected[str(error)] += 1
                flag = True if error.refused else None
            except httpx.HTTPError:
                st.aborted += 1
                st.unexpected["transport error"] += 1
                flag = None
            if roll < 0.97:
                flags.append(flag)
    return st, flags


def run(sessions: int, seed: int) -> list[bool | None]:
    """Used by measure.py for the false-block rate."""
    return simulate(sessions, seed)[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sessions", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    end_sessions_on_term()
    st, _ = simulate(args.sessions, args.seed)
    print(f"sessions {st.sessions}, requests {st.requests}, aborted {st.aborted}")
    for key, count in st.unexpected.most_common():
        print(f"  unexpected {count:5d}  {key}")
    return 1 if st.aborted else 0


if __name__ == "__main__":
    sys.exit(main())
