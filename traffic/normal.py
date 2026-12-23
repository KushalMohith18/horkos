"""Normal customer, account-owner and admin traffic through the gateway. Prints counts only.

    python traffic/normal.py [--sessions 2000] [--seed 1]
Needs traffic/setup.py run first. Every call is expected to succeed; any non-2xx is counted and exits 1.
"""
import argparse
import random
import re
import sys
from collections import Counter
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.seed import COMPANIES, PRODUCTS  # noqa: E402
from traffic.client import ApiError, check, dashboard_login, gateway_client, login  # noqa: E402

CUSTOMERS = [f"{c}@{co}.test" for co in COMPANIES for c in ("c1", "c2")]
ADMINS = [f"a1@{co}.test" for co in COMPANIES]
PRODUCT_IDS = [p["id"] for p in PRODUCTS]
ADDRESSES = ["1 Harbour Road", "22 Lake View", "5 Mill Lane"]
ID_LIKE = re.compile(r"/(?:[a-z]+-[^/]+|[^/]*\d[^/]*)")   # object ids, so the counters stay bounded


class JourneyAbort(Exception):
    """A step failed, so the rest of the journey cannot run."""


class Stats:
    def __init__(self):
        self.requests = 0
        self.sessions = 0
        self.aborted = 0
        self.unexpected = Counter()


def call(st: Stats, client: httpx.Client, method: str, path: str, **kwargs) -> dict | None:
    response = client.request(method, path, **kwargs)
    st.requests += 1
    key = f"{method} {ID_LIKE.sub('/{id}', path)} {response.status_code}"
    if response.status_code >= 300:
        st.unexpected[key] += 1
        raise JourneyAbort(key)
    return response.json() if response.content else None


def shop(rng: random.Random, st: Stats, c: httpx.Client) -> None:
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
            shop(rng, st, c)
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sessions", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    st = Stats()
    with dashboard_login(f"{COMPANIES[0]}-viewer") as dash:
        for _ in range(args.sessions):
            roll = rng.random()
            try:
                if roll < 0.9:
                    customer_session(rng, st, rng.choice(CUSTOMERS))
                elif roll < 0.97:
                    admin_session(st, rng.choice(ADMINS))
                else:
                    dashboard_session(rng, st, dash)
                st.sessions += 1
            except JourneyAbort:
                st.aborted += 1
            except ApiError as error:
                st.aborted += 1
                st.unexpected[str(error)] += 1
            except httpx.HTTPError:
                st.aborted += 1
                st.unexpected["transport error"] += 1
    print(f"sessions {st.sessions}, requests {st.requests}, aborted {st.aborted}")
    for key, count in st.unexpected.most_common():
        print(f"  unexpected {count:5d}  {key}")
    return 1 if st.aborted else 0


if __name__ == "__main__":
    sys.exit(main())
