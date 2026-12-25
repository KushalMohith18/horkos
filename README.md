# Horkos

API gateway that detects and blocks business-logic abuse and BOLA/IDOR. It sits in front of an API, learns the
access rules from the API specification, and flags or blocks requests that reach objects a user does not own or
that follow an abusive sequence.

Status: in progress. Ownership, OTP, payment and coupon checks, the demo API handlers and the admin API are being
built and may still refuse requests. All data is synthetic.

## Prerequisites
- Docker with Compose v2
- Python 3.11 or newer on the host (for the test and traffic scripts)
- Free host ports 8080 and 8081, or set the alternatives below

## Run the stack
    docker compose up --build
- Gateway: https://127.0.0.1:8080
- Dashboard: https://127.0.0.1:8081 (trust the local CA at `secrets/ca/ca_cert.pem`)
- Secrets are generated into `secrets/` on first start and kept after that. They are gitignored; never commit them.

Port note: if a port is taken (Steam uses 8080 on some machines), set it before `up`, and the scripts pick it up:

    HORKOS_GATEWAY_PORT=18080 HORKOS_DASHBOARD_PORT=18081 docker compose up --build

Network note: the internal network uses 198.18.250.0/24 (outside Docker's default pools). If that range clashes with your network, change the `subnet` and `ip_range` in `docker-compose.yml` and the edge address `.10` there, and `set_real_ip_from` in `deploy/lb/nginx.conf`. Keep all three in step.

## Test (no Docker needed)
    python -m venv .venv
    .venv/Scripts/python -m pip install -r requirements-dev.txt    # .venv/bin/python on Linux and macOS
    .venv/Scripts/python -m pytest -q

## Demo shop page
A small web page for the shop that is being protected, with one-click attack attempts. With the stack set up
(steps 1 and 2 of the walk-through below), start it from the repository root:

    docker compose run --rm --build init    # writes the shop's own certificate to secrets/shop, keeps existing secrets
    docker compose -f docker-compose.yml -f docker-compose.shop.yml up -d --no-deps shop

`--no-deps` leaves the running services as they are. Open
https://127.0.0.1:8090 (set `HORKOS_SHOP_PORT` for another port; same local CA as the dashboard).

- Demo account names (prints names only; customers are `c1` and `c2`):
  `.venv/Scripts/python -c "import json; print(*json.load(open('secrets/client/demo_users.json')), sep='\n')"`
- Each account's password is in `secrets/client/demo_users.json`. Do not copy it into logs or chat.
- The one-time code: the page shows a `tools/otp_code.py` command to run; it prints the code. With a non-default
  gateway port, set `HORKOS_GATEWAY_PORT` in that terminal too.
- Attempts appear on the dashboard under the signed-in company. In alert mode (the default after setup) most are
  recorded and passed on to the shop; run `traffic/setup.py --mode block` to see the gateway refuse them.
  Coupon and one-time code limits refuse in both modes.
- The gateway sees one client address for everyone using this page (the shop container), so per-address login and
  code limits are shared between them. The browser name is not passed on, so the optional device signal
  (off by default) sees these sign-ins as a different device.

## Demo walk-through
Run these from the repository root, in this order. On Linux and macOS use `.venv/bin/python`.

1. Start the stack for data generation. The override raises OTP and rate limits so many logins can run
   (it never raises the 5-try account lock):

       docker compose -f docker-compose.yml -f docker-compose.traffic.yml up -d --build

2. Set up the company data (ownership, access rules approved, mode alert):

       .venv/Scripts/python traffic/setup.py

3. Run normal customer, owner and admin traffic (default 2000 sessions, fixed seed):

       .venv/Scripts/python traffic/normal.py --sessions 2000 --seed 1

4. Switch to block mode once the alert results look right, with the measure override still on:

       docker compose -f docker-compose.yml -f docker-compose.measure.yml up -d
       .venv/Scripts/python traffic/setup.py --mode block

   The measure override raises the OTP resend and IP limits (the real defaults are 5 per account and 100 per IP). Before you stop measuring, restart
   from the base file alone so the real limits are back: `docker compose -f docker-compose.yml up -d`.

Open the dashboard at https://127.0.0.1:8081. Accounts are `acme-admin`, `acme-viewer`, `globex-admin` and
`globex-viewer`; sessions and events appear there.

### Dashboard sign-in
- First sign-in: the password from `secrets/client/dashboard_users.json`, then a new password (at least 12 characters)
  with that account's code from `secrets/client/dashboard_setup_codes.json`, then an authenticator app (TOTP) and
  ten single-use recovery codes. Later: password and code.
- The scripts above do this themselves for the accounts they use and keep the new password and TOTP secret in
  `secrets/client/dashboard_state.json`, encrypted with `dashboard_state.key` beside it. To use one of those accounts
  in the browser, read its password and secret (test accounts only; this prints them, so do not copy the output into
  logs or chat), sign in with that password and add the secret to your authenticator:
  `.venv/Scripts/python -c "from traffic import client; print(client._state()['acme-admin'])"`
- Lost device or exposed password: `docker compose exec admin python -m admin.reset_account <username>` prints a
  temporary password and setup code. Hand them over separately.
- After such a reset the scripts cannot sign in with the seeded or saved values. Pass the printed values for one run:
  `HORKOS_RESET_PASSWORD=... HORKOS_RESET_SETUP_CODE=... .venv/Scripts/python traffic/setup.py`. They are used only for
  that sign-in; the script then keeps the new password and TOTP secret as above.

## Attacks
With the stack from step 4. Each command prints one JSON line and exits 1 if the attack errors or does harm.
The `c2` customers are reserved for attacks, and each step first clears its user's lock and risk counters
through the admin API (audited).

    .venv/Scripts/python -m traffic.attacks.bola
    .venv/Scripts/python -m traffic.attacks.enumeration
    .venv/Scripts/python -m traffic.attacks.privilege
    .venv/Scripts/python -m traffic.attacks.otp
    .venv/Scripts/python -m traffic.attacks.coupon
    .venv/Scripts/python -m traffic.attacks.payment
    .venv/Scripts/python -m traffic.attacks.abuse_sequence
    .venv/Scripts/python -m traffic.attacks              # all of them

The OTP attack locks its two accounts for 10 minutes.

## Measure
After step 4. Trains the sequence model for `acme` (leave `globex` untrained: it is the model-off side), then
prints recall per attack type, model off and on, false-block rate and latency, and writes `traffic/results.json`:

    .venv/Scripts/python -m traffic.measure --compose-latency

`--compose-latency` measures latency in a one-off container on the internal network, so the demo API is not published.
Without it latency is measured in process and never passes; `results.json` records which. The run also fails unless
both companies are in block mode and the gateway judged at least 2000 normal sessions (dashboard sessions do not count; the default run is 2100). It exits 1 if any target is missed.
The measure override stays in effect until the stack is restarted from `docker-compose.yml` alone (see step 4).

## Sealed run
Once, on the frozen build, on a freshly reset and set up stack in block mode, started from `docker-compose.yml`
alone (no override, so every limit is the default). Record the output unchanged.

    .venv/Scripts/python -m traffic.sealed

It runs `traffic/holdout/` unmodified and clears the one-time code counters before each case, and locks,
revocations, risk, rate and ID guessing counters before each attack, because the set drives a few seed accounts
from one address. It needs `docker compose` on the same project. Never use it on a stack that is not a test stack.

## Reset
Deletes Redis data and the dashboard database (needs `--yes`). Then start again at step 1.

    .venv/Scripts/python traffic/reset.py --yes

## Features
- Access rules drafted from the API specification, with approval before enforcement
- Ownership check per object (path, query, body, response) and company isolation
- Role check, forbidden-field check and identity only from the verified token
- OTP and coupon abuse checks, payment and webhook verification
- Sequence scoring of unusual step orders
- Alert mode (record what would be blocked) and block mode, switched per company
- Admin dashboard: events, sessions, rule approval, audit log

## Business use case
An online shop or bank has a working API but nobody to write abuse rules. It places Horkos in front, uploads the
API specification, runs in alert mode on normal traffic, reviews the results, and then turns on block mode.

## Roadmap
Envoy integration, live push updates, high availability, larger sequence models, managed database, single sign-on,
TLS hardening, protecting several APIs at once.

## Stated limits
- Runs on localhost with TLS from a local CA (`secrets/ca/ca_cert.pem`). Not for production use as is.
- All traffic is synthetic. The demo API has deliberately flawed test routes under `/test/flawed` that skip owner,
  company and role checks, so only the gateway can stop abuse there. These routes exist only with
  `DEMO_TEST_ENDPOINTS=1`.
- Coupon and payment proof are enforced only by the gateway.
- Redundancy is on a single host: one entry port (8080) in front of two load balancers, two gateway copies, one Redis primary
  with one replica and three Sentinels. The host itself, and any one virtual address or port in front of the two load
  balancers, is still a single point of failure. This is not high availability until the failover test passes.
- Redis failover is asynchronous: writes acknowledged just before a primary loss may be missing after promotion.
- Restarts after a failover can lose writes. Sentinel's config is copied from the template to `/tmp` on every start, and
  `redis_replica` always starts with `--replicaof 198.18.250.2` (fixed address). After a failover, a `docker compose down` / `up` or restart can
  make the old primary primary again and overwrite writes made on the promoted node. Before restarting after a failover,
  check `ROLE` on both Redis nodes. The fix is to keep the Sentinel config on a volume and not overwrite it.
- Redis certificates from before the fixed Redis and Sentinel addresses were added do not cover those addresses. Reissue them:
  stop the stack, delete `secrets/redis/tls_cert.pem` and `secrets/redis/tls_key.pem`, run
  `python -m common.init_secrets secrets` and start the stack again. Other secrets are kept.
- Protected requests are refused until the rebuilt state's ready marker is valid after a Redis failover.
- Some response fields are not annotated, so the gateway cannot check them by name.
- In Docker, all clients share one source IP, so IP-based limits treat them as one client.
- One-time code limits, coupon and payment checks refuse requests in alert mode too.
- Durable state: coupon claims, revocations, locks and owners are kept in PostgreSQL and rebuilt into Redis after a loss.
  Lost counters (attempts, rate, risk and revocation counts) are not rebuilt; they restart from zero.
- A payment that was paid (webhook received) but not yet used is held in Redis only. After a Redis loss it must be
  received again, and until then its confirm is refused.
- Accepted risk: if the gateway's PostgreSQL write of an automatic session revocation or lock fails, and Redis is lost
  before the event writer stores that event in PostgreSQL, the revocation or lock is not restored.

## Layout
| Path | Content |
|---|---|
| docs/contracts.md | interfaces between services |
| docs/design.md | dashboard design |
| common/ | event record, reason codes, Redis keys, access-table row, signing, seed data, secret generation |
| gateway/ | proxy, decision logic, check types, route matching, identity, sequence model |
| admin/ | admin API, event writer, spec drafting, trainer |
| dashboard/ | UI; build output in `dist/` |
| demo_api/, payment_fake/ | protected demo backend and fake payment provider |
| specs/ | demo OpenAPI file (`python -m demo_api.export_spec`) |
| traffic/ | setup, normal traffic, reset and latency scripts; attacks and measurement |
| tests/ | pytest; fixtures in `conftest.py` |
