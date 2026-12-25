# Horkos

API gateway that detects and blocks business-logic abuse and BOLA/IDOR. It sits in front of a REST API, takes
the access rules drafted from the API specification (a person approves them), and flags or blocks requests that
reach objects a user does not own or that abuse a business step.

## Horkos and the Demo Shop: two different things
| Name | What it is | Where | Who signs in |
|---|---|---|---|
| **Horkos** | **The product**: the security gateway, admin service and dashboard | Gateway https://127.0.0.1:8080, dashboard https://127.0.0.1:8081 | Security staff, on the dashboard (`acme-admin`, `acme-viewer`, `globex-admin`, `globex-viewer`) |
| **Demo Shop** | A sample online shop that is only the **target being protected**. It is not part of the product | Its API (`demo_api/`) is reachable only through the gateway; its optional web page is https://127.0.0.1:8090 | Shop customers (such as `c1@acme.test`), on the shop page |

    customer or attacker  ->  Horkos gateway (checks, allows or refuses)  ->  Demo Shop API
                                        |
                                        +->  Horkos dashboard (what happened and why)

## Test accounts and passwords (for judges)
No password is stored in this repository. Each install generates its own into `secrets/client/` on first start, so you
read them on your own machine. Do this after steps 1 to 3 of the walk-through below, from the repository root
(Linux and macOS: `.venv/bin/python`). The output is for test accounts only; do not paste it into logs or messages.

**Horkos dashboard** (https://127.0.0.1:8081). Username `acme-admin` (or `globex-admin` for the second company).
The setup script has already set its password and authenticator, so print the password and the current 6-digit code:

    .venv/Scripts/python -c "import time; from traffic import client as c; a=c._state()['acme-admin']; print('password:', a['password']); print('code:', c.totp(a['secret'], int(time.time())//30))"

Type both into the sign-in page. No authenticator app is needed. A code lasts 30 seconds and works once: if it is
refused, wait for the next 30 seconds and run the command again. Use the same command when the dashboard asks for a
fresh code.

**Demo Shop web page** (https://127.0.0.1:8090, optional, see below). Print every shop account with its password:

    .venv/Scripts/python -c "import json; [print(k, v) for k, v in json.load(open('secrets/client/demo_users.json')).items()]"

Sign in as `c1@acme.test`. The page then shows the command that prints its one-time code. The attack scripts use the
`c2` customers, so leave those to the scripts.

## Problem statement
A web application firewall checks the shape of a request. It does not know who owns a record or which step must
come first, so a well-formed request can still read another user's order, guess a one-time code, call an admin
action, confirm an unpaid order or reuse a coupon.

## Technologies
- Gateway, admin API, record writer (Horkos) and the Demo Shop API: Python, FastAPI, httpx, PyJWT (RS256), argon2
- Live state: Redis 7 with a replica and three Sentinels
- Durable state: PostgreSQL 17 under Patroni with a standby and a three-member etcd cluster, row-level security
- Entry and load balancing: nginx, TLS from a local CA, mutual TLS from gateway to the protected API
- Dashboard: React 18, TypeScript, Vite
- Packaging: Docker Compose. All data is synthetic.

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

## Demo Shop web page (the protected sample app)
A small web page for the Demo Shop, with one-click attack attempts. With the stack set up
(steps 1 and 2 of the walk-through below), start it from the repository root:

    docker compose run --rm --build init    # writes the shop's own certificate to secrets/shop, keeps existing secrets
    docker compose -f docker-compose.yml -f docker-compose.shop.yml up -d --no-deps shop

`--no-deps` leaves the running services as they are. Open
https://127.0.0.1:8090 (set `HORKOS_SHOP_PORT` for another port; same local CA as the dashboard).

- Demo Shop account names (prints names only; customers are `c1` and `c2`). Use a `c1` customer if you also run the attack
  scripts: they use `c2`, and the wrong-code button locks the account it was used on for 10 minutes.
  `.venv/Scripts/python -c "import json; print(*json.load(open('secrets/client/demo_users.json')), sep='\n')"`
- Each account's password is in `secrets/client/demo_users.json`. Do not copy it into logs or chat.
- The one-time code: the page shows a `tools/otp_code.py` command to run; it prints the code. With a non-default
  gateway port, set `HORKOS_GATEWAY_PORT` in that terminal too.
- After the ID sweep Horkos ends the session, so later requests get 401. Sign out and sign in again.
- Attempts appear on the Horkos dashboard under the signed-in company. In alert mode (the default after setup) most are
  recorded and passed on to the shop; run `traffic/setup.py --mode block` to see the gateway refuse them.
  Coupon and one-time code limits refuse in both modes.
- The gateway sees one client address for everyone using this page (the shop container), so per-address login and
  code limits are shared between them. The browser name is not passed on, so the optional device signal
  (off by default) sees these sign-ins as a different device.

## Walk-through: Horkos protecting the Demo Shop
Run these from the repository root, in this order. On Linux and macOS use `.venv/bin/python`.

1. Start the stack for data generation. The override raises OTP and rate limits so many logins can run
   (it never raises the 5-try account lock):

       docker compose -f docker-compose.yml -f docker-compose.traffic.yml up -d --build

2. Set up the company data (ownership, access rules approved, mode alert):

       .venv/Scripts/python traffic/setup.py

   If it stops with a connection error right after `up`, the services are still starting: wait a minute and run it again.

3. Run normal customer, owner and admin traffic (default 2000 sessions, fixed seed). The script paces sign-ins, so this
   takes about 40 minutes; `--sessions 200` is enough for a quick look at the dashboard:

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

## What each test does
Run these with the stack from step 4 (block mode). Each command prints one JSON line. `"stopped": true` and
`"harmful_effect": false` means the gateway refused (or, for the last test, flagged) the attempt for a fitting reason
and the protected data did not change. The command exits 1 if the attack could not run, did harm or was not stopped.
The attacker is the seeded customer `u-acme-c2`; before each step the script clears that user's lock and risk
counters through the admin API (shown in Audit under Administrator actions).

    .venv/Scripts/python -m traffic.attacks              # all seven

To see the result, sign in to https://127.0.0.1:8081 as `acme-admin` (see Dashboard sign-in):
- **Timeline**: each event with its reason in the "Why" column. Click a row for the full explanation.
- **Audit**, "Refused requests": every refused request with the same reason code and sentence.
- **Blocks**: only sessions and users that are shut out right now. A single refused request does not appear here,
  so an empty Blocks page after most tests is expected.

### BOLA / IDOR
    .venv/Scripts/python -m traffic.attacks.bola
- Tries: read another customer's order (same company, other company, and through a test route that has no owner
  check), apply a coupon to another customer's order, change it and delete it.
- Horkos: compares the order's recorded owner and company with the verified token, and refuses with 403 before the
  API is called.
- Reason shown: `NOT_OWNER` "The object belongs to another user." or `OTHER_COMPANY` "The object is owned by another
  company."
- Where: Timeline and Audit (acme). Side effects: none when stopped.

### Privilege escalation
    .venv/Scripts/python -m traffic.attacks.privilege
- Tries: open an admin route as a customer, set `role` on its own profile, change another user's role, and send
  forged tokens (random signing key, and `alg: none`).
- Horkos: checks the role against the approved access table, refuses protected fields in the body, and verifies the
  token signature.
- Reason shown: `ROLE_DENIED` "This role may not call this operation." or `FORBIDDEN_FIELD` "The request tried to set
  a protected field such as role or owner." Forged tokens get 401 (`TOKEN_INVALID`).
- Where: Timeline and Audit. Forged tokens have no verified company, so no company dashboard lists them; the script
  checks the 401 itself. Side effects: none.

### ID enumeration
    .venv/Scripts/python -m traffic.attacks.enumeration
- Tries: walks 50 order numbers in a row and keeps going after refusals.
- Horkos: refuses each foreign or unknown order; from the third different ID it also marks the guessing, and it ends
  the session.
- Reason shown: `NOT_OWNER`, `OTHER_COMPANY` or `UNKNOWN_OWNER`, then `ID_ENUMERATION` "Many object IDs were guessed.",
  then `SESSION_REVOKED` "This session was revoked."
- Where: Timeline, Audit and **Blocks** (Revoked sessions, for 30 minutes unless unblocked).
  Side effects: the attacker's session is revoked. A second revocation within an hour also locks the user for
  15 minutes. The next attack script lifts both for its own user.

### One-time code guessing
    .venv/Scripts/python -m traffic.attacks.otp
- Tries: 10 wrong codes one after another against `a2@acme.test`, then 20 at the same moment against `a2@globex.test`.
- Horkos: counts attempts per account, challenge and address before forwarding; after 5 the account is locked.
  Refused in alert mode too.
- Reason shown: `OTP_LOCKED` "Too many attempts." (429).
- Where: Timeline and Audit of both companies, with no user ID because nobody is signed in yet. Not on Blocks.
- Side effects: both test accounts stay locked for 10 minutes after the last attempt. Running the test again inside
  that time prints `{"attack": "otp", "error": "RuntimeError"}`: the limit could not be tested, it is not a bypass.

### Coupon reuse
    .venv/Scripts/python -m traffic.attacks.coupon
- Tries: applies one single-use coupon to 20 different orders at the same moment.
- Horkos: records the claim in PostgreSQL so only one request can win. Refused in alert mode too.
- Reason shown: `COUPON_REUSED` "This coupon was already used." (403).
- Where: Timeline and Audit. Side effects: one order is discounted (the legitimate use); 20 synthetic orders remain.

### Payment bypass
    .venv/Scripts/python -m traffic.attacks.payment
- Tries: confirm without paying, pay a wrong amount, pay for a wrong order, send a badly signed payment notice,
  deliver one notice twice, and reuse a used payment on another order.
- Horkos: verifies the notice signature, order and amount, and allows each payment to confirm one order.
  Refused in alert mode too.
- Reason shown: `PAYMENT_MISSING` "No verified payment exists for this order.", `PAYMENT_INVALID` "The payment does not
  match the order or was already used.", `WEBHOOK_BAD_SIGNATURE` "The payment notification signature is wrong." or
  `WEBHOOK_REPLAY` "The payment notification was already delivered."
- Where: Timeline and Audit. Refused payment notices have no user ID. Side effects: synthetic orders remain; the one
  honest payment confirms its order.

### Unusual sequence (flag only)
    .venv/Scripts/python -m traffic.attacks.abuse_sequence
- Tries: change the address, list cards, then fetch every own invoice without browsing. Each call alone is allowed.
- Horkos: scores the order of calls against the model learned from normal traffic and **flags** it. The model never
  blocks, so the calls succeed and `"harmful_effect": true` is expected.
- Needs: a trained model for the company. After normal traffic (step 3), press the Model badge in the dashboard
  sidebar, then Train. Without a model this test reports `"stopped": false`.
- Reason shown: `SEQUENCE_UNUSUAL` "The order of calls is unusual for this role." or `SEQUENCE_LOOP` "One operation
  was repeated far more than normal."
- Where: Timeline, decision "Flagged". Not in Audit's refused list, because nothing was refused.
  Side effects: the attacker's address stays changed until a reset.

## Measure
After step 4. Trains the sequence model for `acme` (leave `globex` untrained: it is the model-off side), then
prints recall per attack type, model off and on, false-block rate and latency, and writes `traffic/results.json`:

    .venv/Scripts/python -m traffic.measure --compose-latency

`--compose-latency` measures latency in a one-off container on the internal network, so the Demo Shop API is not published.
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

To stop everything, including the Demo Shop page if you started it (data is kept):

    docker compose -f docker-compose.yml -f docker-compose.shop.yml down

## Features
- Access rules drafted from the API specification, with approval before enforcement
- Ownership check per object (path, query, body, response), company isolation and explicit sharing of one record
- Identity only from the verified token, role check, forbidden-field check
- One-time code limits, coupon single use, payment and webhook verification
- ID guessing detection, adaptive rate limits, session revocation, user lock and unblock with a reason
- Sequence scoring of unusual step orders (flags only)
- Alert mode (record what would be blocked) and block mode, switched per company
- Dashboard: timeline with plain reasons, severity, most refused operations and p95 delay; event review (revoke,
  unblock, mark a false positive), blocks, access table, sharing, audit; API owner screens for the
  specification, imports and accounts
- Admin sign-in with two factors and recovery codes; tamper-evident audit log with a copy outside the database
- Durable state in PostgreSQL, rebuilt into Redis after a loss
- API only (no screen yet): dry run of a draft rule, suggested rules with evidence, relationship data, missing rate limits,
  offline database structure scan (`tools/db_scan.py`, SQLite)
- Signed high-severity alerts to a configured webhook; release test (`tools/horkos_test.py`)
- ASGI middleware and an Envoy ext_authz adapter (`integrations/`) that run the same checks

## Business use case
An online shop or bank has a working API but nobody to write abuse rules. It places Horkos in front, uploads the
API specification, runs in alert mode on normal traffic, reviews the results, and then turns on block mode.

## Test results
All runs are on one developer computer with synthetic data, in block mode.

Sealed set, first run on commit 62c59a9: 500 normal sessions and 4338 requests (`traffic/holdout/RESULT.txt`).
Second run on commit 50e42be, payment and sequence only, made after a fix to the test script, so it is not independent
of the first (`traffic/holdout/RESULT-2.txt`; it prints `commit=unknown` because it ran from the source ZIP).

| Attack type | Stopped by Horkos | Run |
|---|---|---|
| BOLA/IDOR | 49 of 49 (1 more case was unavailable, 503) | first |
| ID enumeration | 50 of 50 | first |
| Privilege escalation | 50 of 50 | first |
| One-time code guessing | 50 of 50 | first |
| Coupon reuse | 50 of 50 | first |
| Payment bypass | 50 of 50 | second |
| Unusual sequence | 0 of 50 | second |

The 50 sequence cases change or delete an order that is already confirmed. The Demo Shop API refused all of them
itself, so none succeeded, but Horkos did not stop them: its sequence model only flags, was not trained on that
freshly set up stack, and the sealed set does not count flags.

Normal requests refused in the first run: 3 (false-block rate 0.07%), in 2 sessions.

Latest scripted run (`traffic.measure`, commit 50e42be): all seven attack scripts passed (the sequence one is flagged,
not blocked), 0 of 2038 judged normal sessions blocked, log secret scan 0 hits.

Gateway delay at p99: `GET /products` 5.35 ms added at 50 requests per second (target 20 ms met). Signed-in `GET /me`
23.78 ms added at 1 request per second (**target not met**; earlier runs 21.55 to 32.76 ms). Per-stage timing shows the
slowest requests wait about 10 ms on their first Redis write, which fell away when Redis's once-a-second log sync was
switched off for one test run (16.91 ms). The sync stays on, because it protects queued audit events.

Failover drill (one container stopped at a time, single host, read probes only, no load): all parts recovered;
gateway copy 2.1 s, load balancer 0.25 s, Redis primary 6.4 to 8.0 s, PostgreSQL primary 1.3 to 6.7 s, record writer 2.5 s.

## Roadmap
- Stop (not only flag) more abuse of business steps; lower signed-in request delay without giving up Redis log sync
- Screens for severity filtering, missing limits, weak endpoints, reports, the relationship graph and rule evidence
- Cross-account attack patterns, anomaly scoring, device and location signals, evidence reports, retention and region
- Several hosts, managed database, write-once audit storage, single sign-on, several APIs behind one console

## Stated limits
- Runs on localhost with TLS from a local CA (`secrets/ca/ca_cert.pem`). Not for production use as is.
- All traffic is synthetic. The Demo Shop API has deliberately flawed test routes under `/test/flawed` that skip owner,
  company and role checks, so only the gateway can stop abuse there. These routes exist only with
  `DEMO_TEST_ENDPOINTS=1`.
- Coupon and payment proof are enforced only by the gateway.
- Redundancy is on a single host: one entry port (8080) in front of two load balancers, two gateway copies, one Redis primary
  with one replica and three Sentinels. The host itself, and any one virtual address or port in front of the two load
  balancers, is still a single point of failure. This is redundancy on one host, not high availability.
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
| demo_api/, shop/, payment_fake/ | Demo Shop (protected sample app: API and web page) and its fake payment provider; not part of Horkos |
| specs/ | demo OpenAPI file (`python -m demo_api.export_spec`) |
| traffic/ | setup, normal traffic, reset and latency scripts; attacks and measurement |
| tests/ | pytest; fixtures in `conftest.py` |
