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
- Gateway: http://127.0.0.1:8080
- Dashboard: http://127.0.0.1:8081
- Secrets are generated into `secrets/` on first start and kept after that. They are gitignored; never commit them.

Port note: if a port is taken (Steam uses 8080 on some machines), set it before `up`, and the scripts pick it up:

    HORKOS_GATEWAY_PORT=18080 HORKOS_DASHBOARD_PORT=18081 docker compose up --build

## Test (no Docker needed)
    python -m venv .venv
    .venv/Scripts/python -m pip install -r requirements-dev.txt    # .venv/bin/python on Linux and macOS
    .venv/Scripts/python -m pytest -q

## Demo walk-through
Run these from the repository root, with the stack up.

1. Set up the company data (ownership, access rules approved, mode alert):

       .venv/Scripts/python traffic/setup.py

2. Run normal customer, owner and admin traffic (default 2000 sessions, fixed seed):

       .venv/Scripts/python traffic/normal.py --sessions 2000 --seed 1

   For data generation with many logins, start the stack with the override that raises the OTP and rate limits
   (it never raises the 5-try account lock):

       docker compose -f docker-compose.yml -f docker-compose.traffic.yml up -d --build

3. Switch to block mode once the alert results look right:

       .venv/Scripts/python traffic/setup.py --mode block

4. Reset to a clean state (deletes Redis data and the dashboard database; needs `--yes`), then run setup again:

       .venv/Scripts/python traffic/reset.py --yes
       .venv/Scripts/python traffic/setup.py

Open the dashboard at http://127.0.0.1:8081 and sign in with a dashboard account from `secrets/client/dashboard_users.json`
(usernames `acme-admin`, `acme-viewer`, `globex-admin`, `globex-viewer`). Sessions and events appear there.

Attack and measurement scripts (`traffic/attacks/`, `traffic/measure.py`) are described in their own files.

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
- Runs on localhost without TLS. Not for production use as is.
- All traffic is synthetic. The demo API has deliberately flawed test routes under `/test/flawed` that skip owner,
  company and role checks, so only the gateway can stop abuse there. These routes exist only with
  `DEMO_TEST_ENDPOINTS=1`.
- Coupon and payment proof are enforced only by the gateway.
- Single gateway instance.
- Some response fields are not annotated, so the gateway cannot check them by name.
- In Docker, all clients share one source IP, so IP-based limits treat them as one client.
- `docker-compose.traffic.yml` sets OTP and rate variables that no service reads until those checks are built.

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
