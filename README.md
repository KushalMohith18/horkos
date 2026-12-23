# Horkos

API gateway that detects and blocks business-logic abuse and BOLA/IDOR.

Status: skeleton. Ownership, OTP, payment and coupon checks, the demo API handlers and the admin API are not
implemented yet and refuse requests. Rate limit and sequence scoring do nothing yet. All data is synthetic.

## Run
    docker compose up --build
Gateway http://127.0.0.1:8080, dashboard http://127.0.0.1:8081. Secrets are generated into `secrets/` on first start.
If a port is taken (Steam uses 8080), set `HORKOS_GATEWAY_PORT` or `HORKOS_DASHBOARD_PORT` before `up`.

## Test (no Docker needed)
    python -m venv .venv
    .venv/Scripts/python -m pip install -r requirements-dev.txt    # .venv/bin/python on Linux and macOS
    .venv/Scripts/python -m pytest -q

## Layout
| Path | Content |
|---|---|
| docs/contracts.md | interfaces between services |
| common/ | event record, reason codes, Redis keys, access-table row, signing, seed data, secret generation |
| gateway/app.py, pipeline.py, context.py | proxy, decision logic, check types |
| gateway/routing.py, identity.py | route matching, token and company resolution |
| gateway/checks/ | one file per check |
| gateway/model.py | sequence model maths |
| admin/ | admin API (app, auth, store), event writer, spec drafting, trainer |
| dashboard/ | UI; build output in `dist/` |
| demo_api/, payment_fake/ | protected demo backend and fake payment provider |
| specs/ | demo OpenAPI file (`python -m demo_api.export_spec`) |
| traffic/ | traffic, attack, measurement and reset scripts |
| tests/ | pytest; fixtures in `conftest.py` |
