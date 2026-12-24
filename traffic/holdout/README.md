# Sealed holdout (issue #10, part 2)

Built from docs/contracts.md and README.md only. Not tuned against the gateway.

- `generate.py`: seed 2027, 500 normal sessions, 50 attacks for each of 7 types. Case parameters only.
- `run.py`: stdlib client, judges each attack by backend effect, prints recall per type and the false-block rate.

Run once on the frozen build, on a freshly seeded stack (attacks delete and change seed objects):
    .venv/Scripts/python traffic/setup.py --mode block
    .venv/Scripts/python -m traffic.holdout.run
The run refuses to start unless every company is in block mode (alert mode only observes, so it would not measure
blocking). The check signs in as each company's `-viewer` account; a first sign-in changes that account's seeded
password and enrols its authenticator (kept in `secrets/client/dashboard_state.json`). If `HORKOS_GATEWAY_URL` is
set, set `HORKOS_DASHBOARD_URL` to the same stack, or nothing runs. Its first line records the commit and mode; keep it with the rest of the output.
Record the output unchanged in RESULT.txt. Any later fix means the number is no longer independent.

Judging: every attack first needs the attacker's own `GET /orders` to return 200. 503 or no answer is reported as
`unavailable`, not as stopped. Coupon attacks use a fresh code per attack (`POST /admin/coupons`).

Shared IP: all sessions come from one host, so every normal session shares one source address. Traffic from many
addresses is not modelled. If auto-revoke locks a user, that user's later cases show as `setup_failed`.
Also: the admin dashboard on port 8081 is not part of this set.
