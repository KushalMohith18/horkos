# Sealed holdout (issue #10, part 2)

Built from docs/contracts.md and README.md only. Not tuned against the gateway.

- `generate.py`: seed 2027, 500 normal sessions, 50 attacks for each of 7 types. Case parameters only.
- `run.py`: stdlib client, judges each attack by backend effect, prints recall per type and the false-block rate.

Run once on the frozen build, on a freshly seeded stack (attacks delete and change seed objects):
    .venv/Scripts/python -m traffic.holdout.run
Record the output unchanged in RESULT.txt. Any later fix means the number is no longer independent.

Not modelled: "shared IP" (all traffic comes from one host, and the gateway does not forward client IPs).
Also: the admin dashboard on port 8081 is not part of this set.
