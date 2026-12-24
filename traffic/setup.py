"""One-time setup of a running stack: import ownership, approve every access row, set the mode.

    python traffic/setup.py              # mode alert (default)
    python traffic/setup.py --mode block
Needs the admin API (port HORKOS_DASHBOARD_PORT, default 8081) and secrets/client/.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.seed import COMPANIES, ownership_import  # noqa: E402
from traffic.client import check, dashboard_login, end_sessions_on_term  # noqa: E402


def setup(mode: str) -> None:
    for company in COMPANIES:
        with dashboard_login(f"{company}-admin") as dash:
            result = check(dash.post("/ownership/import", json=ownership_import(company)), "POST /ownership/import")
            if result["rejected"]:
                raise SystemExit(f"{company}: ownership rows rejected: {[r['id'] for r in result['rejected']]}")
            print(f"{company}: ownership rows imported {result['imported']}")

            rules = check(dash.get("/access-rules"), "GET /access-rules")
            ids = [row["id"] for row in rules["items"]]
            if not ids:
                raise SystemExit(f"{company}: no access rows to approve (upload the API specification first); "
                                 "mode not changed")
            applied = check(dash.post("/access-rules/approve", json={"version": rules["version"], "ids": ids}),
                            "POST /access-rules/approve")["applied"]
            if not applied:
                raise SystemExit(f"{company}: approve not applied (version changed, run setup again)")
            print(f"{company}: approved {len(ids)} access rows")

            check(dash.put("/settings/mode", json={"mode": mode}), "PUT /settings/mode")
            print(f"{company}: mode {mode}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", choices=("alert", "block"), default="alert")
    mode = parser.parse_args().mode
    end_sessions_on_term()
    setup(mode)


if __name__ == "__main__":
    main()
