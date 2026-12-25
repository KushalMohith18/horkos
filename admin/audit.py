"""Audit log check. Run: python -m admin.audit verify

Prints the ids of entries that were changed or removed and exits 1; prints "ok" and exits 0 otherwise.
Reads every company's entries through the record writer role (the only role that sees all of them).
"""
import sys

from admin.store import Store
from common import db


def broken_ids(store: Store) -> list[int]:
    with store.transaction(role=db.WRITER_ROLE) as c:
        return [row[0] for row in c.execute("SELECT * FROM audit_chain_breaks()").fetchall()]


def verify_chain(store: Store, company: str) -> list[int]:
    """Broken entries of one company. The chain is shared by all companies, so a break is found by the row it hits."""
    with store.transaction(role=db.WRITER_ROLE) as c:
        rows = c.execute("SELECT b.id FROM audit_chain_breaks() AS b(id) JOIN audit_log a ON a.id = b.id "
                         "WHERE a.company = %s ORDER BY b.id", (company,)).fetchall()
    return [row[0] for row in rows]


def main(argv: list[str]) -> int:
    if argv != ["verify"]:
        print("usage: python -m admin.audit verify", file=sys.stderr)
        return 2
    store = Store()
    try:
        ids = broken_ids(store)
    finally:
        store.close()
    if ids:
        print("broken audit entries:", ", ".join(map(str, ids)))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
