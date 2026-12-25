"""Audit log check. Run: python -m admin.audit verify

Prints the ids of entries that were changed or removed and exits 1; prints "ok" and exits 0 otherwise.
Checks the database chain and the copy file written by writer/audit_copy.py, so a removed newest row is also found.
Reads every company's entries through the record writer role (the only role that sees all of them).
"""
import json
import os
import sys

from admin.store import Store
from common import config, db


def broken_ids(store: Store) -> list[int]:
    """Broken entries of the chain. The chain is shared by all companies, so a break is reported to every company:
    a removed row can sit between two rows of different companies, and no company can claim it."""
    with store.transaction(role=db.WRITER_ROLE) as c:
        return [row[0] for row in c.execute("SELECT * FROM audit_chain_breaks()").fetchall()]


def copy_breaks(store: Store, path: str) -> list[int]:
    """Entries whose copy differs from the database: removed, changed, or missing from the copy file
    although the copy position has passed them. Rows not yet copied are not broken."""
    copied: dict[int, str] = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                row = json.loads(line)
                copied[row["id"]] = row["hash"]
    with store.transaction(role=db.WRITER_ROLE) as c:
        rows = dict(c.execute("SELECT id, encode(hash, 'hex') FROM audit_log").fetchall())
    position = store.audit_copy_position()
    bad = {i for i, h in copied.items() if rows.get(i) != h}
    bad |= {i for i, h in rows.items() if i <= position and copied.get(i) != h}
    return sorted(bad)


def main(argv: list[str], store: Store | None = None) -> int:
    if argv != ["verify"]:
        print("usage: python -m admin.audit verify", file=sys.stderr)
        return 2
    own = store is None
    store = store or Store()
    try:
        ids = sorted(set(broken_ids(store)) | set(copy_breaks(store, config.env("HORKOS_AUDIT_COPY", "/data/audit-copy.jsonl"))))
    finally:
        if own:
            store.close()
    if ids:
        print("broken audit entries:", ", ".join(map(str, ids)))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
