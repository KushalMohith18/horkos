"""Offline database structure scan. Stdlib only.

Reads table, column and key metadata only (sqlite_master, PRAGMA). Never selects row data.
The database path comes from HORKOS_SCAN_DB at run time; it is never written to the output or logs.
Usage: HORKOS_SCAN_DB=<file> python tools/db_scan.py --out scan.json
shortcut: SQLite only, other engines need their own catalog queries, upgrade when a customer database is not SQLite.
"""
import argparse
import contextlib
import json
import os
import sqlite3
import sys
from collections import deque
from pathlib import Path

OWNER_COLUMNS = ("user_id", "owner_id", "customer_id")  # column names that hold a person's identity
MAX_DEPTH = 3  # longest foreign key chain followed to reach an owner


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def connect(path):
    # read-only: a scan must never change the customer's database
    return sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)


def suggest_paths(tables):
    """Shortest foreign key chain from each table to a column that names its owner (breadth first, depth-limited)."""
    paths = []
    for start in tables:
        queue, seen, found = deque([(start, [])]), {start}, None
        while queue and found is None:
            table, steps = queue.popleft()
            owner = next((c["name"] for c in tables[table]["columns"] if c["name"] in OWNER_COLUMNS), None)
            if owner:
                found = {"table": start, "owner_table": table, "owner_column": owner, "steps": steps}
                break
            if len(steps) == MAX_DEPTH:
                continue
            for fk in tables[table]["foreign_keys"]:
                nxt = fk["references_table"]
                if nxt in tables and nxt not in seen:
                    seen.add(nxt)
                    step = {"table": table, "column": fk["column"], "references_table": nxt,
                            "references_column": fk["references_column"]}
                    queue.append((nxt, steps + [step]))
        if found:
            paths.append(found)
    return paths


def scan(conn):
    names = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    tables, raw, skipped = {}, {}, []
    for name in names:
        cols = conn.execute(f"PRAGMA table_info({quote(name)})").fetchall()
        groups = {}  # one foreign key can span several rows, one per column
        for f in conn.execute(f"PRAGMA foreign_key_list({quote(name)})").fetchall():
            groups.setdefault(f[0], []).append(f)
        raw[name] = list(groups.values())
        tables[name] = {"columns": [{"name": c[1], "type": c[2], "primary_key": bool(c[5])} for c in cols],
                        "foreign_keys": []}
    for name, groups in raw.items():
        for group in groups:
            f = group[0]
            if len(group) > 1:  # composite keys cannot be followed by one column: leave out, report
                skipped.append({"table": name, "columns": [g[3] for g in group], "references_table": f[2],
                                "reason": "composite key"})
                continue
            ref_col = f[4]
            if ref_col is None and f[2] in tables:  # no column list: the parent's primary key
                pk = [c["name"] for c in tables[f[2]]["columns"] if c["primary_key"]]
                ref_col = pk[0] if len(pk) == 1 else None
            if ref_col is None:
                skipped.append({"table": name, "columns": [f[3]], "references_table": f[2],
                                "reason": "no referenced column"})
                continue
            tables[name]["foreign_keys"].append({"column": f[3], "references_table": f[2], "references_column": ref_col})
    return {"tables": tables, "suggested_owner_paths": suggest_paths(tables), "skipped_foreign_keys": skipped}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline database structure scan (no row data).")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    path = os.environ.get("HORKOS_SCAN_DB")
    if not path:
        print("HORKOS_SCAN_DB is not set", file=sys.stderr)
        return 2
    try:
        with contextlib.closing(connect(path)) as conn:
            result = scan(conn)
    except sqlite3.Error:
        print("could not open the database read-only", file=sys.stderr)  # no path or driver text, it can hold secrets
        return 2
    Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"tables: {len(result['tables'])}, suggested owner paths: {len(result['suggested_owner_paths'])}, "
          f"skipped foreign keys: {len(result['skipped_foreign_keys'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
