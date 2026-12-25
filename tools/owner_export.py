"""Local owner export: scan + user/company mapping -> ownership import body. Stdlib only.

Follows each suggested owner path in the database (read-only; only ids and keys are read) and maps the owner login
to a user and company with the mapping file. Unresolved or unmapped rows are reported and never guessed.
Output is the body for POST /admin/v1/ownership/import: {"objects": [...], "accounts": [...]}.
The mapping file is a JSON list of {"company", "login", "user_id"}. Logins and output never leave the machine.
Usage: HORKOS_SCAN_DB=<file> python -m tools.owner_export --scan scan.json --mapping map.json --out import.json
"""
import argparse
import contextlib
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

from tools.db_scan import connect, quote

ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
TYPES = {"user", "order", "invoice", "account", "card", "payment"}
IMPORT_LIMIT = 5000  # server max per list in one import call


def load_mapping(path):
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise ValueError("mapping must be a JSON list")
    by_login = {}
    for i, row in enumerate(rows):
        if not (isinstance(row, dict) and isinstance(row.get("login"), str) and row["login"]
                and len(row["login"]) <= 254 and isinstance(row.get("company"), str)
                and ID_RE.fullmatch(row["company"]) and isinstance(row.get("user_id"), str)
                and ID_RE.fullmatch(row["user_id"])):
            raise ValueError(f"invalid mapping row {i}")  # the row is not echoed: it holds identities
        if row["login"] in by_login:
            raise ValueError("duplicate login in mapping")  # ambiguous: never pick one
        by_login[row["login"]] = row
    return by_login


def follow(conn, path, object_id):
    """Owner login of one object row, following the foreign keys. None when any step has no single match."""
    lookup, value = path["id_column"], object_id
    for step in path["steps"]:
        rows = conn.execute(f"SELECT {quote(step['column'])} FROM {quote(step['table'])} "
                            f"WHERE {quote(lookup)} = ?", (value,)).fetchall()
        if len(rows) != 1 or rows[0][0] is None:
            return None
        lookup, value = step["references_column"], rows[0][0]
    rows = conn.execute(f"SELECT {quote(path['owner_column'])} FROM {quote(path['owner_table'])} "
                        f"WHERE {quote(lookup)} = ?", (value,)).fetchall()
    if len(rows) != 1 or rows[0][0] is None:
        return None
    if path.get("login_table") is None:  # the owner column already holds the login
        return str(rows[0][0])
    # the owner column holds a database id: the login is the email of the referenced user row
    rows = conn.execute(f"SELECT email FROM {quote(path['login_table'])} "
                        f"WHERE {quote(path['login_key'])} = ?", (rows[0][0],)).fetchall()
    return str(rows[0][0]) if len(rows) == 1 and rows[0][0] is not None else None


def export(conn, scan, mapping):
    pk_of = {name: [c["name"] for c in t["columns"] if c["primary_key"]] for name, t in scan["tables"].items()}
    objects, rejected = [], Counter()
    for path in scan["suggested_owner_paths"]:
        obj_type = path["table"][:-1] if path["table"].endswith("s") else path["table"]
        if obj_type not in TYPES:
            continue
        if len(pk_of.get(path["table"], [])) != 1:
            rejected["no single primary key"] += 1
            continue
        path = {**path, "id_column": pk_of[path["table"]][0], "login_table": None}
        key = next((fk for fk in scan["tables"][path["owner_table"]]["foreign_keys"]
                    if fk["column"] == path["owner_column"]), None)
        if key is not None:
            users = scan["tables"].get(key["references_table"], {"columns": []})
            if not any(c["name"] == "email" for c in users["columns"]):
                rejected["owner id without email"] += 1
                continue
            path.update(login_table=key["references_table"], login_key=key["references_column"])
        ids = conn.execute(f"SELECT {quote(path['id_column'])} FROM {quote(path['table'])}").fetchall()
        for (raw_id,) in ids:
            object_id = str(raw_id)
            if not ID_RE.fullmatch(object_id):
                rejected["id not importable"] += 1
                continue
            login = follow(conn, path, raw_id)
            if login is None:
                rejected["owner not resolved"] += 1
                continue
            row = mapping.get(login)
            if row is None:
                rejected["unmapped login"] += 1
                continue
            objects.append({"type": obj_type, "id": object_id, "owner": row["user_id"], "company": row["company"]})
    accounts = [{"email": r["login"], "user_id": r["user_id"], "company": r["company"]} for r in mapping.values()]
    return {"objects": objects, "accounts": accounts}, rejected


def main(argv=None):
    ap = argparse.ArgumentParser(description="Owner import rows from a local scan and mapping (no row data out).")
    ap.add_argument("--scan", required=True)
    ap.add_argument("--mapping", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    path = os.environ.get("HORKOS_SCAN_DB")
    if not path:
        print("HORKOS_SCAN_DB is not set", file=sys.stderr)
        return 2
    try:
        mapping = load_mapping(args.mapping)
        scan = json.loads(Path(args.scan).read_text(encoding="utf-8"))
        with contextlib.closing(connect(path)) as conn:
            body, rejected = export(conn, scan, mapping)
    except ValueError as exc:  # our own messages only; json and sqlite errors are reported by type below
        print(f"export stopped: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - report the error type only, messages may echo identities or paths
        print(f"export stopped: {type(exc).__name__}", file=sys.stderr)
        return 2
    if len(body["objects"]) > IMPORT_LIMIT:
        print(f"export stopped: more than {IMPORT_LIMIT} objects, split the mapping by company", file=sys.stderr)
        return 2
    Path(args.out).write_text(json.dumps(body, indent=2), encoding="utf-8")
    print(json.dumps({"objects": len(body["objects"]), "accounts": len(body["accounts"]),
                      "rejected": dict(rejected)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
