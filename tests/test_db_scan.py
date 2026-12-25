"""Offline database scan and owner export (issue #50, tools/db_scan.py, tools/owner_export.py).

In process against a throwaway SQLite file: no Docker, no database server. The customer runs both tools on their own
side; the gateway and admin never receive credentials or row data. Success criteria from #50:
  1. a scan exports tables, keys and suggested owner paths, no row data;
  2. an owner export resolves an indirect owner and maps login to user and company; unmapped rows are reported;
  3. the connection setting is read at run time and never written to the output or the logs.
"""
import contextlib
import json
import sqlite3

import pytest

from tools import db_scan, owner_export

ROW_SECRET = "ROWVALUE-9f3c1e-DO-NOT-EXPORT"
LOGIN = "c1@acme.test"


@pytest.fixture
def sample_db(tmp_path):
    path = tmp_path / "shop.db"
    with contextlib.closing(sqlite3.connect(path)) as conn:
        conn.executescript(
            """
            CREATE TABLE orders (id TEXT PRIMARY KEY, user_id TEXT, total INTEGER, note TEXT);
            CREATE TABLE invoices (id TEXT PRIMARY KEY, order_id TEXT REFERENCES orders(id), amount INTEGER);
            """
        )
        conn.execute("INSERT INTO orders VALUES ('ord-1001', ?, 40, ?)", (LOGIN, ROW_SECRET))
        conn.execute("INSERT INTO orders VALUES ('ord-9999', 'stranger@other.test', 10, NULL)")
        conn.execute("INSERT INTO invoices VALUES ('inv-2001', 'ord-1001', 40)")
        conn.execute("INSERT INTO invoices VALUES ('inv-3001', 'ord-missing', 5)")  # owner cannot be resolved
        conn.commit()
    return path


@pytest.fixture
def conn(sample_db):
    with contextlib.closing(db_scan.connect(sample_db)) as c:
        yield c


def test_scan_exports_tables_and_keys_without_row_data(conn):
    result = db_scan.scan(conn)

    tables = result["tables"]
    assert set(tables) == {"orders", "invoices"}
    assert [c["name"] for c in tables["orders"]["columns"] if c["primary_key"]] == ["id"]
    assert {"column": "order_id", "references_table": "orders", "references_column": "id"} in \
        tables["invoices"]["foreign_keys"]
    assert ROW_SECRET not in json.dumps(result)


def test_suggested_owner_path_follows_the_foreign_key_to_the_owner_column(conn):
    result = db_scan.scan(conn)

    paths = {p["table"]: p for p in result["suggested_owner_paths"]}
    assert paths["invoices"]["owner_table"] == "orders"
    assert paths["invoices"]["owner_column"] == "user_id"
    assert [s["column"] for s in paths["invoices"]["steps"]] == ["order_id"]


def test_scan_reads_database_from_env_and_never_echoes_it(sample_db, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HORKOS_SCAN_DB", str(sample_db))
    out = tmp_path / "scan.json"

    assert db_scan.main(["--out", str(out)]) == 0

    written = out.read_text(encoding="utf-8")
    assert set(json.loads(written)["tables"]) == {"orders", "invoices"}
    captured = capsys.readouterr()
    assert str(sample_db) not in written + captured.out + captured.err
    assert ROW_SECRET not in written + captured.out + captured.err


def test_missing_or_bad_database_stops_without_echoing_the_path(tmp_path, monkeypatch, capsys):
    bad = tmp_path / "no-such-dir" / "secret-name.db"
    monkeypatch.setenv("HORKOS_SCAN_DB", str(bad))

    assert db_scan.main(["--out", str(tmp_path / "scan.json")]) == 2

    captured = capsys.readouterr()
    assert "secret-name" not in captured.out + captured.err
    assert not (tmp_path / "scan.json").exists()


def test_owner_export_resolves_indirect_owner_and_maps_login(conn):
    scan = db_scan.scan(conn)
    mapping = {LOGIN: {"login": LOGIN, "company": "acme", "user_id": "u-acme-c1"}}

    body, rejected = owner_export.export(conn, scan, mapping)

    owned = {(o["type"], o["id"]): o for o in body["objects"]}
    assert owned[("order", "ord-1001")] == {"type": "order", "id": "ord-1001", "owner": "u-acme-c1",
                                            "company": "acme"}
    # The invoice has no owner column of its own: it is owned through its order.
    assert owned[("invoice", "inv-2001")]["owner"] == "u-acme-c1"
    assert body["accounts"] == [{"email": LOGIN, "user_id": "u-acme-c1", "company": "acme"}]
    assert ROW_SECRET not in json.dumps(body)


def test_owner_id_is_followed_to_the_users_email(tmp_path):
    path = tmp_path / "users.db"
    with contextlib.closing(sqlite3.connect(path)) as setup:
        setup.executescript(
            """
            CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT);
            CREATE TABLE orders (id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id));
            INSERT INTO users VALUES ('42', 'c1@acme.test');
            INSERT INTO orders VALUES ('ord-1001', '42');
            INSERT INTO orders VALUES ('ord-1002', '99');
            """
        )
        setup.commit()
    mapping = {LOGIN: {"login": LOGIN, "company": "acme", "user_id": "u-acme-c1"}}
    with contextlib.closing(db_scan.connect(path)) as c:
        body, rejected = owner_export.export(c, db_scan.scan(c), mapping)

    owned = {(o["type"], o["id"]): o["owner"] for o in body["objects"]}
    assert owned == {("order", "ord-1001"): "u-acme-c1"}  # the database id '42' is never used as a login
    assert rejected["owner not resolved"] == 1  # user '99' has no row


def test_composite_and_unfollowable_keys_are_reported_and_export_still_runs(tmp_path):
    path = tmp_path / "tenants.db"
    with contextlib.closing(sqlite3.connect(path)) as setup:
        setup.executescript(
            """
            CREATE TABLE orders (tenant TEXT, id TEXT, user_id TEXT, PRIMARY KEY (tenant, id));
            CREATE TABLE invoices (id TEXT PRIMARY KEY, tenant TEXT, order_id TEXT,
                FOREIGN KEY (tenant, order_id) REFERENCES orders (tenant, id));
            CREATE TABLE notes (id TEXT PRIMARY KEY, order_id TEXT REFERENCES orders);
            INSERT INTO orders VALUES ('t-other', 'ord-1', 'stranger@other.test');
            INSERT INTO orders VALUES ('t-acme', 'ord-1', 'c1@acme.test');
            INSERT INTO invoices VALUES ('inv-9', 't-acme', 'ord-1');
            """,
        )
        setup.commit()
    mapping = {LOGIN: {"login": LOGIN, "company": "acme", "user_id": "u-acme-c1"}}
    with contextlib.closing(db_scan.connect(path)) as c:
        scan = db_scan.scan(c)
        body, rejected = owner_export.export(c, scan, mapping)

    reasons = {(s["table"], s["reason"]) for s in scan["skipped_foreign_keys"]}
    assert reasons == {("invoices", "composite key"), ("notes", "no referenced column")}
    assert all(p["table"] != "invoices" for p in scan["suggested_owner_paths"])
    assert ("invoice", "inv-9") not in {(o["type"], o["id"]) for o in body["objects"]}


def test_unmapped_and_unresolvable_rows_are_reported_not_guessed(conn):
    scan = db_scan.scan(conn)
    mapping = {LOGIN: {"login": LOGIN, "company": "acme", "user_id": "u-acme-c1"}}

    body, rejected = owner_export.export(conn, scan, mapping)

    assert ("order", "ord-9999") not in {(o["type"], o["id"]) for o in body["objects"]}
    assert rejected["unmapped login"] == 1
    assert ("invoice", "inv-3001") not in {(o["type"], o["id"]) for o in body["objects"]}
    assert rejected["owner not resolved"] == 1
