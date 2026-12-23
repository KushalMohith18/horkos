"""SQLite store for events, audit and feedback. Parameterised SQL only; every query filters by company.

Writes that change Redis run inside `Store.transaction`. The asyncio lock keeps one write transaction open at a time
(SQLite has one connection here), and the event writer takes the same lock.
"""
import asyncio
import json
import sqlite3
import time
from contextlib import contextmanager

from pydantic import ValidationError

from common.events import Event

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    company TEXT NOT NULL,
    kind TEXT NOT NULL,
    ts REAL NOT NULL,
    request_id TEXT,
    user_id TEXT,
    role TEXT,
    session_ref TEXT,
    operation TEXT,
    status INTEGER,
    decision TEXT NOT NULL,
    reasons TEXT NOT NULL,
    score REAL,
    mode TEXT,
    latency_ms REAL,
    snapshot TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_company_ts ON events (company, ts);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company TEXT NOT NULL,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_company_id ON audit (company, id);
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company TEXT NOT NULL,
    event_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    actor TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS consumer (name TEXT PRIMARY KEY, last_id TEXT NOT NULL);
"""

EVENT_COLUMNS = ("id, kind, ts, request_id, user_id, role, session_ref, operation, status, decision, reasons, "
                 "score, mode, latency_ms, snapshot")


def _row(cur, row) -> dict:
    d = dict(zip([c[0] for c in cur.description], row))
    for key in ("reasons", "snapshot"):
        if key in d and d[key] is not None:
            d[key] = json.loads(d[key])
    return d


class Store:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.lock = asyncio.Lock()

    @contextmanager
    def transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    # event writer
    def position(self) -> str:
        row = self.conn.execute("SELECT last_id FROM consumer WHERE name = 'events'").fetchone()
        return row[0] if row else "0"

    def ingest(self, records: list[str], last_id: str) -> None:
        """Stores decisions once and applies outcomes to the same id; the position moves in the same transaction."""
        with self.transaction() as c:
            for record in records:
                _apply(c, record)
            c.execute("INSERT INTO consumer (name, last_id) VALUES ('events', ?) "
                      "ON CONFLICT(name) DO UPDATE SET last_id = excluded.last_id", (last_id,))

    # reads (all filter by company)
    def session_events(self, company: str) -> list[dict]:
        cur = self.conn.execute("SELECT role, session_ref, operation, status, decision, ts FROM events "
                                "WHERE company = ?", (company,))
        return [dict(zip(("role", "session_ref", "operation", "status", "decision", "ts"), r))
                for r in cur.fetchall()]

    def user_known(self, company: str, user_id: str) -> bool:
        cur = self.conn.execute("SELECT 1 FROM events WHERE company = ? AND user_id = ? LIMIT 1", (company, user_id))
        return cur.fetchone() is not None

    def get_event(self, company: str, event_id: str):
        cur = self.conn.execute(f"SELECT {EVENT_COLUMNS} FROM events WHERE company = ? AND id = ?",
                                (company, event_id))
        row = cur.fetchone()
        return _row(cur, row) if row else None

    def events(self, company: str, decision: str | None, user: str | None, before: float | None, limit: int):
        sql = f"SELECT {EVENT_COLUMNS} FROM events WHERE company = ?"
        args: list = [company]
        for clause, value in (("decision = ?", decision), ("user_id = ?", user), ("ts < ?", before)):
            if value is not None:
                sql += f" AND {clause}"
                args.append(value)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(limit)
        cur = self.conn.execute(sql, args)
        return [_row(cur, r) for r in cur.fetchall()]

    def counts(self, company: str, since: float, bucket: int) -> list[tuple[float, str, int]]:
        cur = self.conn.execute(
            "SELECT CAST(ts / ? AS INTEGER) * ? AS b, decision, COUNT(*) FROM events "
            "WHERE company = ? AND ts >= ? GROUP BY b, decision", (bucket, bucket, company, since))
        return cur.fetchall()

    def audit_list(self, company: str, before: int | None, limit: int) -> list[dict]:
        sql = "SELECT id, ts, actor, action, target, detail FROM audit WHERE company = ?"
        args: list = [company]
        if before is not None:
            sql += " AND id < ?"
            args.append(before)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        cur = self.conn.execute(sql, args)
        return [_row(cur, r) for r in cur.fetchall()]

    # writes made by admin actions; call inside transaction()
    def audit(self, c, company: str, actor: str, action: str, target: str, detail: str) -> None:
        c.execute("INSERT INTO audit (company, ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)",
                  (company, time.time(), actor, action, target, detail))

    def feedback(self, c, company: str, event_id: str, verdict: str, actor: str) -> None:
        c.execute("INSERT INTO feedback (company, event_id, verdict, actor, ts) VALUES (?, ?, ?, ?, ?)",
                  (company, event_id, verdict, actor, time.time()))


def _apply(c, record: str) -> None:
    """One stream record. A bad record is skipped; its content is never logged."""
    try:
        event = Event.model_validate_json(record)
    except (ValidationError, ValueError, TypeError):
        return
    if event.company is None:
        return  # shown in no dashboard
    if event.kind == "decision":
        c.execute("INSERT OR IGNORE INTO events (id, company, kind, ts, request_id, user_id, role, session_ref, operation, "
                  "status, decision, reasons, score, mode, latency_ms, snapshot) "
                  "VALUES (?, ?, 'decision', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  (event.id, event.company, event.ts, event.request_id, event.user_id, event.role, event.session_ref,
                   event.operation, event.status, event.decision, json.dumps(event.reasons), event.score, event.mode,
                   event.latency_ms, event.snapshot.model_dump_json()))
    else:
        c.execute("UPDATE events SET kind = 'outcome', status = ?, decision = ?, reasons = ?, score = ?, latency_ms = ?, "
                  "snapshot = ? WHERE id = ? AND company = ?",
                  (event.status, event.decision, json.dumps(event.reasons), event.score, event.latency_ms,
                   event.snapshot.model_dump_json(), event.id, event.company))
