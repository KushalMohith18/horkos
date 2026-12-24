"""SQLite store for events, audit and feedback. Parameterised SQL only; every query filters by company.

One connection, used only from the event loop, and no `await` happens inside a transaction, so writes never interleave.
"""
import json
import logging
import sqlite3
import time
from contextlib import contextmanager

from common import keys
from common.events import Event

log = logging.getLogger("admin.store")

GROUP_SECONDS = 60
DENIED = ("block", "revoke")
# The record itself cannot be stored. Anything else (disk, lock, I/O) is a storage error and the batch is retried.
BAD_RECORD = (ValueError, TypeError, OverflowError, RecursionError, sqlite3.DataError, sqlite3.IntegrityError,
              sqlite3.InterfaceError, sqlite3.ProgrammingError)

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
CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    company TEXT NOT NULL,
    type TEXT NOT NULL,
    record_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    level TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    withdrawn_at REAL
);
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

    @contextmanager
    def transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
            self.conn.execute("COMMIT")
        except BaseException:  # a failed COMMIT must not leave the transaction open
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    # event writer
    def position(self) -> str:
        row = self.conn.execute("SELECT last_id FROM consumer WHERE name = 'events'").fetchone()
        return row[0] if row else "0"

    def ingest(self, records: list[str], last_id: str) -> None:
        """Stores decisions once and applies outcomes to the same id; the position moves in the same transaction."""
        with self.transaction() as c:
            for record in records:
                try:
                    self._apply(record)
                except BAD_RECORD:
                    log.warning("skipped a bad event record")  # content is never logged
            c.execute("INSERT INTO consumer (name, last_id) VALUES ('events', ?) "
                      "ON CONFLICT(name) DO UPDATE SET last_id = excluded.last_id", (last_id,))

    # reads (all filter by company)
    def session_events(self, company: str) -> list[dict]:
        cur = self.conn.execute("SELECT role, session_ref, operation, status, decision, ts, reasons "
                                "FROM events WHERE company = ?", (company,))
        return [_row(cur, r) for r in cur.fetchall()]

    def user_known(self, company: str, user_id: str) -> bool:
        cur = self.conn.execute("SELECT 1 FROM events WHERE company = ? AND user_id = ? LIMIT 1", (company, user_id))
        return cur.fetchone() is not None

    def get_event(self, company: str, event_id: str):
        cur = self.conn.execute(f"SELECT {EVENT_COLUMNS} FROM events WHERE company = ? AND id = ?",
                                (company, event_id))
        row = cur.fetchone()
        return _row(cur, row) if row else None

    def events(self, company: str, decision: str | None, user: str | None, before: tuple[float, str] | None,
               limit: int) -> list[dict]:
        """One item per event, except denials of one kind by one user in one clock minute, which are one item with
        a count. Paging is over items, on the newest event's (ts, id), so a group is never split or skipped."""
        sql = ("SELECT id, MAX(ts) AS ts, user_id, role, operation, decision, reasons, status, COUNT(*) AS count "
               "FROM events WHERE company = ?")  # with MAX(ts), SQLite takes the other columns from that newest row
        args: list = [company]
        for clause, value in (("decision = ?", decision), ("user_id = ?", user)):
            if value is not None:
                sql += f" AND {clause}"
                args.append(value)
        # shortcut: groups the company's whole history per page; add retention or a group column when it gets slow.
        sql += (" GROUP BY CASE WHEN decision = 'allow' THEN id END, user_id, decision, "
                "json_extract(reasons, '$[0]'), CAST(ts / ? AS INTEGER)")
        args.append(GROUP_SECONDS)
        if before is not None:
            sql += " HAVING (MAX(ts), id) < (?, ?)"
            args += before
        sql += " ORDER BY MAX(ts) DESC, id DESC LIMIT ?"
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

    def revocations(self, company: str, now: float, admin_ttl: int) -> tuple[dict[str, float], dict[str, float]]:
        """Session ref -> expiry and user id -> lock expiry, from admin revokes (audit) and automatic ones (events),
        less later unblocks. Rebuilds the Redis keys; expired entries may be included."""
        lifted: dict[str, float] = {}  # audit target -> time of its latest unblock
        admin: dict[str, float] = {}
        for target, action, ts in self.conn.execute(
                "SELECT target, action, ts FROM audit WHERE company = ? "
                "AND action IN ('session.revoke', 'session.unblock', 'user.unblock') ORDER BY id", (company,)):
            if action == "session.revoke":
                admin[target] = ts + admin_ttl
            else:
                lifted[target] = ts
                admin.pop(target, None)
        sessions = {target.removeprefix("session:"): until for target, until in admin.items()}
        auto: dict[str, float] = {}  # session ref -> time of its latest automatic revocation
        counted: dict[str, float] = {}  # user id -> the same, for the lock
        locks: dict[str, float] = {}
        for user, ref, ts in self.conn.execute(
                "SELECT user_id, session_ref, ts FROM events WHERE company = ? AND ts > ? AND decision = 'revoke' "
                "ORDER BY ts", (company, now - keys.REVOCATION_COUNT_TTL - keys.LOCK_TTL)):
            unblocked = lifted.get(f"session:{ref}", 0)
            # parallel denials of one session are one revocation, as in the gateway
            new = ref not in auto or ts >= auto[ref] + keys.REVOKE_TTL or auto[ref] <= unblocked < ts
            if new:
                auto[ref] = ts
                if ts > lifted.get(f"user:{user}", 0):
                    if ts - counted.get(user, float("-inf")) < keys.REVOCATION_COUNT_TTL:
                        locks[user] = ts + keys.LOCK_TTL
                    counted[user] = ts
            if ts > unblocked:
                sessions[ref] = max(sessions.get(ref, 0), auto[ref] + keys.REVOKE_TTL)
        return sessions, locks

    # writes: each is atomic on its own; use transaction() to commit several together
    def audit(self, company: str, actor: str, action: str, target: str, detail: str,
              ts: float | None = None) -> None:
        self.conn.execute("INSERT INTO audit (company, ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)",
                          (company, ts or time.time(), actor, action, target, detail))

    def feedback(self, company: str, event_id: str, verdict: str, actor: str) -> None:
        self.conn.execute("INSERT INTO feedback (company, event_id, verdict, actor, ts) VALUES (?, ?, ?, ?, ?)",
                          (company, event_id, verdict, actor, time.time()))

    def _apply(self, record: str) -> None:
        """One stream record. Gateway blocks and automatic revocations also go to the audit log, once."""
        c = self.conn
        event = Event.model_validate_json(record)
        if event.company is None:
            return  # shown in no dashboard
        if event.kind == "decision":
            new = c.execute(
                "INSERT OR IGNORE INTO events (id, company, kind, ts, request_id, user_id, role, session_ref, "
                "operation, status, decision, reasons, score, mode, latency_ms, snapshot) "
                "VALUES (?, ?, 'decision', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (event.id, event.company, event.ts, event.request_id, event.user_id, event.role, event.session_ref,
                 event.operation, event.status, event.decision, json.dumps(event.reasons), event.score, event.mode,
                 event.latency_ms, event.snapshot.model_dump_json())).rowcount == 1
        else:
            old = c.execute("SELECT decision FROM events WHERE id = ? AND company = ?",
                            (event.id, event.company)).fetchone()
            c.execute("UPDATE events SET kind = 'outcome', status = ?, decision = ?, reasons = ?, score = ?, "
                      "latency_ms = ?, snapshot = ? WHERE id = ? AND company = ?",
                      (event.status, event.decision, json.dumps(event.reasons), event.score, event.latency_ms,
                       event.snapshot.model_dump_json(), event.id, event.company))
            new = old is not None and old[0] not in DENIED
        if new and event.decision in DENIED:
            self.audit(event.company, "gateway", "request.block" if event.decision == "block" else "session.auto_revoke",
                       f"event:{event.id}",
                       f"user={event.user_id} operation={event.operation} reasons={','.join(event.reasons)}", event.ts)
