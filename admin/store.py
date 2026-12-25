"""PostgreSQL store for events, audit and feedback (schema: common/schema.sql). Parameterised SQL only.

Every read and write of company data names the company: it is in the query and it scopes the transaction for
row-level security. The event writer uses its own connection as horkos_record_writer; everything else is horkos_admin.
No `await` happens inside a transaction, so requests never interleave on a connection.
shortcut: blocking calls on the event loop, move to psycopg's async pool if database latency shows in the dashboard.
"""
import logging
from contextlib import contextmanager

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from common import db, keys
from common.events import Event

log = logging.getLogger("admin.store")

GROUP_SECONDS = 60
WRITER_LOCK = 0x686F726B  # advisory lock key: one active record writer across all copies
DENIED = ("block", "revoke")
DENIED_ACTIONS = {"block": "request.block", "revoke": "session.auto_revoke"}
# The record itself cannot be stored. Anything else (connection, lock, rights) is a storage error and the batch is retried.
BAD_RECORD = (ValueError, TypeError, OverflowError, RecursionError, psycopg.DataError, psycopg.IntegrityError)

# One row per event: who and when from the decision, the verdict from its newest outcome if there is one.
EVENTS = """
SELECT DISTINCT ON (d.event_id) d.event_id AS id, l.kind, extract(epoch FROM d.ts)::float8 AS ts, d.request_id,
       d.user_id, d.role, d.session_ref, d.operation, l.status, l.decision, l.reasons, l.score, d.mode,
       l.latency_ms, l.snapshot
FROM events d JOIN events l ON l.company = d.company AND l.event_id = d.event_id AND (l.id = d.id OR l.kind = 'outcome')
WHERE d.company = %s AND d.kind = 'decision'{where}
ORDER BY d.event_id, d.id, l.id DESC
"""


class Unavailable(HTTPException):
    """PostgreSQL cannot be reached: the request is refused and nothing is changed."""

    def __init__(self):
        super().__init__(503, "storage unavailable; retry")


class Store:
    def __init__(self, dsn: str | None = None, writer_dsn: str | None = None):
        """Without a DSN each role connects with its secret file. Connections are opened on first use."""
        self._dsns = {db.ADMIN_ROLE: dsn, db.WRITER_ROLE: writer_dsn}
        self._conns: dict = {}
        self._led = None  # writer connection that holds the leader lock

    def _connection(self, role: str):
        conn = self._conns.get(role)
        if conn is None or conn.closed:
            dsn = self._dsns[role]
            conn = psycopg.connect(dsn) if dsn else db.connect(role)
            conn.autocommit = True  # transactions are explicit
            self._conns[role] = conn
        return conn

    def close(self) -> None:
        for conn in self._conns.values():
            conn.close()
        self._conns.clear()

    @contextmanager
    def transaction(self, company: str | None = None, role: str = db.ADMIN_ROLE):
        """Yields a cursor. Nested calls join the outer transaction. Without a company no company row is visible."""
        try:
            conn = self._connection(role)
            with conn.transaction(), conn.cursor() as c:
                if company:  # an empty company sets nothing, so row-level security returns no rows
                    db.set_company(c, company)
                yield c
        except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
            log.error("database unavailable: %s", type(exc).__name__)
            raise Unavailable() from exc

    def _rows(self, company: str, sql: str, args) -> list[dict]:
        with self.transaction(company) as c:
            with c.connection.cursor(row_factory=dict_row) as cur:
                return cur.execute(sql, args).fetchall()

    # event writer
    def position(self) -> str:
        with self.transaction(role=db.WRITER_ROLE) as c:
            row = c.execute("SELECT last_id FROM consumer WHERE name = 'events'").fetchone()
        return row[0] if row else "0"

    def lead(self) -> bool:
        """True while this copy is the active record writer. The session lock is taken once per connection and is
        released by PostgreSQL when the connection dies, so a standby takes over with no lost or repeated event."""
        conn = self._connection(db.WRITER_ROLE)
        if self._led is conn:
            return True
        with self.transaction(role=db.WRITER_ROLE) as c:
            got = c.execute("SELECT pg_try_advisory_lock(%s)", (WRITER_LOCK,)).fetchone()[0]
        self._led = conn if got else None
        return got

    def audit_copy_position(self) -> int:
        with self.transaction(role=db.WRITER_ROLE) as c:
            row = c.execute("SELECT last_id FROM consumer WHERE name = 'audit_copy'").fetchone()
        return int(row[0]) if row else 0

    def audit_copy_read(self, after: int, limit: int) -> list[dict]:
        with self.transaction(role=db.WRITER_ROLE) as c:
            with c.connection.cursor(row_factory=dict_row) as cur:
                return cur.execute("SELECT id, ts, company, actor, action, target, detail, prev_hash, hash FROM audit_log "
                                   "WHERE id > %s ORDER BY id LIMIT %s", (after, limit)).fetchall()

    def audit_copy_mark(self, last_id: int) -> None:
        with self.transaction(role=db.WRITER_ROLE) as c:
            c.execute("INSERT INTO consumer (name, last_id) VALUES ('audit_copy', %s) "
                      "ON CONFLICT (name) DO UPDATE SET last_id = excluded.last_id", (str(last_id),))

    def ingest(self, records: list[str], last_id: str, positions: list[str] | None = None) -> None:
        """Stores each record once (by stream position); the consumer position moves in the same transaction."""
        positions = positions or [f"{last_id}:{i}" for i in range(len(records))]
        with self.transaction(role=db.WRITER_ROLE) as c:
            for record, position in zip(records, positions):
                try:
                    self._apply(record, position)
                except BAD_RECORD:
                    log.warning("skipped a bad event record")  # content is never logged
            c.execute("INSERT INTO consumer (name, last_id) VALUES ('events', %s) "
                      "ON CONFLICT (name) DO UPDATE SET last_id = excluded.last_id", (last_id,))

    def _apply(self, record: str, position: str) -> None:
        """One stream record. Gateway blocks and automatic revocations also go to the audit log, once."""
        event = Event.model_validate_json(record)
        if event.company is None:
            return  # shown in no dashboard
        with self.transaction(event.company, db.WRITER_ROLE) as c:  # a savepoint: a bad record undoes only itself
            new = c.execute(
                "INSERT INTO events (stream_position, event_id, kind, request_id, ts, company, user_id, role, "
                "session_ref, operation, decision, reasons, status, score, mode, latency_ms, snapshot) "
                "VALUES (%s, %s, %s, %s, to_timestamp(%s), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (stream_position) DO NOTHING",
                (position, event.id, event.kind, event.request_id, event.ts, event.company, event.user_id, event.role,
                 event.session_ref, event.operation, event.decision, event.reasons, event.status, event.score,
                 event.mode, event.latency_ms, Jsonb(event.snapshot.model_dump()))).rowcount == 1
            if not new or event.decision not in DENIED:
                return
            target = f"event:{event.id}"
            if c.execute("SELECT 1 FROM audit_log WHERE company = %s AND target = %s AND action = ANY(%s) LIMIT 1",
                         (event.company, target, list(DENIED_ACTIONS.values()))).fetchone():
                return
            self._append(c, event.company, "gateway", DENIED_ACTIONS[event.decision], target,
                         f"user={event.user_id} operation={event.operation} reasons={','.join(event.reasons)}")

    # reads (all filter by company)
    def session_events(self, company: str) -> list[dict]:
        return self._rows(company, EVENTS.format(where=""), (company,))

    def user_known(self, company: str, user_id: str) -> bool:
        with self.transaction(company) as c:
            return c.execute("SELECT 1 FROM events WHERE company = %s AND user_id = %s LIMIT 1",
                             (company, user_id)).fetchone() is not None

    def get_event(self, company: str, event_id: str):
        rows = self._rows(company, EVENTS.format(where=" AND d.event_id = %s"), (company, event_id))
        return rows[0] if rows else None

    def claim_for_event(self, company: str, kind: str | None, reference: str | None):
        """The company's claim row ({id, kind, state}) for an event's claim key, or None."""
        # shortcut: the claim row is shared per (company, kind, reference), so an old event shows the current state, not the state of its own attempt; upgrade with a per-attempt claim id on the event
        if not kind or not reference:
            return None
        rows = self._rows(company, "SELECT id, kind, state FROM claims WHERE company = %s AND kind = %s "
                                  "AND reference = %s", (company, kind, reference))
        return rows[0] if rows else None

    def events(self, company: str, decision: str | None, user: str | None, before: tuple[float, str] | None,
               limit: int) -> list[dict]:
        """One item per event, except denials of one kind by one user in one clock minute, which are one item with
        a count. Paging is over items, on the newest event's (ts, id), so a group is never split or skipped."""
        filters, args = ["TRUE"], [company]
        for clause, value in (("decision = %s", decision), ("user_id = %s", user)):
            if value is not None:
                filters.append(clause)
                args.append(value)
        args.append(GROUP_SECONDS)
        after = ""
        if before is not None:
            after = ' AND (ts, id COLLATE "C") < (%s, %s)'
            args += before
        args.append(limit)
        # shortcut: groups the company's whole history per page; add retention or a group column when it gets slow.
        return self._rows(company, f"""
            WITH ev AS ({EVENTS.format(where="")}),
            keyed AS (SELECT *, CASE WHEN decision = 'allow' THEN id END AS single, reasons[1] AS reason
                      FROM ev WHERE {" AND ".join(filters)}),
            ranked AS (SELECT *, count(*) OVER g AS count, row_number() OVER (g ORDER BY ts DESC, id COLLATE "C" DESC) AS n
                       FROM keyed WINDOW g AS (PARTITION BY single, user_id, decision, reason, floor(ts / %s)))
            SELECT id, ts, user_id, role, operation, decision, reasons, status, count FROM ranked
            WHERE n = 1{after} ORDER BY ts DESC, id COLLATE "C" DESC LIMIT %s""", args)

    def counts(self, company: str, since: float, bucket: int) -> list[tuple[int, str, int]]:
        with self.transaction(company) as c:
            return c.execute(
                f"WITH ev AS ({EVENTS.format(where='')}) "
                "SELECT floor(ts / %s)::bigint * %s AS b, decision, count(*) FROM ev WHERE ts >= %s "
                "GROUP BY b, decision", (company, bucket, bucket, since)).fetchall()

    def audit_list(self, company: str, before: int | None, limit: int) -> list[dict]:
        sql = ("SELECT id, extract(epoch FROM ts)::float8 AS ts, actor, action, target, detail FROM audit_log "
               "WHERE company = %s")
        args: list = [company]
        if before is not None:
            sql += " AND id < %s"
            args.append(before)
        args.append(limit)
        return self._rows(company, sql + " ORDER BY audit_log.id DESC LIMIT %s", args)

    def revocations(self, company: str, now: float, admin_ttl: int) -> tuple[dict[str, float], dict[str, float]]:
        """Session ref -> expiry and user id -> lock expiry, from admin revokes (audit) and automatic ones (events),
        less later unblocks. Rebuilds the Redis keys; expired entries may be included."""
        lifted: dict[str, float] = {}  # audit target -> time of its latest unblock
        admin: dict[str, float] = {}
        with self.transaction(company) as c:
            changes = c.execute(
                "SELECT target, action, extract(epoch FROM ts)::float8 FROM audit_log WHERE company = %s "
                "AND action IN ('session.revoke', 'session.unblock', 'user.unblock') ORDER BY id", (company,)).fetchall()
            revoked = c.execute(
                f"WITH ev AS ({EVENTS.format(where='')}) SELECT user_id, session_ref, ts FROM ev "
                "WHERE ts > %s AND decision = 'revoke' ORDER BY ts",
                (company, now - keys.REVOCATION_COUNT_TTL - keys.LOCK_TTL)).fetchall()
        for target, action, ts in changes:
            if action == "session.revoke":
                admin[target] = ts + admin_ttl
            else:
                lifted[target] = ts
                admin.pop(target, None)
        sessions = {target.removeprefix("session:"): until for target, until in admin.items()}
        auto: dict[str, float] = {}  # session ref -> time of its latest automatic revocation
        counted: dict[str, float] = {}  # user id -> the same, for the lock
        locks: dict[str, float] = {}
        for user, ref, ts in revoked:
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
    @staticmethod
    def _append(c, company: str, actor: str, action: str, target: str, detail: str) -> None:
        """The only way into the audit log. The database sets the time and chains the entry."""
        c.execute("SELECT append_audit(%s, %s, %s, %s, to_jsonb(%s::text))", (company, actor, action, target, detail))

    def audit(self, company: str | None, actor: str, action: str, target: str, detail: str) -> None:
        with self.transaction(company) as c:
            if company is None:  # API owner entries have no company; the database accepts them only in this declared session
                db.set_api_owner(c)
            self._append(c, company, actor, action, target, detail)

    def feedback(self, company: str, event_id: str, verdict: str, actor: str) -> None:
        with self.transaction(company) as c:
            c.execute("INSERT INTO feedback (company, event_id, verdict, actor) VALUES (%s, %s, %s, %s)",
                      (company, event_id, verdict, actor))

    def active_blocks(self, company: str) -> tuple[list[dict], list[dict]]:
        """Unlifted, unexpired session revocations and user locks of the company."""
        cols = "extract(epoch FROM created_at)::float8 AS since, extract(epoch FROM expires_at)::float8 AS until, reason"
        sessions = self._rows(company, f"SELECT session_ref, user_id, {cols} FROM revocations WHERE company = %s "
                                       "AND lifted_at IS NULL AND expires_at > now() ORDER BY id DESC", (company,))
        locked = self._rows(company, f"SELECT user_id, {cols} FROM locks WHERE company = %s "
                                     "AND lifted_at IS NULL AND expires_at > now() ORDER BY id DESC", (company,))
        return sessions, locked

    def release_claim(self, company: str, claim_id: int, actor: str, reason: str) -> tuple[str, str | None, str | None]:
        """('released' | 'missing' | 'not_claimed', kind, reference). The audit row and the state change commit together.

        A claim already released is returned as 'released' with no second audit row, so a retry can redo the Redis step.
        """
        with self.transaction(company) as c:
            row = c.execute("SELECT state, kind, reference FROM claims WHERE company = %s AND id = %s FOR UPDATE",
                            (company, claim_id)).fetchone()
            if row is None:
                return "missing", None, None
            state, kind, reference = row
            if state == "released":
                return "released", kind, reference
            if state != "claimed":  # settled is final (trigger)
                return "not_claimed", None, None
            self._append(c, company, actor, "claim.release", f"claim:{claim_id}", reason)
            c.execute("UPDATE claims SET state = 'released' WHERE company = %s AND id = %s", (company, claim_id))
            return "released", kind, reference
