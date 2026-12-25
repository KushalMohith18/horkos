"""Durable gateway state in PostgreSQL, and the rebuild of Redis from it (D22, D23, FR-14).

PostgreSQL decides coupon and payment claims (claims table, unique and final-state triggers) before a request is
forwarded. Revocations, locks and owners are written to PostgreSQL as well as Redis, so a Redis loss can be rebuilt.
A company's rebuild fills Redis, then sets its ready marker. A protected request waits up to REBUILD_WAIT seconds for
the marker, then is refused (503) if it still does not exist. The rebuild starts in the background on the first such
request; nothing is served from a half-filled Redis.

shortcut: one synchronous connection per company, all serialised by one lock; add a pool when request volume needs it.
shortcut: a company is rebuilt only once it has sent a verified token here; a company that never does is not rebuilt.
"""
import asyncio
import logging
import threading

from common import db, keys

log = logging.getLogger("horkos.rebuild")
_conns: dict = {}  # company -> connection on that company's login
_conn_lock = threading.Lock()
_inflight: set[str] = set()
_tasks: set[asyncio.Task] = set()
# Seconds a coupon or payment claim may wait for PostgreSQL. The checks declare it as BUDGET, so the pipeline's
# 50 ms check timeout does not cut a claim that is still committing.
CLAIM_BUDGET = 1.0
# Seconds a protected request waits for its company's first rebuild after a Redis start, instead of refusing at once.
# shortcut: fixed wait, a slower PostgreSQL still answers 503 after it; upgrade by rebuilding companies at startup
REBUILD_WAIT = 2.0
# ctx.state key: wait_ready saw the marker for this request, so the revocation check does not read it again (#205).
READY = "rebuild_ready"


def ready_key(company: str) -> str:
    return f"h:{keys.safe(company)}:ready"


def _query(company: str, fn):
    """Runs fn(cursor) in one transaction on the company's login (row-level security). Any error drops the connection."""
    with _conn_lock:
        try:
            conn = _conns.get(company)
            if conn is None or conn.closed:
                conn = _conns[company] = db.connect(db.GATEWAY_ROLE, company)
            with conn.transaction(), conn.cursor() as cur:
                return fn(cur)
        except Exception:
            conn = _conns.pop(company, None)
            if conn is not None:
                conn.close()
            raise


async def _db(company: str, fn):
    return await asyncio.wait_for(asyncio.to_thread(_query, company, fn), timeout=5)


def _release_abandoned(task: asyncio.Task, company: str, kind: str, reference: str) -> None:
    """The request was refused before its claim finished. A claim that lands later is released, never left burned."""
    if task.cancelled() or task.exception() is not None or not task.result():
        return
    release_task = asyncio.ensure_future(release(company, kind, reference))
    _tasks.add(release_task)
    release_task.add_done_callback(_tasks.discard)


async def claim(company: str, kind: str, reference: str) -> bool:
    """True when this request may use the coupon or payment. A settled or in-flight claim refuses (one success).

    Times out after CLAIM_BUDGET. The database work keeps running in its thread; if the caller gives up first,
    _release_abandoned releases the claim when it lands.
    """
    def run(cur):
        cur.execute("UPDATE claims SET state = 'claimed' WHERE company = %s AND kind = %s AND reference = %s "
                    "AND state = 'released' RETURNING id", (company, kind, reference))
        if cur.fetchone():
            return True
        cur.execute("INSERT INTO claims (company, kind, reference, state) VALUES (%s, %s, %s, 'claimed') "
                    "ON CONFLICT (company, kind, reference) DO NOTHING RETURNING id", (company, kind, reference))
        return cur.fetchone() is not None
    task = asyncio.ensure_future(_db(company, run))
    try:
        return await asyncio.wait_for(asyncio.shield(task), CLAIM_BUDGET)
    except BaseException:
        task.add_done_callback(lambda t: _release_abandoned(t, company, kind, reference))
        raise


async def settle(company: str, kind: str, reference: str) -> None:
    await _db(company, lambda cur: cur.execute(
        "UPDATE claims SET state = 'settled' WHERE company = %s AND kind = %s AND reference = %s AND state = 'claimed'",
        (company, kind, reference)))


async def release(company: str, kind: str, reference: str) -> None:
    await _db(company, lambda cur: cur.execute(
        "UPDATE claims SET state = 'released' WHERE company = %s AND kind = %s AND reference = %s AND state = 'claimed'",
        (company, kind, reference)))


async def record_owner(company: str, type_: str, id_: str, owner: str) -> None:
    """Never overwrites: the first owner stays, as in Redis (HSETNX)."""
    await _db(company, lambda cur: cur.execute(
        "INSERT INTO object_owners (company, api, type, id, owner) VALUES (%s, %s, %s, %s, %s) "
        "ON CONFLICT DO NOTHING", (company, keys.API, type_, id_, owner)))


async def record_revocation(company: str, session_ref: str, user: str, ttl: int) -> None:
    await _db(company, lambda cur: cur.execute(
        "INSERT INTO revocations (company, session_ref, user_id, reason, created_by, expires_at) "
        "VALUES (%s, %s, %s, 'automatic: repeated high-severity denials', 'gateway', now() + make_interval(secs => %s))",
        (company, session_ref, user, ttl)))


async def record_lock(company: str, user: str, ttl: int) -> None:
    await _db(company, lambda cur: cur.execute(
        "INSERT INTO locks (company, user_id, reason, created_by, expires_at) "
        "VALUES (%s, %s, 'automatic: repeated revocations', 'gateway', now() + make_interval(secs => %s))",
        (company, user, ttl)))


def _read_all(cur):
    cur.execute("SELECT session_ref, EXTRACT(EPOCH FROM expires_at - now()) FROM revocations "
                "WHERE lifted_at IS NULL AND expires_at > now()")
    revoked = cur.fetchall()
    cur.execute("SELECT user_id, EXTRACT(EPOCH FROM expires_at - now()) FROM locks "
                "WHERE lifted_at IS NULL AND expires_at > now()")
    locked = cur.fetchall()
    cur.execute("SELECT type, id, owner FROM object_owners WHERE api = %s", (keys.API,))
    return revoked, locked, cur.fetchall()


async def run_id(redis) -> str | None:
    """The Redis primary's run_id. Every gateway worker on one Redis reads the same value; a Redis restart changes it.
    None when it cannot be read: the caller then refuses, because the marker cannot be checked."""
    try:
        value = (await redis.info("server")).get("run_id")
    except Exception:
        return None
    return value if isinstance(value, str) and value else None


async def _marker(redis, company: str) -> str | None:
    return await redis.get(ready_key(company))


async def ready(redis, company: str) -> bool:
    """True when the marker holds the current Redis run_id. Otherwise (missing, or from an earlier Redis run) starts one
    background rebuild and returns False (503). An unreadable run_id refuses without a rebuild.
    """
    # Read together: the request waits for one round trip, not two (#205).
    current, marker = await asyncio.gather(run_id(redis), _marker(redis, company), return_exceptions=True)
    if current is None:
        return False                        # unreadable run_id refuses, whatever the marker read did
    for result in (current, marker):
        if isinstance(result, BaseException):
            raise result
    if marker == current:
        return True
    if company not in _inflight:
        _inflight.add(company)
        task = asyncio.create_task(_rebuild(redis, company, current))
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
    return False


async def wait_ready(redis, company: str, budget: float | None = None) -> bool:
    """Starts the company's rebuild if needed, then waits up to budget (default REBUILD_WAIT) for it. A budget of 0 or
    less returns at once. True only when the marker was seen current. On False the revocation check reads it again and
    a rebuild not done in time refuses (503), so nothing is served from a half-filled Redis.
    """
    budget = REBUILD_WAIT if budget is None else budget
    if budget <= 0:
        return False
    if await ready(redis, company):
        return True
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget
    while company in _inflight and loop.time() < deadline:
        await asyncio.sleep(0.01)
    return False


async def _rebuild(redis, company: str, current: str) -> None:
    try:
        revoked, locked, owners = await _db(company, _read_all)
        pipe = redis.pipeline(transaction=True)
        for ref, seconds in revoked:
            pipe.set(keys.revoked(company, ref), "1", ex=max(1, int(seconds)))
        for user, seconds in locked:
            pipe.set(keys.lock(company, user), "1", ex=max(1, int(seconds)))
        for type_, id_, owner in owners:
            pipe.hsetnx(keys.owner(type_, id_), "company", company).hsetnx(keys.owner(type_, id_), "owner", owner)
        pipe.set(ready_key(company), current)
        await pipe.execute()
        log.info("company %s rebuilt: %d revocations, %d locks, %d owners", company, len(revoked), len(locked), len(owners))
    except Exception as exc:            # no marker: the company stays refused until a later attempt succeeds
        log.error("rebuild failed for company %s: %s", company, type(exc).__name__)
    finally:
        _inflight.discard(company)


def coupon_reference(user: str, code: str) -> str:
    return f"{user}:{keys.digest(code)}"
