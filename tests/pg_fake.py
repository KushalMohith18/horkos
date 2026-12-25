"""In-process stand-in for the PostgreSQL calls that gateway/rebuild.py makes (claims, revocations, locks, owners).

Used by every test through the autouse fixture in conftest.py, so no test needs a database. The fake keeps the
unique-key and final-state rules of the claims table in Python; the real constraints are proven only by the live
database tests (tests/test_db_live.py).
"""
import threading

from admin import routes_timeline
from gateway import rebuild


class FakePG:
    """Rows the rebuild reads and writes, keyed by company. Claims follow the rules in gateway/rebuild.py:
    one claim per (company, kind, reference); a settled or claimed reference cannot be claimed again."""

    def __init__(self):
        self.claims = {}          # (company, kind, reference) -> state
        self.revocations = []     # (company, session_ref, user, ttl)
        self.locks = []           # (company, user, ttl)
        self.owners = {}          # (company, type, id) -> owner
        self.gate = threading.Event()
        self.gate.set()           # clear it to hold the rebuild, as a slow PostgreSQL would
        self.down = False
        self.mutex = threading.Lock()


class FakeCursor:
    def __init__(self, pg: FakePG, company: str):
        self.pg, self.company, self.rows = pg, company, []

    def execute(self, sql, params=()):
        pg, s = self.pg, " ".join(sql.split())
        self.rows = []
        if s.startswith("UPDATE claims SET state = 'claimed'"):
            k = tuple(params)
            if pg.claims.get(k) == "released":
                pg.claims[k] = "claimed"
                self.rows = [(1,)]
        elif s.startswith("INSERT INTO claims"):
            k = tuple(params[:3])
            if k not in pg.claims:
                pg.claims[k] = "claimed"
                self.rows = [(1,)]
        elif s.startswith("UPDATE claims SET state = 'settled'"):
            k = tuple(params)
            if pg.claims.get(k) == "claimed":
                pg.claims[k] = "settled"
        elif s.startswith("UPDATE claims SET state = 'released'"):
            k = tuple(params)
            if pg.claims.get(k) == "claimed":
                pg.claims[k] = "released"
        elif s.startswith("INSERT INTO object_owners"):
            _, _, type_, id_, owner = params
            pg.owners.setdefault((self.company, type_, id_), owner)
        elif s.startswith("INSERT INTO revocations"):
            if len(params) == 6:                        # admin/routes_timeline.py: (company, ref, user, reason, admin, ttl)
                _, ref, user, _, _, ttl = params
            else:                                       # gateway/rebuild.py record_revocation: (company, ref, user, ttl)
                _, ref, user, ttl = params
            pg.revocations.append((self.company, ref, user, ttl))
        elif s.startswith("INSERT INTO locks"):
            _, user, ttl = params
            pg.locks.append((self.company, user, ttl))
        elif s.startswith("SELECT session_ref"):
            self.rows = [(r, t) for c, r, _, t in pg.revocations if c == self.company]
        elif s.startswith("SELECT user_id"):
            self.rows = [(u, t) for c, u, t in pg.locks if c == self.company]
        elif s.startswith("SELECT type, id, owner"):
            self.rows = [(t, i, o) for (c, t, i), o in pg.owners.items() if c == self.company]

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


def install(monkeypatch) -> FakePG:
    fake = FakePG()

    def fake_query(company, fn):
        if fake.down:
            raise ConnectionError("postgres down")
        fake.gate.wait()
        with fake.mutex:
            return fn(FakeCursor(fake, company))

    def fake_lift(company, statements):             # the admin's PostgreSQL writes (revokes, unblocks)
        if fake.down:
            raise ConnectionError("postgres down")
        cur = FakeCursor(fake, company)
        for sql, params in statements:
            cur.execute(sql, params)

    monkeypatch.setattr(rebuild, "_query", fake_query)
    monkeypatch.setattr(routes_timeline, "_lift", fake_lift)
    rebuild._inflight.clear()
    return fake
