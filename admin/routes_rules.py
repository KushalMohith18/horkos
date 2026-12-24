"""Access table, spec check, approval and owner records, /admin/v1 (docs/contracts.md section 11, D6, D9).

A company's row has a draft (what its last edit says) and an approved version (what the gateway enforces).
Edits go to the draft; approval copies the draft to the approved version. Every write needs a company admin with a
fresh second factor, runs in one transaction on the company's own rows, and is audited. Writes that touch shared
state (the route table, owner records) are refused for company admins: only the API owner may change them.
"""
import asyncio
import json
import logging
import re
import time
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from starlette.datastructures import UploadFile  # what request.form() returns

from admin import drafting
from admin.auth import User, require_step_up, require_user
from admin.routes_timeline import SESSION_TTL
from common import keys, seed
from common.rules import COMPANY_FIELDS, Rule

log = logging.getLogger("admin.rules")

router = APIRouter()
DEMO_SPEC = Path(__file__).resolve().parent.parent / "specs" / "demo-openapi.json"


async def require_admin_step_up(request: Request, user: User = Depends(require_step_up)) -> User:
    """Every write here is a company admin action with a fresh second factor (D13)."""
    if user.role != "admin":
        request.app.state.store.audit(user.company, user.username, "auth.role_refused", f"path:{request.url.path}", "")
        raise HTTPException(403, "admin role required")
    return user


MULTIPART_OVERHEAD = 64 * 1024  # boundaries and headers around the file part
ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
EMAIL_PATTERN = r"^[^@\s]{1,64}@[^@\s]{1,253}$"
ROLE_NAMES = Literal["customer", "admin"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS rules_state (
    company TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    spec TEXT
);
CREATE TABLE IF NOT EXISTS access_rows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company TEXT NOT NULL,
    operation TEXT NOT NULL,
    draft TEXT NOT NULL,
    approved TEXT,
    change TEXT NOT NULL,
    UNIQUE (company, operation)
);
CREATE TABLE IF NOT EXISTS route_table (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    routes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS company_mode (company TEXT PRIMARY KEY, mode TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS id_names (
    company TEXT NOT NULL,
    name TEXT NOT NULL,
    type TEXT,  -- NULL: marked as not owned
    PRIMARY KEY (company, name)
);
"""


class RuleEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")  # object_refs, creates, sensitivity, prev_step are refused (422)
    version: int
    roles: Optional[list[ROLE_NAMES]] = Field(default=None, max_length=2)
    admin_any_object: Optional[bool] = None
    rate_limit_per_min: Optional[int] = Field(default=None, ge=1)


class Approve(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int
    ids: list[int] = Field(min_length=1, max_length=1000)


class ObjectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["user", "order", "invoice", "account", "card", "payment"]
    id: str = Field(pattern=ID_PATTERN)
    owner: str = Field(pattern=ID_PATTERN)


class AccountIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254, pattern=EMAIL_PATTERN)
    user_id: str = Field(pattern=ID_PATTERN)


class OwnershipImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    objects: list[ObjectIn] = Field(default_factory=list, max_length=5000)
    accounts: list[AccountIn] = Field(default_factory=list, max_length=5000)


# Reads and writes of the company's own rows, inside the caller's transaction.

def _version(c, company: str) -> int:
    row = c.execute("SELECT version FROM rules_state WHERE company = ?", (company,)).fetchone()
    return row[0] if row else 0


def _bump(c, company: str, spec: Optional[str] = None) -> int:
    """Every write moves the table version, so a stale client gets 409. A spec upload also stores the spec."""
    c.execute("INSERT INTO rules_state (company, version, spec) VALUES (?, 1, ?) "
              "ON CONFLICT(company) DO UPDATE SET version = version + 1, spec = COALESCE(?, spec)",
              (company, spec, spec))
    return _version(c, company)


def _prior_spec(c, company: str) -> Optional[dict]:
    row = c.execute("SELECT spec FROM rules_state WHERE company = ?", (company,)).fetchone()
    return json.loads(row[0]) if row and row[0] else None


def _rows(c, company: str) -> list:
    return c.execute("SELECT id, operation, draft, approved, change FROM access_rows WHERE company = ? ORDER BY id",
                     (company,)).fetchall()


def _row(c, company: str, rule_id: int):
    return c.execute("SELECT id, operation, draft, approved, change FROM access_rows WHERE company = ? AND id = ?",
                     (company, rule_id)).fetchone()


def id_names(c, company: str) -> dict:
    """ID name -> record type, or None when marked unowned (routes_identifiers writes these)."""
    return dict(c.execute("SELECT name, type FROM id_names WHERE company = ?", (company,)).fetchall())


def _unmapped(rule: Rule, names: dict) -> list[str]:
    """Path IDs of a signed-in operation with no ownership check and no unowned mark (D25). A public operation has no
    caller to compare an owner with, and the gateway ignores the company's row for it."""
    if rule.public:
        return []
    checked = {r.name for r in rule.object_refs if r.location == "path"} | {n for n, t in names.items() if t is None}
    return [n for n in re.findall(r"{([^}]+)}", rule.path) if n not in checked]


def redraft(c, company: str) -> None:
    """Rows whose record checks differ under the new mapping get a new draft and need approval again."""
    refs = {r.operation: r.object_refs
            for r in drafting.draft(_prior_spec(c, company) or {"paths": {}}, id_names(c, company))}
    for rule_id, operation, draft_json, _, _ in _rows(c, company):
        old = Rule.model_validate_json(draft_json)
        if operation in refs and refs[operation] != old.object_refs:
            new = old.model_copy(update={"object_refs": refs[operation]})
            c.execute("UPDATE access_rows SET draft = ?, change = CASE WHEN approved IS NULL THEN change ELSE 'changed' END "
                      "WHERE id = ?",
                      (new.model_dump_json(), rule_id))


def all_approved(store, company: str) -> bool:
    """No row has an edit or a changed operation waiting for approval."""
    return all(_view(row)["approved"] for row in _rows(store.conn, company))


def _company_part(rule: Rule) -> dict:
    dumped = rule.model_dump()
    return {name: dumped[name] for name in COMPANY_FIELDS}


def _route_part(rule: dict) -> dict:
    """The fields the gateway takes from the route table. Company fields and approval are not route fields."""
    return {k: v for k, v in rule.items() if k not in COMPANY_FIELDS and k != "approved"}


def _view(row) -> dict:
    """The draft, with approved true only when the approved version matches it and no upload is pending on it."""
    rule_id, _, draft_json, approved_json, change = row
    draft = Rule.model_validate_json(draft_json)
    approved = approved_json is not None and change == "unchanged" \
        and _company_part(Rule.model_validate_json(approved_json)) == _company_part(draft)
    return {**draft.model_dump(), "approved": approved, "id": rule_id, "change": change}


def _ceiling(c, operation: str) -> Optional[int]:
    row = c.execute("SELECT routes FROM route_table WHERE id = 1").fetchone()
    for route in json.loads(row[0]) if row else []:
        if route["operation"] == operation:
            return route["rate_limit_per_min"]
    return None


def _apply(c, company: str, spec: dict, prior: Optional[dict]) -> tuple[dict, list[dict]]:
    """Writes the company's rows for `spec`, on first start only. Returns the change and the route rows of this spec.

    Unchanged rows keep their company settings and approved version. Added and changed rows are unapproved and,
    when there was a table before, sensitive. Removed rows are deleted.
    """
    change = drafting.diff(prior or {"paths": {}}, spec)
    kinds = {**{op: "added" for op in change["added"]}, **{op: "changed" for op in change["changed"]}}
    existing = {row[1]: row for row in _rows(c, company)}
    routes = []
    for rule in drafting.draft(spec):
        old = existing.get(rule.operation)
        kind = kinds.get(rule.operation, "unchanged")
        if kind == "unchanged" and old:
            draft = Rule.model_validate_json(old[2])  # route fields are identical, so the old draft stands
        else:
            draft = rule.model_copy(update={"sensitivity": "sensitive" if prior is not None else rule.sensitivity})
            kind = "added" if old is None else "changed"
        draft = draft.model_copy(update={"approved": False})
        routes.append(draft.model_dump())
        if old is None:
            c.execute("INSERT INTO access_rows (company, operation, draft, approved, change) VALUES (?, ?, ?, NULL, ?)",
                      (company, rule.operation, draft.model_dump_json(), kind))
        else:
            c.execute("UPDATE access_rows SET draft = ?, change = ? WHERE id = ?",
                      (draft.model_dump_json(), old[4] if kind == "unchanged" else kind, old[0]))  # pending until approved
    for operation in change["removed"]:
        c.execute("DELETE FROM access_rows WHERE company = ? AND operation = ?", (company, operation))
    return change, routes


def _set_routes(c, routes: list[dict]) -> None:
    c.execute("INSERT INTO route_table (id, routes) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET routes = excluded.routes",
              (json.dumps(routes),))


def _published_routes(c) -> dict:
    row = c.execute("SELECT routes FROM route_table WHERE id = 1").fetchone()
    return {r["operation"]: _route_part(r) for r in json.loads(row[0])} if row else {}


# Publishing to Redis: the gateway reads these keys only (contracts section 8).

async def publish_routes(app) -> None:
    row = app.state.store.conn.execute("SELECT routes FROM route_table WHERE id = 1").fetchone()
    if row:
        await app.state.redis.set(keys.routes(), row[0])
        await app.state.redis.incr(keys.routes_version())


async def publish_company(app, company: str) -> None:
    """The approved version of each row, or its draft when it was never approved."""
    rows = app.state.store.conn.execute("SELECT draft, approved FROM access_rows WHERE company = ? ORDER BY id",
                                        (company,)).fetchall()
    redis = app.state.redis
    await redis.set(keys.rules(company), json.dumps([json.loads(approved or draft) for draft, approved in rows]))
    await redis.hincrby(keys.settings(company), "config_version", 1)


async def publish(app, company: str, actor: str, action: str, target: str) -> None:
    """Sends the company's rows and the route table to Redis. The caller holds rules_lock, so Redis never ends up
    with an older snapshot after a newer one. A failure is audited and the company stays pending: the next publish
    sends it again."""
    pending = app.state.pending_publish
    pending.add(company)
    try:
        await publish_routes(app)
        for name in sorted(pending):
            await publish_company(app, name)
    except Exception:
        with app.state.store.transaction():
            app.state.store.audit(company, actor, f"{action}.failed", target, "publish to the gateway failed")
        raise HTTPException(503, "saved, but the gateway was not updated; the next change publishes it")
    pending.clear()


REPAIR_SECONDS = 30  # longest a Redis key lost while the admin runs stays missing (shortcut: poll, not a Redis keyspace event)


async def repair(app) -> None:
    """Republishes when the gateway's keys are missing or an earlier publish failed. Lost revocations are restored on
    every run, so a single lost session key is not missed; healthy keys are not overwritten."""
    redis = app.state.redis
    async with app.state.rules_lock:
        companies = sorted(set(seed.COMPANIES) | app.state.pending_publish)
        for company in companies:  # before the routes: the gateway serves again as soon as they are back
            # shortcut: re-reads each company's audit rows every sweep, add a checkpoint when this is slow.
            await _restore_revocations(app, company)
        missing = not await redis.exists(keys.routes())
        for company in seed.COMPANIES:
            missing = missing or not await redis.exists(keys.rules(company)) \
                or not await redis.hexists(keys.settings(company), "mode")
        if not (missing or app.state.pending_publish):
            return
        await _seed_owners(redis)  # as at startup: without them the demo records are refused to their owners
        await publish_routes(app)
        for company in companies:
            await publish_company(app, company)
            await _publish_mode(app, company)
        app.state.pending_publish.clear()


async def _restore_revocations(app, company: str) -> None:
    """Re-sets revocations and locks from the database so neither is lifted by Redis loss. Each keeps the time it had
    left; a live key is never overwritten. shortcut: events not yet read from the stream are lost with Redis."""
    redis, now = app.state.redis, time.time()
    sessions, locks = app.state.store.revocations(company, now, SESSION_TTL)
    for name, found in ((keys.revoked, sessions), (keys.lock, locks)):
        for ident, until in found.items():
            if (ttl := int(until - now)) > 0:
                await redis.set(name(company, ident), "1", ex=ttl, nx=True)


async def sweep(app) -> None:
    while True:
        await asyncio.sleep(REPAIR_SECONDS)
        try:
            await repair(app)
        except Exception as exc:  # a Redis outage must not end the sweep
            log.warning("rules.repair_failed error=%s", type(exc).__name__)


async def _claim(redis, key: str, company: str, field: str, value: str) -> bool:
    """Sets the claimed field only if nobody has claimed it. Never overwrites an existing owner or mapping."""
    pipe = redis.pipeline(transaction=True)  # the gateway never sees one field without the other
    pipe.hsetnx(key, "company", company).hsetnx(key, field, value)
    return bool((await pipe.execute())[1])


async def _seed_owners(redis) -> None:
    """Demo owners come from the platform's own seed data, not from a company admin (D9). Never overwrites."""
    for company in seed.COMPANIES:
        data = seed.ownership_import(company)
        for obj in data["objects"]:
            await _claim(redis, keys.owner(obj["type"], obj["id"]), company, "owner", obj["owner"])
        for account in data["accounts"]:
            await _claim(redis, keys.account(account["email"]), company, "user_id", account["user_id"])


def save_mode(store, company: str, mode: str) -> None:
    store.conn.execute("INSERT INTO company_mode (company, mode) VALUES (?, ?) "
                       "ON CONFLICT(company) DO UPDATE SET mode = excluded.mode", (company, mode))


async def _publish_mode(app, company: str) -> None:
    """Fills a missing mode with the last one an admin chose (alert if never chosen), so a restart after lost
    Redis data cannot turn block into alert. Never overwrites."""
    store, redis = app.state.store, app.state.redis
    row = store.conn.execute("SELECT mode FROM company_mode WHERE company = ?", (company,)).fetchone()
    live = await redis.hget(keys.settings(company), "mode")
    if row is None and live in ("alert", "block"):
        save_mode(store, company, live)   # a mode chosen before the DB record existed is kept for the next restart
    mode = row[0] if row else "alert"
    if not await redis.hexists(keys.settings(company), "mode"):
        # audit first: if the publish fails the next start writes the row again, so a published mode is never unaudited
        store.audit(company, "system", "settings.mode.published", "settings:mode", mode)
        await redis.hsetnx(keys.settings(company), "mode", mode)


async def on_startup(app) -> None:
    """Drafts the demo spec for a company that has no table yet, seeds demo owners, and publishes what is stored."""
    store = app.state.store
    store.conn.executescript(SCHEMA)
    demo = drafting.load_spec(DEMO_SPEC.read_bytes())
    with store.transaction() as c:
        for company in seed.COMPANIES:
            if _prior_spec(c, company) is None:
                _, routes = _apply(c, company, demo, None)
                c.execute("INSERT INTO rules_state (company, version, spec) VALUES (?, 0, ?)",
                          (company, json.dumps(demo, default=str)))
                if c.execute("SELECT 1 FROM route_table WHERE id = 1").fetchone() is None:
                    _set_routes(c, routes)
    await _seed_owners(app.state.redis)
    for company in seed.COMPANIES:  # a restart together with Redis leaves repair() nothing missing to notice
        await _restore_revocations(app, company)
    await publish_routes(app)
    for company in seed.COMPANIES:
        await publish_company(app, company)
        await _publish_mode(app, company)


@router.get("/access-rules")
async def list_rules(request: Request, user: User = Depends(require_user)):
    c = request.app.state.store.conn
    return {"version": _version(c, user.company), "items": [_view(r) for r in _rows(c, user.company)]}


@router.post("/specs")
async def upload_spec(request: Request, user: User = Depends(require_admin_step_up)):
    """Checks a specification against the published routes. The route table is shared by every company, so a
    specification that changes any route is refused and audited. Only the API owner may change routes (D6)."""
    store = request.app.state.store
    declared = request.headers.get("content-length", "")
    if not declared.isdigit() or "transfer-encoding" in request.headers:  # a chunked body has no size to check
        raise HTTPException(411, "Content-Length is required")
    if int(declared) > drafting.MAX_BYTES + MULTIPART_OVERHEAD:
        raise HTTPException(413, "specification is over 1 MB")  # refused before multipart parsing buffers the body
    form = await request.form()  # read after the checks above: an unauthenticated request never sends a body
    file = form.get("file")
    if not isinstance(file, UploadFile):
        raise HTTPException(422, "file is required")
    data = await file.read(drafting.MAX_BYTES + 1)  # load_spec refuses anything over the limit
    async with request.app.state.rules_lock:
        try:
            spec = drafting.load_spec(data)
            routes = {r.operation: _route_part(r.model_dump()) for r in drafting.draft(spec)}
        except drafting.SpecError as exc:
            raise HTTPException(422, str(exc))
        with store.transaction() as c:
            if routes == _published_routes(c):
                _bump(c, user.company, json.dumps(spec, default=str))
                redraft(c, user.company)  # a new field may carry an ID name the company has mapped
                store.audit(user.company, user.username, "spec.upload", "specs", "routes unchanged")
                return {"added": [], "changed": [], "removed": []}
        with store.transaction():
            store.audit(user.company, user.username, "spec.upload.refused", "specs", "route change")
    raise HTTPException(403, "route changes need the API owner role")


@router.patch("/access-rules/{rule_id}")
async def edit_rule(rule_id: int, body: RuleEdit, request: Request, user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    edits = body.model_dump(exclude={"version"}, exclude_none=True)
    async with app.state.rules_lock:
        if _row(store.conn, user.company, rule_id) is None:
            with store.transaction():  # committed before the raise, which would roll it back
                store.audit(user.company, user.username, "access_rule.edit.refused", "access_rules", "missing id")
            raise HTTPException(404, "not found")  # another company's row is the same as a missing one
        with store.transaction() as c:
            row = _row(c, user.company, rule_id)
            if body.version != _version(c, user.company):
                raise HTTPException(409, "stale version")
            draft = Rule.model_validate_json(row[2])
            if draft.public:
                raise HTTPException(422, "public operations are not editable")
            if "roles" in edits and "/admin/" in draft.path and set(edits["roles"]) - {"admin"}:
                raise HTTPException(422, "admin operations are for admins only")
            if "rate_limit_per_min" in edits:
                ceiling = _ceiling(c, draft.operation)
                if ceiling is None or edits["rate_limit_per_min"] > ceiling:
                    raise HTTPException(422, "rate limit is above the route value")
            updated = draft.model_copy(update={**edits, "approved": False})
            c.execute("UPDATE access_rows SET draft = ? WHERE id = ?", (updated.model_dump_json(), rule_id))
            _bump(c, user.company)
            store.audit(user.company, user.username, "access_rule.edit", f"rule:{draft.operation}",
                        json.dumps(edits, sort_keys=True))
            result = _view(_row(c, user.company, rule_id))
        await publish(app, user.company, user.username, "access_rule.edit", f"rule:{rule_id}")
    return result


@router.post("/access-rules/approve")
async def approve_rules(body: Approve, request: Request, user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    ids = sorted(set(body.ids))
    async with app.state.rules_lock:
        with store.transaction() as c:
            if body.version != _version(c, user.company):
                raise HTTPException(409, "stale version")
            rows = [_row(c, user.company, rule_id) for rule_id in ids]
            if any(row is None for row in rows):
                store.audit(user.company, user.username, "access_rule.approve.refused", "access_rules",
                            f"missing ids: {sum(row is None for row in rows)}")
                return {"applied": False}  # all or nothing: a foreign or missing id applies none
            names = id_names(c, user.company)
            unmapped = sorted({n for row in rows for n in _unmapped(Rule.model_validate_json(row[2]), names)})
        if unmapped:
            with store.transaction():
                store.audit(user.company, user.username, "access_rule.approve.refused", "access_rules",
                            f"unmapped: {', '.join(unmapped)}"[:500])
            raise HTTPException(422, f"map these path IDs or mark them unowned first: {', '.join(unmapped)}")
        with store.transaction() as c:  # rules_lock is held, so the rows read above have not changed
            for row in rows:
                approved = Rule.model_validate_json(row[2]).model_copy(update={"approved": True})
                c.execute("UPDATE access_rows SET approved = ?, change = 'unchanged' WHERE id = ?",
                          (approved.model_dump_json(), row[0]))
            _bump(c, user.company)
            store.audit(user.company, user.username, "access_rule.approve", "access_rules", json.dumps(ids))
        await publish(app, user.company, user.username, "access_rule.approve", "access_rules")
    return {"applied": True}


@router.post("/ownership/import")
async def import_ownership(body: OwnershipImport, request: Request, user: User = Depends(require_admin_step_up)):
    """Refused for company admins. A company cannot prove who owns a record ID it has not registered, so claiming one
    would let another company's record be read through an unprotected backend (D9). Owners of the demo records are
    seeded at startup. The API owner role will take this over."""
    store = request.app.state.store
    with store.transaction():
        store.audit(user.company, user.username, "ownership.import.refused", "ownership",
                    f"objects={len(body.objects)} accounts={len(body.accounts)}")
    raise HTTPException(403, "ownership import needs the API owner role")
