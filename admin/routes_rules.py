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
from admin.auth import User, refuse, require_company_user, require_owner_step_up, require_step_up
from admin.routes_timeline import SESSION_TTL
from common import db, keys, seed
from common.rules import COMPANY_FIELDS, Rule

log = logging.getLogger("admin.rules")

router = APIRouter()
DEMO_SPEC = Path(__file__).resolve().parent.parent / "specs" / "demo-openapi.json"


async def require_admin_step_up(request: Request, user: User = Depends(require_step_up)) -> User:
    """Every write here is a company admin action with a fresh second factor (D13)."""
    if user.role != "admin":
        refuse(request, user, "auth.role_refused")
        raise HTTPException(403, "admin role required")
    return user


MULTIPART_OVERHEAD = 64 * 1024  # boundaries and headers around the file part
ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
EMAIL_PATTERN = r"^[^@\s]{1,64}@[^@\s]{1,253}$"
ROLE_NAMES = Literal["customer", "admin"]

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
    company: str = Field(pattern=ID_PATTERN)  # each row names its own company


class AccountIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254, pattern=EMAIL_PATTERN)
    user_id: str = Field(pattern=ID_PATTERN)
    company: str = Field(pattern=ID_PATTERN)


class OwnershipImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    objects: list[ObjectIn] = Field(default_factory=list, max_length=5000)
    accounts: list[AccountIn] = Field(default_factory=list, max_length=5000)


# Reads and writes of the company's own rows, inside the caller's transaction.

def _version(c, company: str) -> int:
    row = c.execute("SELECT version FROM rules_state WHERE company = %s", (company,)).fetchone()
    return row[0] if row else 0


def _bump(c, company: str, spec: Optional[str] = None) -> int:
    """Every write moves the table version, so a stale client gets 409. A spec upload also stores the spec."""
    c.execute("INSERT INTO rules_state (company, version, spec) VALUES (%s, 1, %s) "
              "ON CONFLICT (company) DO UPDATE SET version = rules_state.version + 1, "
              "spec = COALESCE(%s, rules_state.spec)",
              (company, spec, spec))
    return _version(c, company)


def _prior_spec(c, company: str) -> Optional[dict]:
    row = c.execute("SELECT spec FROM rules_state WHERE company = %s", (company,)).fetchone()
    return json.loads(row[0]) if row and row[0] else None


def _rows(c, company: str) -> list:
    return c.execute("SELECT id, operation, draft, approved, change FROM access_rows WHERE company = %s ORDER BY id",
                     (company,)).fetchall()


def _row(c, company: str, rule_id: int):
    return c.execute("SELECT id, operation, draft, approved, change FROM access_rows WHERE company = %s AND id = %s",
                     (company, rule_id)).fetchone()


def id_names(c, company: str) -> dict:
    """ID name -> record type, or None when marked unowned (routes_identifiers writes these)."""
    return dict(c.execute("SELECT name, type FROM id_names WHERE company = %s", (company,)).fetchall())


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
            c.execute("UPDATE access_rows SET draft = %s, change = CASE WHEN approved IS NULL THEN change ELSE 'changed' END "
                      "WHERE company = %s AND id = %s",
                      (new.model_dump_json(), company, rule_id))


def all_approved(store, company: str) -> bool:
    """No row has an edit or a changed operation waiting for approval."""
    with store.transaction(company) as c:
        rows = _rows(c, company)
    return all(_view(row)["approved"] for row in rows)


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


def _apply(c, company: str, spec: dict, ceilings: dict, sensitive: bool) -> None:
    """Brings the company's rows to `spec`, drafted with the company's own ID names (the caller set the company).

    A route change keeps the company's roles, admin_any_object and rate limit (capped at the new route value) and
    leaves the row pending approval. Public to private drops the old approval: the public-era one would let the
    operation through unreviewed. An unchanged row keeps everything. Removed rows are deleted.
    """
    existing = {row[1]: row for row in _rows(c, company)}
    wanted = drafting.draft(spec, id_names(c, company))
    for rule in wanted:
        old = existing.get(rule.operation)
        if old is None:
            draft = rule.model_copy(update={"sensitivity": "sensitive" if sensitive else rule.sensitivity})
            c.execute("INSERT INTO access_rows (company, operation, draft, approved, change) VALUES (%s, %s, %s, NULL, 'added')",
                      (company, rule.operation, draft.model_dump_json()))
            continue
        prev = Rule.model_validate_json(old[2])
        if _route_part(rule.model_dump()) == _route_part(prev.model_dump()):
            continue
        if prev.public and not rule.public:  # a public row has no company fields to keep: take the route's own
            fields = {name: getattr(rule, name) for name in COMPANY_FIELDS}
            approved = None
        else:
            fields = {name: getattr(prev, name) for name in COMPANY_FIELDS}
            approved = old[3]
        fields["rate_limit_per_min"] = min(fields["rate_limit_per_min"], ceilings.get(rule.operation, rule.rate_limit_per_min))
        draft = rule.model_copy(update={**fields, "sensitivity": "sensitive" if sensitive else rule.sensitivity,
                                        "approved": False})
        c.execute("UPDATE access_rows SET draft = %s, approved = %s, change = 'changed' WHERE company = %s AND id = %s",
                  (draft.model_dump_json(), approved, company, old[0]))
    keep = {rule.operation for rule in wanted}
    for operation in existing.keys() - keep:
        c.execute("DELETE FROM access_rows WHERE company = %s AND operation = %s", (company, operation))


def _losses(old: list, new: list) -> bool:
    """True when a record check of `old` is gone from `new` or now has another record type."""
    now = {(ref["location"], ref["name"]): ref["type"] for ref in new}
    return any((ref["location"], ref["name"]) not in now or now[(ref["location"], ref["name"])] != ref["type"]
               for ref in old)


def _changes(published: dict, rules: list[Rule]) -> dict:
    """Operations added, changed and removed by a draft, against the published routes (route fields only)."""
    drafted = {rule.operation: _route_part(rule.model_dump()) for rule in rules}
    return {"added": sorted(drafted.keys() - published.keys()),
            "changed": sorted(op for op in drafted.keys() & published.keys() if drafted[op] != published[op]),
            "removed": sorted(published.keys() - drafted.keys())}


def _confirmations(c, published: dict, rules: list[Rule], spec: dict) -> set[str]:
    """Everything the API owner must confirm: a newly public operation, `removed: <op>` for a removed operation, and
    for a surviving operation that loses or retypes a record check, globally or in any company's approved row."""
    need = {f"removed: {op}" for op in published.keys() - {rule.operation for rule in rules}}
    for rule in rules:
        old = published.get(rule.operation)
        if rule.public and (old is None or not old["public"]):
            need.add(rule.operation)
        if old and _losses(old["object_refs"], [ref.model_dump() for ref in rule.object_refs]):
            need.add(f"removed: {rule.operation}")
    for company in seed.COMPANIES:
        db.set_company(c, company)
        enforced = {row[1]: row[3] if row[3] is not None else row[2] for row in _rows(c, company)}  # what publish sends
        for rule in drafting.draft(spec, id_names(c, company)):
            if rule.operation in enforced:
                old_refs = [ref.model_dump() for ref in Rule.model_validate_json(enforced[rule.operation]).object_refs]
                if _losses(old_refs, [ref.model_dump() for ref in rule.object_refs]):
                    need.add(f"removed: {rule.operation}")
    return need


def _set_routes(c, routes: list[dict]) -> None:
    c.execute("INSERT INTO route_table (id, routes) VALUES (1, %s) ON CONFLICT (id) DO UPDATE SET routes = excluded.routes",
              (json.dumps(routes),))


def _published_routes(c) -> dict:
    row = c.execute("SELECT routes FROM route_table WHERE id = 1").fetchone()
    return {r["operation"]: _route_part(r) for r in json.loads(row[0])} if row else {}


# Publishing to Redis: the gateway reads these keys only (contracts section 8).

async def publish_routes(app) -> None:
    with app.state.store.transaction() as c:
        row = c.execute("SELECT routes FROM route_table WHERE id = 1").fetchone()
    if row:
        await app.state.redis.set(keys.routes(), row[0])
        await app.state.redis.incr(keys.routes_version())


async def publish_company(app, company: str) -> None:
    """The approved version of each row, or its draft when it was never approved."""
    with app.state.store.transaction(company) as c:
        rows = c.execute("SELECT draft, approved FROM access_rows WHERE company = %s ORDER BY id", (company,)).fetchall()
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
    with store.transaction(company) as c:
        c.execute("INSERT INTO company_mode (company, mode) VALUES (%s, %s) "
                  "ON CONFLICT (company) DO UPDATE SET mode = excluded.mode", (company, mode))


async def _publish_mode(app, company: str) -> None:
    """Fills a missing mode with the last one an admin chose (alert if never chosen), so a restart after lost
    Redis data cannot turn block into alert. Never overwrites."""
    store, redis = app.state.store, app.state.redis
    with store.transaction(company) as c:
        row = c.execute("SELECT mode FROM company_mode WHERE company = %s", (company,)).fetchone()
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
    demo = drafting.load_spec(DEMO_SPEC.read_bytes())
    for company in seed.COMPANIES:
        with store.transaction(company) as c:
            if _prior_spec(c, company) is None:
                _apply(c, company, demo, {}, sensitive=False)
                c.execute("INSERT INTO rules_state (company, version, spec) VALUES (%s, 0, %s)",
                          (company, json.dumps(demo, default=str)))
                if c.execute("SELECT 1 FROM route_table WHERE id = 1").fetchone() is None:
                    _set_routes(c, [rule.model_dump() for rule in drafting.draft(demo)])
    await _seed_owners(app.state.redis)
    for company in seed.COMPANIES:  # a restart together with Redis leaves repair() nothing missing to notice
        await _restore_revocations(app, company)
    await publish_routes(app)
    for company in seed.COMPANIES:
        await publish_company(app, company)
        await _publish_mode(app, company)


@router.get("/access-rules")
async def list_rules(request: Request, user: User = Depends(require_company_user)):
    with request.app.state.store.transaction(user.company) as c:
        return {"version": _version(c, user.company), "items": [_view(r) for r in _rows(c, user.company)]}


@router.post("/specs")
async def upload_spec(request: Request, user: User = Depends(require_owner_step_up)):
    """Stores a specification as the global draft and reports what it changes. Nothing the gateway enforces changes
    until POST /specs/publish. Only the API owner uploads (D6); a company admin is refused and audited."""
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
            rules = drafting.draft(spec)
        except drafting.SpecError as exc:
            raise HTTPException(422, str(exc))
        with store.transaction() as c:
            change = _changes(_published_routes(c), rules)
            row = c.execute("UPDATE route_table SET draft_spec = %s, draft_version = draft_version + 1 WHERE id = 1 "
                            "RETURNING draft_version", (json.dumps(spec, default=str),)).fetchone()
        if row is None:
            raise HTTPException(503, "route table is not ready")
    store.audit(None, user.username, "spec.upload", "specs", f"version {row[0]}")
    return {**change, "version": row[0]}


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int  # the draft version the upload returned; any other is stale
    confirm: list[str] = Field(default_factory=list, max_length=1000)


@router.post("/specs/publish")
async def publish_spec(body: Publish, request: Request, user: User = Depends(require_owner_step_up)):
    """Applies the draft to every company in one transaction, then sends it to the gateway. `confirm` must list every
    line of _confirmations. Any failed check changes nothing."""
    app, store = request.app, request.app.state.store
    async with app.state.rules_lock:
        with store.transaction() as c:
            row = c.execute("SELECT draft_spec, draft_version FROM route_table WHERE id = 1").fetchone()
            if row is None or row[0] is None or body.version != row[1]:
                problem = (409, "stale version")
            else:
                spec = json.loads(row[0])
                rules = drafting.draft(spec)
                published = _published_routes(c)
                need = _confirmations(c, published, rules, spec)
                missing = sorted(need - set(body.confirm))
                unmapped = []
                for company in seed.COMPANIES:
                    db.set_company(c, company)
                    names = id_names(c, company)
                    unmapped += [f"{company}: {n}" for rule in rules if rule.public
                                 for n in re.findall(r"{([^}]+)}", rule.path) if not drafting._covered(n, names)]
                if missing:
                    problem = (422, "confirm: " + ", ".join(missing))
                elif unmapped:
                    problem = (422, "map these public path IDs or mark them unowned first: " + ", ".join(sorted(set(unmapped))))
                else:
                    problem = None
                    for company in seed.COMPANIES:
                        db.set_company(c, company)
                        _apply(c, company, spec, {rule.operation: rule.rate_limit_per_min for rule in rules}, sensitive=True)
                        _bump(c, company, json.dumps(spec, default=str))
                        store._append(c, company, user.username, "spec.publish", "specs", f"version {body.version}")
                    _set_routes(c, [rule.model_dump() for rule in rules])
                    c.execute("UPDATE route_table SET draft_spec = NULL WHERE id = 1")
        if problem:
            store.audit(None, user.username, "spec.publish.refused", "specs", problem[1][:500])
            raise HTTPException(*problem)
        app.state.pending_publish.update(seed.COMPANIES)
        try:
            await publish_routes(app)
            for company in seed.COMPANIES:
                await publish_company(app, company)
        except Exception:
            for company in seed.COMPANIES:
                store.audit(company, user.username, "spec.publish.failed", "specs", "publish to the gateway failed")
            raise HTTPException(503, "saved, but the gateway was not updated; the next change publishes it")
        app.state.pending_publish.clear()
    return {"published": True, "version": body.version}


@router.patch("/access-rules/{rule_id}")
async def edit_rule(rule_id: int, body: RuleEdit, request: Request, user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    edits = body.model_dump(exclude={"version"}, exclude_none=True)
    async with app.state.rules_lock:
        with store.transaction(user.company) as c:
            found = _row(c, user.company, rule_id)
        if found is None:
            store.audit(user.company, user.username, "access_rule.edit.refused", "access_rules", "missing id")
            raise HTTPException(404, "not found")  # another company's row is the same as a missing one
        with store.transaction(user.company) as c:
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
            c.execute("UPDATE access_rows SET draft = %s WHERE company = %s AND id = %s",
                      (updated.model_dump_json(), user.company, rule_id))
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
        with store.transaction(user.company) as c:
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
            store.audit(user.company, user.username, "access_rule.approve.refused", "access_rules",
                            f"unmapped: {', '.join(unmapped)}"[:500])
            raise HTTPException(422, f"map these path IDs or mark them unowned first: {', '.join(unmapped)}")
        with store.transaction(user.company) as c:  # rules_lock is held, so the rows read above have not changed
            for row in rows:
                approved = Rule.model_validate_json(row[2]).model_copy(update={"approved": True})
                c.execute("UPDATE access_rows SET approved = %s, change = 'unchanged' WHERE company = %s AND id = %s",
                          (approved.model_dump_json(), user.company, row[0]))
            _bump(c, user.company)
            store.audit(user.company, user.username, "access_rule.approve", "access_rules", json.dumps(ids))
        await publish(app, user.company, user.username, "access_rule.approve", "access_rules")
    return {"applied": True}


async def _known_for(redis, user_id: str, company: str) -> bool:
    """A user the gateway saw with a verified token of this company (never overwritten by another company)."""
    return await redis.hget(keys.user(user_id), "company") == company


@router.post("/ownership/import")
async def import_ownership(body: OwnershipImport, request: Request, dry_run: bool = False,
                           user: User = Depends(require_owner_step_up)):
    """Owners and account mappings, per row and company (D9). A row is refused when its company is unknown, its owner
    is not known for that company, or the record or email already has a mapping; nothing existing is overwritten.
    A dry run reports the same result and writes nothing, not even the audit entry."""
    app, store, redis = request.app, request.app.state.store, request.app.state.redis
    known = {c: {acc["user_id"] for acc in seed.ownership_import(c)["accounts"]} for c in seed.COMPANIES}
    for account in body.accounts:
        if account.company in known:
            known[account.company].add(account.user_id)
    rejected, objects, accounts, seen = [], [], [], set()
    for obj in body.objects:
        if obj.company not in known:
            reason = "unknown company"
        elif obj.owner not in known[obj.company] and not await _known_for(redis, obj.owner, obj.company):
            reason = "owner not known for this company"
        elif (obj.type, obj.id) in seen or await redis.hexists(keys.owner(obj.type, obj.id), "company"):
            reason = "already mapped"
        else:
            reason = None
            seen.add((obj.type, obj.id))
            objects.append(obj)
        if reason:
            rejected.append({"row": obj.model_dump(), "reason": reason})
    for account in body.accounts:
        if account.company not in known:
            reason = "unknown company"
        elif account.email.lower() in seen or await redis.exists(keys.account(account.email)):
            reason = "already mapped"
        else:
            reason = None
            seen.add(account.email.lower())
            accounts.append(account)
        if reason:
            rejected.append({"row": account.model_dump(), "reason": reason})
    if not dry_run:
        for obj in objects:
            if not await _claim(redis, keys.owner(obj.type, obj.id), obj.company, "owner", obj.owner):
                rejected.append({"row": obj.model_dump(), "reason": "already mapped"})
        for account in accounts:
            if not await _claim(redis, keys.account(account.email), account.company, "user_id", account.user_id):
                rejected.append({"row": account.model_dump(), "reason": "already mapped"})
    done = {c: [0, 0] for c in known}  # objects and accounts written, per company named in the request
    for obj in objects:
        done[obj.company][0] += 1
    for account in accounts:
        done[account.company][1] += 1
    if not dry_run:
        for company in {obj.company for obj in body.objects} | {a.company for a in body.accounts}:
            if company in known:
                store.audit(company, user.username, "ownership.import", "ownership",
                            f"objects={done[company][0]} accounts={done[company][1]}")
    return {"imported": len(objects) + len(accounts), "rejected": rejected}
