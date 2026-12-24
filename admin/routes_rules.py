"""Spec upload, access table, approval and ownership import, /admin/v1 (docs/contracts.md section 11, D6).

A company's row has a draft (what its last upload or edit says) and an approved version (what the gateway enforces).
Edits go to the draft; approval copies the draft to the approved version. Every write needs a company admin with a
fresh second factor, runs in one transaction on the company's own rows, and is audited.
"""
import json
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from admin import drafting
from admin.auth import User, require_step_up, require_user
from common import keys, seed
from common.rules import COMPANY_FIELDS, Rule

router = APIRouter()


async def require_admin_step_up(request: Request, user: User = Depends(require_step_up)) -> User:
    """Every write here is a company admin action with a fresh second factor (D13)."""
    if user.role != "admin":
        raise HTTPException(403, "admin role required")
    return user
DEMO_SPEC = Path(__file__).resolve().parent.parent / "specs" / "demo-openapi.json"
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


def all_approved(store, company: str) -> bool:
    """No row has an edit or a changed operation waiting for approval."""
    return all(_view(row)["approved"] for row in _rows(store.conn, company))


def _company_part(rule: Rule) -> dict:
    dumped = rule.model_dump()
    return {name: dumped[name] for name in COMPANY_FIELDS}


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
    """Writes the company's rows for `spec`. Returns the change and the route rows of this spec.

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


async def on_startup(app) -> None:
    """Drafts the demo spec for a company that has no table yet, and publishes what is stored."""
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
    await publish_routes(app)
    for company in seed.COMPANIES:
        await publish_company(app, company)


@router.get("/access-rules")
async def list_rules(request: Request, user: User = Depends(require_user)):
    c = request.app.state.store.conn
    return {"version": _version(c, user.company), "items": [_view(r) for r in _rows(c, user.company)]}


@router.post("/specs")
async def upload_spec(request: Request, file: UploadFile = File(...), user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    data = await file.read(drafting.MAX_BYTES + 1)  # load_spec refuses anything over the limit
    try:
        with store.transaction() as c:
            spec = drafting.load_spec(data)
            change, routes = _apply(c, user.company, spec, _prior_spec(c, user.company))
            _set_routes(c, routes)
            _bump(c, user.company, json.dumps(spec, default=str))
            store.audit(user.company, user.username, "spec.upload", "specs",
                        f"added={len(change['added'])} changed={len(change['changed'])} "
                        f"removed={len(change['removed'])}")
    except drafting.SpecError as exc:
        raise HTTPException(422, str(exc))  # the transaction rolled back: the old table stays
    await publish_routes(app)
    await publish_company(app, user.company)
    return change


@router.patch("/access-rules/{rule_id}")
async def edit_rule(rule_id: int, body: RuleEdit, request: Request, user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    edits = body.model_dump(exclude={"version"}, exclude_none=True)
    with store.transaction() as c:
        row = _row(c, user.company, rule_id)
        if row is None:
            raise HTTPException(404, "not found")  # another company's row is the same as a missing one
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
    await publish_company(app, user.company)
    return result


@router.post("/access-rules/approve")
async def approve_rules(body: Approve, request: Request, user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    ids = sorted(set(body.ids))
    with store.transaction() as c:
        if body.version != _version(c, user.company):
            raise HTTPException(409, "stale version")
        rows = [_row(c, user.company, rule_id) for rule_id in ids]
        if any(row is None for row in rows):
            return {"applied": False}  # all or nothing: a foreign or missing id applies none
        for row in rows:
            approved = Rule.model_validate_json(row[2]).model_copy(update={"approved": True})
            c.execute("UPDATE access_rows SET approved = ?, change = 'unchanged' WHERE id = ?",
                      (approved.model_dump_json(), row[0]))
        _bump(c, user.company)
        store.audit(user.company, user.username, "access_rule.approve", "access_rules", json.dumps(ids))
    await publish_company(app, user.company)
    return {"applied": True}


async def _claim(redis, key: str, company: str, field: str, value: str) -> bool:
    """Sets the claimed field only if nobody has claimed it. Never overwrites an existing owner or mapping."""
    pipe = redis.pipeline(transaction=True)  # the gateway never sees one field without the other
    pipe.hsetnx(key, "company", company).hsetnx(key, field, value)
    return bool((await pipe.execute())[1])


@router.post("/ownership/import")
async def import_ownership(body: OwnershipImport, request: Request, user: User = Depends(require_admin_step_up)):
    redis, store, company = request.app.state.redis, request.app.state.store, user.company
    members = {u["id"] for u in seed.USERS if u["company"] == company}
    others = [u for u in seed.USERS if u["company"] != company]
    other_ids, other_emails = {u["id"] for u in others}, {u["email"] for u in others}
    imported, rejected = 0, []
    # audit first, so no ownership row can exist without a record of who asked for it
    store.audit(company, user.username, "ownership.import", "ownership",
                f"objects={len(body.objects)} accounts={len(body.accounts)}")
    for obj in body.objects:
        if obj.owner not in members:
            rejected.append({"id": obj.id, "why": "owner is not a user of this company"})
        elif obj.type == "user" and obj.id in other_ids:
            rejected.append({"id": obj.id, "why": "record belongs to another company"})
        elif not await _claim(redis, keys.owner(obj.type, obj.id), company, "owner", obj.owner):
            rejected.append({"id": obj.id, "why": "already has an owner"})
        else:
            imported += 1
    for index, account in enumerate(body.accounts):
        if account.user_id not in members:
            rejected.append({"id": f"accounts[{index}]", "why": "user is not a user of this company"})
        elif account.email.strip().lower() in other_emails:
            rejected.append({"id": f"accounts[{index}]", "why": "email belongs to another company"})
        elif not await _claim(redis, keys.account(account.email), company, "user_id", account.user_id):
            rejected.append({"id": f"accounts[{index}]", "why": "email is already mapped"})
        else:
            imported += 1
    store.audit(company, user.username, "ownership.import.done", "ownership",
                f"imported={imported} rejected={len(rejected)}")
    return {"imported": imported, "rejected": rejected}
