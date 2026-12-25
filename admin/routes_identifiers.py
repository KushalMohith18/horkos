"""Record types for ID names in the specification, /admin/v1 (docs/contracts.md section 11, BRD FR-01, FR-02, D25).

A mapping is the company's own: it adds ownership checks to that company's rows, which take effect on approval. The
shared route table is never changed here. Built-in names (order_id ...) cannot change. Only the API owner maps or marks
unowned, naming the company, with a fresh second factor; every change is audited in that company's log.
"""
import json
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from admin import drafting
from admin.auth import User, require_owner_step_up, require_step_up, require_user
from admin.routes_rules import _bump, _prior_spec, id_names, publish, redraft
from common import seed

router = APIRouter()
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")  # any path parameter the gateway can match
TYPE_RE = r"^[a-z][a-z0-9_]{0,30}$"
COMPANY_RE = r"^[A-Za-z0-9_-]{1,64}$"


class NameIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    company: str = Field(pattern=COMPANY_RE)  # the API owner names the company; the route is API-owner only
    type: Optional[str] = Field(default=None, pattern=TYPE_RE)
    unowned: bool = False


@router.get("/identifiers")
async def list_identifiers(request: Request, company: Optional[str] = Query(default=None, pattern=COMPANY_RE),
                           user: User = Depends(require_user)):
    if user.role == "api_owner":  # no company of its own: reads the named company, with a fresh code, audited there
        if company is None or company not in seed.COMPANIES:
            raise HTTPException(422, "name a known company")
        await require_step_up(request, user)
        request.app.state.store.audit(company, user.username, "identifier.read", "identifiers", "")
    else:
        company = user.company  # a company user reads only its own rows; any company named in the query is ignored
    with request.app.state.store.transaction(company) as c:
        names = id_names(c, company)
        spec = _prior_spec(c, company)
        if user.role == "api_owner":  # publish refuses unmapped path IDs of the draft, so list those too
            row = c.execute("SELECT draft_spec FROM route_table WHERE id = 1").fetchone()
            spec = json.loads(row[0]) if row and row[0] else spec
    return {**drafting.unresolved(spec or {"paths": {}}, names),
            "names": [{"name": name, "type": type_} for name, type_ in sorted(names.items())]}


@router.put("/identifiers/{name}")
async def map_identifier(name: str, body: NameIn, request: Request, user: User = Depends(require_owner_step_up)):
    app, store = request.app, request.app.state.store
    if not NAME_RE.fullmatch(name) or (name.endswith("_id") and name[:-3] in drafting.OBJECT_TYPES):
        raise HTTPException(422, "name must be a parameter or field name that is not a built-in record ID")
    if (body.type is not None) == body.unowned:  # exactly one of a type or unowned
        raise HTTPException(422, "give a record type or unowned, not both or neither")
    if body.company not in seed.COMPANIES:
        raise HTTPException(422, "unknown company")
    company = body.company  # the company's rows, log and publish; the API owner has none of its own
    async with app.state.rules_lock:
        with store.transaction(company) as c:
            c.execute("INSERT INTO id_names (company, name, type) VALUES (%s, %s, %s) "
                      "ON CONFLICT (company, name) DO UPDATE SET type = excluded.type", (company, name, body.type))
            redraft(c, company)
            _bump(c, company)
            store.audit(company, user.username, "identifier.map", f"id:{name}",
                        f"type={body.type}" if body.type else "unowned")
        await publish(app, company, user.username, "identifier.map", f"id:{name}")
    return {"name": name, "type": body.type}
