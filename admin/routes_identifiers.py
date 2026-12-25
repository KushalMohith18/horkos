"""Record types for ID names in the specification, /admin/v1 (docs/contracts.md section 11, BRD FR-01, FR-02, D25).

A mapping is the company's own: it adds ownership checks to that company's rows, which take effect on approval. The
shared route table is never changed here. Built-in names (order_id ...) cannot change. Company admins may map or mark
unowned until the API owner role exists; every change is audited.
"""
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from admin import drafting
from admin.auth import User, require_company_user
from admin.routes_rules import _bump, _prior_spec, id_names, publish, redraft, require_admin_step_up

router = APIRouter()
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")  # any path parameter the gateway can match
TYPE_RE = r"^[a-z][a-z0-9_]{0,30}$"


class NameIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Optional[str] = Field(default=None, pattern=TYPE_RE)
    unowned: bool = False


@router.get("/identifiers")
async def list_identifiers(request: Request, user: User = Depends(require_company_user)):
    with request.app.state.store.transaction(user.company) as c:
        names = id_names(c, user.company)
        spec = _prior_spec(c, user.company)
    return {**drafting.unresolved(spec or {"paths": {}}, names),
            "names": [{"name": name, "type": type_} for name, type_ in sorted(names.items())]}


@router.put("/identifiers/{name}")
async def map_identifier(name: str, body: NameIn, request: Request, user: User = Depends(require_admin_step_up)):
    app, store = request.app, request.app.state.store
    if not NAME_RE.fullmatch(name) or (name.endswith("_id") and name[:-3] in drafting.OBJECT_TYPES):
        raise HTTPException(422, "name must be a parameter or field name that is not a built-in record ID")
    if (body.type is not None) == body.unowned:  # exactly one of a type or unowned
        raise HTTPException(422, "give a record type or unowned, not both or neither")
    async with app.state.rules_lock:
        with store.transaction(user.company) as c:
            c.execute("INSERT INTO id_names (company, name, type) VALUES (%s, %s, %s) "
                      "ON CONFLICT (company, name) DO UPDATE SET type = excluded.type", (user.company, name, body.type))
            redraft(c, user.company)
            _bump(c, user.company)
            store.audit(user.company, user.username, "identifier.map", f"id:{name}",
                        f"type={body.type}" if body.type else "unowned")
        await publish(app, user.company, user.username, "identifier.map", f"id:{name}")
    return {"name": name, "type": body.type}
