"""Dashboard accounts, /admin/v1/accounts. Only the API owner, with a fresh second factor (D13). Contract: docs/contracts.md section 11.

Accounts created or changed here are stored in the database; secret-file accounts are copied there on their first change.
Every change is audited in the affected company's log (the API owner's own log when the account has no company).
Changing a role, disabling or resetting an account ends its sessions at once.
"""
import secrets
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from admin import accounts
from admin.auth import User, new_hash, require_owner_step_up
from common import seed

router = APIRouter()
ROLES = Literal["admin", "viewer", "api_owner"]
USERNAME = r"^[A-Za-z0-9_.-]{1,64}$"
COMPANY = r"^[A-Za-z0-9_-]{1,64}$"


class NewAccount(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=USERNAME)
    company: Optional[str] = Field(default=None, pattern=COMPANY)
    role: ROLES

    @model_validator(mode="after")
    def company_for_role(self):
        if (self.role == "api_owner") != (self.company is None):  # the API owner has no company; every other role has one
            raise ValueError("invalid company for role")
        return self


class RoleChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: ROLES


def _target(request: Request, username: str) -> Optional[dict]:
    """The account as stored (disabled ones too), from the database or else the secret file. None if it does not exist."""
    row = accounts.read(request.app.state.store, request.app.state.users, username)
    if row["role"] is not None:
        return {"company": row["company"], "role": row["role"], "disabled": row["disabled"]}
    seed = request.app.state.users.get(username)
    return {"company": seed["company"], "role": seed["role"], "disabled": 0} if seed else None


def _claim(request: Request, username: str, target: dict) -> None:
    """Copies a secret-file account into the database before a change, so the change is stored there. Call in the transaction."""
    if accounts.get(request.app.state.store, username)["role"] is None:
        accounts.materialize(request.app.state.store, username, target["company"], target["role"])


def _audit(request: Request, company: Optional[str], actor: str, action: str, username: str, detail: str) -> None:
    request.app.state.store.audit(company, actor, action, f"user:{username}", detail)


@router.get("/accounts")
async def list_accounts(request: Request, user: User = Depends(require_owner_step_up)):
    items = {name: {"username": name, "company": e["company"], "role": e["role"], "disabled": False}
             for name, e in request.app.state.users.items()}
    with request.app.state.store.account_transaction(None) as c:  # the API owner login sees every company's accounts
        rows = c.execute("SELECT username, company, role, disabled FROM accounts WHERE role IS NOT NULL").fetchall()
    for name, company, role, disabled in rows:
        items[name] = {"username": name, "company": company, "role": role, "disabled": bool(disabled)}
    return {"items": [items[name] for name in sorted(items)]}


@router.post("/accounts", status_code=201)
async def create_account(body: NewAccount, request: Request, user: User = Depends(require_owner_step_up)):
    if body.company is not None and body.company not in seed.COMPANIES:
        raise HTTPException(422, "unknown company")
    if _target(request, body.username) is not None:
        raise HTTPException(409, "username is taken")
    setup_code = secrets.token_urlsafe(12)
    password_hash = await new_hash(setup_code)  # the setup code is the first password; it must be changed at once
    with request.app.state.store.account_transaction(body.company):
        if not accounts.create(request.app.state.store, body.username, body.company, body.role, password_hash,
                               accounts.hash_code(setup_code)):
            raise HTTPException(409, "username is taken")
        _audit(request, body.company, user.username, "account.created", body.username, f"role={body.role}")
    return {"username": body.username, "company": body.company, "role": body.role, "setup_code": setup_code}


@router.patch("/accounts/{username}")
async def change_role(username: str, body: RoleChange, request: Request, user: User = Depends(require_owner_step_up)):
    if username == user.username:
        raise HTTPException(403, "nobody changes their own role")
    target = _target(request, username)
    if target is None:
        raise HTTPException(404, "no such account")
    company = None if body.role == "api_owner" else target["company"]
    if company is None and body.role != "api_owner":
        raise HTTPException(422, "this account has no company for its role")
    # A promotion leaves no company, so the write and its audit entry go on the API owner login (a company login
    # cannot write a row without a company). The entry is in the API owner's log and names the company it left.
    with request.app.state.store.account_transaction(company):
        _claim(request, username, target)
        accounts.set_role(request.app.state.store, username, company, body.role)
        _audit(request, company, user.username, "account.role_changed", username,
               f"role={target['role']}->{body.role}, was company={target['company']}")
    return {"username": username, "company": company, "role": body.role}


@router.post("/accounts/{username}/disable", status_code=204)
async def disable_account(username: str, request: Request, user: User = Depends(require_owner_step_up)):
    if username == user.username:
        raise HTTPException(403, "nobody disables their own account")
    target = _target(request, username)
    if target is None:
        raise HTTPException(404, "no such account")
    with request.app.state.store.account_transaction(target["company"]):
        _claim(request, username, target)
        accounts.disable(request.app.state.store, username)
        _audit(request, target["company"], user.username, "account.disabled", username, "")
    return Response(status_code=204)


@router.post("/accounts/{username}/reset")
async def reset_account(username: str, request: Request, user: User = Depends(require_owner_step_up)):
    target = _target(request, username)
    if target is None:
        raise HTTPException(404, "no such account")
    setup_code = secrets.token_urlsafe(12)  # shown once, to the API owner; it is also the temporary password
    password_hash = await new_hash(setup_code)  # the old password stops working at once
    with request.app.state.store.account_transaction(target["company"]):
        _claim(request, username, target)
        accounts.reset(request.app.state.store, username, password_hash, accounts.hash_code(setup_code))
        _audit(request, target["company"], user.username, "account.reset", username, "")
    return {"username": username, "setup_code": setup_code}
