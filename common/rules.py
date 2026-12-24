"""One row of the access table (see docs/contracts.md)."""
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict

Flow = Literal["login", "otp", "otp_resend", "coupon", "checkout", "payment_webhook", "confirm"]


class ObjectRef(BaseModel):
    type: str                                              # order, user, invoice, account, payment ...
    location: Literal["path", "query", "body", "response"]
    name: str                                              # parameter or JSON field; response: "items[].id"


class Creates(BaseModel):
    type: str
    response_field: str = "id"


# What a company may set on its own row (PATCH /access-rules). Every other field comes from the route table.
COMPANY_FIELDS = ("roles", "admin_any_object", "rate_limit_per_min")


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: str                                         # "GET /orders/{order_id}"
    method: str
    path: str
    public: bool = False                                   # fixed by the specification, not editable
    flow: Optional[Flow] = None
    roles: list[str] = []
    sensitivity: Literal["public_read", "normal", "sensitive"] = "sensitive"
    object_refs: list[ObjectRef] = []
    creates: Optional[Creates] = None
    prev_step: Optional[str] = None
    admin_any_object: bool = False                         # admin may touch a customer's object, same company
    rate_limit_per_min: int = 120
    approved: bool = False
