"""Event record written by the gateway to the Redis stream and stored by the admin writer.

Never add tokens, OTPs, passwords, email addresses or request/response bodies.
"""
import hashlib
import time
import uuid
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

Decision = Literal["allow", "flag", "would_block", "block", "revoke"]


class Snapshot(BaseModel):
    recent_ops: list[str] = []          # last 30 operations
    expected_next: Optional[str] = None
    unusual_step: Optional[str] = None
    unusual_index: Optional[int] = None  # position of unusual_step in recent_ops
    owner_match: Optional[bool] = None
    grant_id: Optional[str] = None       # grant that satisfied the ownership check
    claim_kind: Optional[str] = None     # coupon or payment claim this request took (claims table key)
    claim_reference: Optional[str] = None
    object_id: Optional[str] = None      # "type:id" of a refused object, only an ID the caller sent itself


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["decision", "outcome"] = "decision"   # "outcome" updates the decision with the same id
    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    ts: float = Field(default_factory=time.time)
    request_id: str
    company: Optional[str] = None       # None: unknown account, shown in no dashboard
    user_id: Optional[str] = None
    role: Optional[str] = None
    session_ref: Optional[str] = None   # session_ref(sid), never the raw sid
    operation: str                      # template, or "UNKNOWN"; never the raw path
    status: Optional[int] = None
    decision: Decision = "allow"
    reasons: list[str] = []
    score: Optional[float] = None
    mode: Literal["alert", "block"] = "alert"
    latency_ms: Optional[float] = None
    snapshot: Snapshot = Field(default_factory=Snapshot)


def session_ref(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()[:16]
