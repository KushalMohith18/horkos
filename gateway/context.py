"""Types every check uses. See gateway/checks/__init__.py for the check interface."""
from dataclasses import dataclass, field
from typing import Any, Literal, Optional

from pydantic import BaseModel

from common.events import Snapshot
from common.reasons import Reason
from common.rules import Rule


class Claims(BaseModel):
    """Only source of identity. Filled from a verified JWT."""
    sub: str
    company: str
    role: str
    sid: str
    jti: str
    exp: int


@dataclass
class Result:
    action: Literal["allow", "flag", "block"] = "allow"
    reasons: list[Reason] = field(default_factory=list)
    status: int = 403                 # used when action == "block": 401, 403, 429 or 503
    always: bool = False              # True: enforced in alert mode too
    severity: Literal["low", "high"] = "low"

    @staticmethod
    def ok() -> "Result":
        return Result()

    @staticmethod
    def flag(reason: Reason) -> "Result":
        return Result("flag", [reason])

    @staticmethod
    def block(reason: Reason, status: int = 403, always: bool = False, severity: str = "low") -> "Result":
        return Result("block", [reason], status, always, severity)


@dataclass
class Upstream:
    """What happened to the forwarded request; passed to check.after()."""
    outcome: Literal["not_forwarded", "response", "unknown"]   # unknown: timeout or connection error
    status: Optional[int] = None
    json: Any = None


@dataclass
class Ctx:
    request_id: str
    method: str
    path: str                          # raw path, already passed hygiene
    query: dict[str, str]
    headers: dict[str, str]            # lower-case names
    body: bytes
    json: Any                          # parsed JSON body or None
    client_ip: str                     # socket peer; forwarded headers are ignored
    redis: Any                         # redis.asyncio client, decode_responses=True
    rule: Optional[Rule] = None        # None: unknown route
    path_params: dict[str, str] = field(default_factory=dict)
    claims: Optional[Claims] = None
    company: Optional[str] = None      # from claims, or a server-side record for public operations
    mode: Literal["alert", "block"] = "block"
    score: Optional[float] = None
    snapshot: Snapshot = field(default_factory=Snapshot)
    grant: Optional[str] = None        # signed statement of the live grant on the requested record; forwarded to the API
    state: dict[str, Any] = field(default_factory=dict)   # private per-check data, key = module name
    decision: str = "allow"
    reasons: list[Reason] = field(default_factory=list)
    severity: str = "low"
