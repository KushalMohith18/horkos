"""Redis key layout. Every service builds keys through this module (see docs/contracts.md).

`company` must come from a verified token or a server-side record, never from client input.
Client-supplied parts are validated or hashed so they cannot reshape a key.
"""
import hashlib
import re

API = "demo"
_SAFE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

EVENTS = "h:events"  # stream, field "e" = event JSON


def safe(part: str) -> str:
    if not isinstance(part, str) or not _SAFE.match(part):
        raise ValueError("unsafe key part")
    return part


def digest(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode()).hexdigest()[:32]


# API-wide (gateway use only)
def routes() -> str: return f"h:api:{API}:routes"                      # JSON list of Rule, from the spec
def routes_version() -> str: return f"h:api:{API}:routes_version"
def owner(type_: str, id_: str) -> str: return f"h:api:{API}:own:{safe(type_)}:{safe(id_)}"  # hash company, owner
def account_by_digest(d: str) -> str: return f"h:api:{API}:acct:{safe(d)}"
def account(email: str) -> str: return account_by_digest(digest(email))     # hash company, user_id
def user(user_id: str) -> str: return f"h:api:{API}:user:{safe(user_id)}"  # hash company: the user seen with a verified token
def challenge(challenge_id: str) -> str: return f"h:api:{API}:chal:{safe(challenge_id)}"  # account digest
def payment_company(payment_id: str) -> str: return f"h:api:{API}:pay_company:{safe(payment_id)}"
def otp(kind: str, value: str) -> str: return f"h:api:{API}:otp:{safe(kind)}:{digest(value)}"  # kind: account|challenge|ip|resend|login


# Admin service only
def admin_session(token_hash: str) -> str: return f"h:admin:sess:{safe(token_hash)}"
def admin_login(kind: str, value: str) -> str: return f"h:admin:login:{safe(kind)}:{digest(value)}"  # attempt counters
def admin_pending(token_hash: str) -> str: return f"h:admin:pending:{safe(token_hash)}"  # sign-in before MFA, 5 min


# Per company
def settings(company: str) -> str: return f"h:{safe(company)}:settings"            # hash mode, config_version
def rules(company: str) -> str: return f"h:{safe(company)}:rules"                  # JSON list of Rule
def model(company: str) -> str: return f"h:{safe(company)}:model"                  # JSON
# Automatic revocation and lock lifetimes, seconds. The admin rebuilds both after Redis loss.
REVOKE_TTL, LOCK_TTL, LOCK_AFTER, REVOCATION_COUNT_TTL = 1800, 900, 2, 3600


def revoked(company: str, sid_or_jti: str) -> str: return f"h:{safe(company)}:rev:{safe(sid_or_jti)}"
def lock(company: str, user: str) -> str: return f"h:{safe(company)}:lock:{safe(user)}"
def rate(company: str, user: str, op: str) -> str: return f"h:{safe(company)}:rl:{safe(user)}:{digest(op)}"
def risk(company: str, user: str) -> str: return f"h:{safe(company)}:risk:{safe(user)}"
def revocations(company: str, user: str) -> str: return f"h:{safe(company)}:revocations:{safe(user)}"  # count, 1 h
def seq(company: str, user: str, sid: str) -> str: return f"h:{safe(company)}:seq:{safe(user)}:{safe(sid)}"
def history(company: str, user: str) -> str: return f"h:{safe(company)}:hist:{safe(user)}"
def object_miss(company: str, user: str) -> str: return f"h:{safe(company)}:objmiss:{safe(user)}"
def payment(company: str, payment_id: str) -> str: return f"h:{safe(company)}:pay:{safe(payment_id)}"  # hash order_id, amount, user, state
def coupon(company: str, code: str, user: str) -> str: return f"h:{safe(company)}:coupon:{digest(code)}:{safe(user)}"
def signals(company: str, user: str) -> str: return f"h:{safe(company)}:sig:{safe(user)}"  # hashed device and network, TTL = retention
def grant(company: str, type_: str, id_: str, user: str) -> str:  # hash company, user, level, expires_at, grant_id; absent = no grant
    return f"h:{safe(company)}:grant:{safe(type_)}:{safe(id_)}:{safe(user)}"


def shadow(key: str) -> str:
    """Alert-mode twin of a per-company key: h:{company}:shadow:..."""
    _, company, rest = key.split(":", 2)
    return f"h:{company}:shadow:{rest}"
