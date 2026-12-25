"""Static suggestions for each denial reason, and rule templates. Data only: nothing here decides an access.

A template is applied as an ordinary edit of one access row (routes_guidance), so it lands as an unapproved draft.
"""
from common.reasons import Reason

SUGGESTIONS: dict[Reason, str] = {
    Reason.BAD_REQUEST: "Compare the request with the API specification: check parameters, types and body shape.",
    Reason.UNKNOWN_ROUTE: "Add the route to the API specification, or stop calling it.",
    Reason.RULE_NOT_APPROVED: "Review the operation in Access rules and approve it for your company.",
    Reason.TOKEN_MISSING: "Send the login token in the Authorization header.",
    Reason.TOKEN_INVALID: "Sign in again. Check that the client uses the token issued for this API.",
    Reason.SESSION_REVOKED: "The session was ended. Ask the user to sign in again if this is unexpected.",
    Reason.USER_LOCKED: "Wait for the lock to expire, or unblock the user if the lock is not expected.",
    Reason.RATE_LIMITED: "Slow the client down, or raise the rate limit for this operation if the traffic is expected.",
    Reason.ROLE_DENIED: "Check the roles allowed for this operation in Access rules.",
    Reason.FORBIDDEN_FIELD: "Remove protected fields such as role or owner from the request body.",
    Reason.NOT_OWNER: "Confirm the caller should reach this object. Fix the owner record if it is wrong.",
    Reason.OTHER_COMPANY: "Keep requests within the caller's company. Check the company of the token.",
    Reason.UNKNOWN_OWNER: "Import the owner of this object under Ownership, or mark the ID as unowned.",
    Reason.RESPONSE_LEAK: "The API returned another user's object. Fix the API response before allowing this operation.",
    Reason.ID_ENUMERATION: "Review the client for guessing IDs. Consider a rate limit on this operation.",
    Reason.OTP_LOCKED: "Wait before retrying the code. Check whether the account is under attack.",
    Reason.OTP_REQUEST_FLOOD: "Limit how often codes are requested. Check for automated requests.",
    Reason.COUPON_REUSED: "Check the coupon rules. A coupon may be used once per user.",
    Reason.PAYMENT_MISSING: "Complete the payment before confirming the order.",
    Reason.PAYMENT_INVALID: "Check that the payment matches the order amount and has not been used.",
    Reason.WEBHOOK_BAD_SIGNATURE: "Check the payment provider's webhook secret and signing setup.",
    Reason.WEBHOOK_REPLAY: "Check whether the provider resends notifications. Each notification should be processed once.",
    Reason.SEQUENCE_UNUSUAL: "Review the expected order of calls for this role. Confirm the flow in the client.",
    Reason.SEQUENCE_LOOP: "Check the client for a retry loop on this operation.",
    Reason.CHECK_FAILED: "Check the gateway logs and the health of its dependencies.",
    Reason.DEVICE_CHANGED: "Confirm the user's new device or network. Ask the user to verify their identity if unexpected.",
}

# Every reason code needs a suggestion. A new code without one stops the admin service at import, not in production.
assert set(SUGGESTIONS) == set(Reason), "every reason code needs a suggestion"

# edits are the company fields of an access row (see RuleEdit in routes_rules). Each only tightens the row.
# lower-rate-limit and customers-only are computed from the row's current draft in routes_guidance, so their edits are empty here.
TEMPLATES: list[dict] = [
    {"id": "no-admin-any-object", "title": "Admins may not reach other users' objects",
     "description": "Turns off admin access to any object of the company for this operation.",
     "edits": {"admin_any_object": False}},
    {"id": "lower-rate-limit", "title": "Limit to 60 calls per minute",
     "description": "Lowers calls per minute for this operation to 60. Refused when the row is already at or below 60.",
     "edits": {}},
    {"id": "customers-only", "title": "Customers only",
     "description": "Removes admin from this operation and keeps customer. Refused when customer is not set, and for admin paths.",
     "edits": {}},
]


def template(template_id: str) -> dict | None:
    return next((t for t in TEMPLATES if t["id"] == template_id), None)
