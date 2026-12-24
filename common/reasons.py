"""Reason codes shared by gateway, admin and dashboard. Add codes here only; never rename."""
from enum import Enum


class Reason(str, Enum):
    BAD_REQUEST = "BAD_REQUEST"
    UNKNOWN_ROUTE = "UNKNOWN_ROUTE"
    RULE_NOT_APPROVED = "RULE_NOT_APPROVED"
    TOKEN_MISSING = "TOKEN_MISSING"
    TOKEN_INVALID = "TOKEN_INVALID"
    SESSION_REVOKED = "SESSION_REVOKED"
    USER_LOCKED = "USER_LOCKED"
    RATE_LIMITED = "RATE_LIMITED"
    ROLE_DENIED = "ROLE_DENIED"
    FORBIDDEN_FIELD = "FORBIDDEN_FIELD"
    NOT_OWNER = "NOT_OWNER"
    OTHER_COMPANY = "OTHER_COMPANY"
    UNKNOWN_OWNER = "UNKNOWN_OWNER"
    RESPONSE_LEAK = "RESPONSE_LEAK"
    ID_ENUMERATION = "ID_ENUMERATION"
    OTP_LOCKED = "OTP_LOCKED"
    OTP_REQUEST_FLOOD = "OTP_REQUEST_FLOOD"
    COUPON_REUSED = "COUPON_REUSED"
    PAYMENT_MISSING = "PAYMENT_MISSING"
    PAYMENT_INVALID = "PAYMENT_INVALID"
    WEBHOOK_BAD_SIGNATURE = "WEBHOOK_BAD_SIGNATURE"
    WEBHOOK_REPLAY = "WEBHOOK_REPLAY"
    SEQUENCE_UNUSUAL = "SEQUENCE_UNUSUAL"
    SEQUENCE_LOOP = "SEQUENCE_LOOP"
    CHECK_FAILED = "CHECK_FAILED"
    DEVICE_CHANGED = "DEVICE_CHANGED"


MESSAGES = {
    Reason.BAD_REQUEST: "The request was malformed or ambiguous.",
    Reason.UNKNOWN_ROUTE: "This route is not in the API specification.",
    Reason.RULE_NOT_APPROVED: "This operation is not approved for your company yet.",
    Reason.TOKEN_MISSING: "No login token was sent.",
    Reason.TOKEN_INVALID: "The login token is forged, expired or not valid for this API.",
    Reason.SESSION_REVOKED: "This session was revoked.",
    Reason.USER_LOCKED: "This user is temporarily locked.",
    Reason.RATE_LIMITED: "Too many requests.",
    Reason.ROLE_DENIED: "This role may not call this operation.",
    Reason.FORBIDDEN_FIELD: "The request tried to set a protected field such as role or owner.",
    Reason.NOT_OWNER: "The object belongs to another user.",
    Reason.OTHER_COMPANY: "The object is owned by another company.",
    Reason.UNKNOWN_OWNER: "The owner of this object is not known.",
    Reason.RESPONSE_LEAK: "The response contained another user's object and was withheld.",
    Reason.ID_ENUMERATION: "Many object IDs were guessed.",
    Reason.OTP_LOCKED: "Too many attempts.",
    Reason.OTP_REQUEST_FLOOD: "Too many code requests.",
    Reason.COUPON_REUSED: "This coupon was already used.",
    Reason.PAYMENT_MISSING: "No verified payment exists for this order.",
    Reason.PAYMENT_INVALID: "The payment does not match the order or was already used.",
    Reason.WEBHOOK_BAD_SIGNATURE: "The payment notification signature is wrong.",
    Reason.WEBHOOK_REPLAY: "The payment notification was already delivered.",
    Reason.SEQUENCE_UNUSUAL: "The order of calls is unusual for this role.",
    Reason.SEQUENCE_LOOP: "One operation was repeated far more than normal.",
    Reason.CHECK_FAILED: "A safety check could not run, so the request was refused.",
    Reason.DEVICE_CHANGED: "The device or network differs from the last one seen for this user.",
}
