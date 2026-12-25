// Response shapes of docs/contracts.md section 11 (admin API) and section 10 (access table row).

export type Role = "admin" | "viewer" | "api_owner"; // dashboard user; API roles are plain strings
export type Mode = "alert" | "block";
export type Decision = "allow" | "flag" | "would_block" | "block" | "revoke";
export type LearningStatus = "not_trained" | "training" | "ready";

export interface Me {
  username: string;
  company: string;
  role: Role;
}

export type NextStep = "password" | "enroll" | "verify";

export interface LoginResponse extends Me {
  csrf_token: string;
}

export interface LearningInfo {
  status: LearningStatus;
  trained_at: number | null;
  data_hash: string | null;
  counts: Record<string, number>;
}

export interface Summary {
  mode: Mode | null;
  learning: LearningStatus;
  totals: Record<Decision, number>;
  open_incidents: number;
}

export interface TimelineBucket {
  ts: number;
  allow: number;
  flag: number;
  would_block: number;
  block: number;
  revoke: number;
}

export interface Timeline {
  buckets: TimelineBucket[];
}

export type Severity = "high" | "medium" | "low";

export interface EventItem {
  id: string;
  ts: number;
  user_id: string | null;
  role: string | null;
  operation: string;
  decision: Decision;
  reasons: string[];
  status: number | null;
  count: number;
  messages?: string[];
  object_id?: string | null;
  severity?: Severity;
}

export interface EventList {
  items: EventItem[];
  next: string | null;
}

export interface EventSnapshot {
  recent_ops: string[];
  expected_next: string | null;
  unusual_step: string | null;
  unusual_index?: number | null;
  owner_match: boolean | null;
  grant_id?: string | null;
}

export interface EventDetail {
  id: string;
  kind: "decision" | "outcome";
  ts: number;
  request_id: string;
  company: string | null;
  user_id: string | null;
  role: string | null;
  session_ref: string | null;
  operation: string;
  status: number | null;
  decision: Decision;
  reasons: string[];
  score: number | null;
  mode: Mode;
  latency_ms: number | null;
  snapshot: EventSnapshot;
  messages: string[];
  object_id?: string | null;
  action: string;
  call_chain: string[];
  session_revoked: boolean;
  claim: { id: number; kind: string; state: string } | null;
  severity?: Severity;
}

// GET /insights: null means not measured.
export interface Insights {
  operations: { operation: string; refused: number }[];
  latency: { p95_ms: number | null };
  false_positives: number | null;
}

export interface AuditEntry {
  ts: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
}

export interface AuditList {
  items: AuditEntry[];
  next: number | null;
}

export interface Settings {
  mode: Mode | null;
  all_approved: boolean;
}

export type Sensitivity = "public_read" | "normal" | "sensitive";

export interface ObjectRef {
  type: string;
  location: "path" | "query" | "body" | "response";
  name: string;
}

export interface AccessRow {
  operation: string;
  method: string;
  path: string;
  public: boolean;
  flow: string | null;
  roles: string[];
  sensitivity: Sensitivity;
  object_refs: ObjectRef[];
  creates: { type: string; response_field: string } | null;
  prev_step: string | null;
  admin_any_object: boolean;
  rate_limit_per_min: number;
  approved: boolean;
}

export interface AccessItem extends AccessRow {
  id: number;
  change: "new" | "changed" | "removed" | null;
}

export interface AccessList {
  version: number;
  items: AccessItem[];
}

export interface SpecResult {
  added: string[];
  changed: string[];
  removed: string[];
}

// Reason codes from design.md section 4 (sentences come from the server; this is only the label and the next step).
export const REASON_INFO: Record<string, { label: string; check: string }> = {
  BAD_REQUEST: { label: "Bad request", check: "Check the calling client; repeats may be probing." },
  UNKNOWN_ROUTE: { label: "Unknown route", check: "Upload the current specification, or treat as probing." },
  RULE_NOT_APPROVED: { label: "Not approved", check: "Review and approve the operation in the access table." },
  TOKEN_MISSING: { label: "No token", check: "Confirm the client sends its token." },
  TOKEN_INVALID: { label: "Invalid token", check: "Repeats may mean forging or token reuse." },
  SESSION_REVOKED: { label: "Revoked session", check: "See the earlier revoke in Audit." },
  USER_LOCKED: { label: "User locked", check: "Review the user's events before unblocking." },
  RATE_LIMITED: { label: "Rate limit", check: "Check for automation by this user." },
  ROLE_DENIED: { label: "Role denied", check: "Review for privilege escalation." },
  FORBIDDEN_FIELD: { label: "Protected field", check: "Review for privilege escalation." },
  NOT_OWNER: { label: "Not owner", check: "Possible BOLA/IDOR; review the call chain." },
  OTHER_COMPANY: { label: "Other company", check: "Cross-company attempt; consider revoking the session." },
  UNKNOWN_OWNER: { label: "Unknown owner", check: "Check whether an ownership import is needed." },
  RESPONSE_LEAK: { label: "Response withheld", check: "The backend returned foreign data; fix that operation." },
  ID_ENUMERATION: { label: "ID guessing", check: "Review the user and keep the session revoked." },
  OTP_LOCKED: { label: "Login or code attempts", check: "Possible brute force on this account." },
  OTP_REQUEST_FLOOD: { label: "Code flood", check: "Check for automated code requests." },
  COUPON_REUSED: { label: "Coupon reuse", check: "Parallel attempts suggest scripting." },
  PAYMENT_MISSING: { label: "No payment", check: "Possible checkout skip." },
  PAYMENT_INVALID: { label: "Payment mismatch", check: "Compare order and payment records." },
  WEBHOOK_BAD_SIGNATURE: { label: "Bad webhook signature", check: "Check the sender and the webhook secret setup." },
  WEBHOOK_REPLAY: { label: "Webhook replay", check: "Check for provider retries or replay." },
  SEQUENCE_UNUSUAL: { label: "Unusual sequence", check: "Compare the call chain with the expected step." },
  SEQUENCE_LOOP: { label: "Repeated calls", check: "Check for a script or a retry loop." },
  CHECK_FAILED: { label: "Check failed", check: "System fault: check gateway and Redis health." },
  DEVICE_CHANGED: { label: "Device changed", check: "Confirm the new device or network with the user." },
};

export type IconName =
  | "check" | "check-circle" | "flag" | "eye" | "ban" | "broken-link" | "warning" | "plus" | "tilde" | "minus" | "bang"
  | "empty" | "half" | "filled" | "help";

// The check that produced each reason code.
export const REFUSED_BY: Record<string, string> = Object.fromEntries(
  Object.entries({
    "Request hygiene": "BAD_REQUEST",
    "Route and approval": "UNKNOWN_ROUTE RULE_NOT_APPROVED",
    "Login token": "TOKEN_MISSING TOKEN_INVALID",
    Revocation: "SESSION_REVOKED USER_LOCKED",
    "Rate and risk": "RATE_LIMITED",
    Role: "ROLE_DENIED FORBIDDEN_FIELD",
    Ownership: "NOT_OWNER OTHER_COMPANY UNKNOWN_OWNER RESPONSE_LEAK ID_ENUMERATION",
    "Sign-in code limits": "OTP_LOCKED OTP_REQUEST_FLOOD",
    Payment: "PAYMENT_MISSING PAYMENT_INVALID WEBHOOK_BAD_SIGNATURE WEBHOOK_REPLAY",
    Coupon: "COUPON_REUSED",
    "Call sequence": "SEQUENCE_UNUSUAL SEQUENCE_LOOP",
    "Device signal (advisory)": "DEVICE_CHANGED",
    "A check that failed to run": "CHECK_FAILED",
  }).flatMap(([check, codes]) => codes.split(" ").map((code) => [code, check])),
);

export const STATUS_MEANING: Record<number, string> = {
  400: "bad request",
  401: "not signed in",
  403: "refused",
  429: "too many requests",
  503: "check could not run",
};

// Label, icon (aria-hidden, always shown with the word) and CSS class for each decision (design.md section 3).
export const DECISION_INFO: Record<Decision, { label: string; icon: IconName; cls: string }> = {
  allow: { label: "Allowed", icon: "check-circle", cls: "d-allow" },
  flag: { label: "Flagged", icon: "flag", cls: "d-flag" },
  would_block: { label: "Would block", icon: "eye", cls: "d-would" },
  block: { label: "Blocked", icon: "ban", cls: "d-block" },
  revoke: { label: "Session revoked", icon: "broken-link", cls: "d-revoke" },
};

export function formatTime(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toLocaleString();
}

export function isoTime(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString();
}
