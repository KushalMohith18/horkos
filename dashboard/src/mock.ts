// Offline data for `vite --mode mock`. Only loaded by api.ts when VITE_MOCK is "1";
// production builds do not include this module.
import type { AccessItem, Decision, EventDetail, EventItem, Mode, Summary, Timeline } from "./types";
import { ApiError } from "./api";

const now = Math.floor(Date.now() / 1000);
const decisions: Decision[] = ["allow", "allow", "allow", "flag", "would_block", "block", "revoke"];

const events: EventItem[] = Array.from({ length: 60 }, (_, i) => ({
  id: `evt-${i}`,
  ts: now - i * 45,
  user_id: `user-${(i % 7) + 1}`,
  role: i % 3 === 0 ? "admin" : "customer",
  operation: i % 2 ? "GET /orders/{order_id}" : "POST /checkout",
  decision: decisions[i % decisions.length],
  reasons: i % 4 === 0 ? [] : ["NOT_OWNER"],
  status: i % 5 === 0 ? 403 : 200,
  count: i % 9 === 0 ? 50 : 1,
  severity: (["low", "low", "low", "medium", "medium", "high", "high"] as const)[i % 7],
}));

function detail(id: string): EventDetail {
  const item = events.find((e) => e.id === id);
  if (!item) throw new ApiError(404, "Event not found.");
  return {
    id: item.id,
    kind: "decision",
    ts: item.ts,
    request_id: `req-${item.id}`,
    company: "demo",
    user_id: item.user_id,
    role: item.role,
    session_ref: "sess-ref-1",
    operation: item.operation,
    status: item.status,
    decision: item.decision,
    reasons: item.reasons,
    score: 0.72,
    mode: "alert",
    latency_ms: 4,
    snapshot: { recent_ops: [], expected_next: "POST /checkout", unusual_step: "GET /orders/{order_id}", owner_match: false },
    messages: ["Mock event for offline preview."],
    action: "Logged only.",
    call_chain: ["GET /cart", item.operation],
    session_revoked: false,
    claim: null,
  };
}

function summary(): Summary {
  const totals = { allow: 0, flag: 0, would_block: 0, block: 0, revoke: 0 };
  for (const e of events) totals[e.decision] += e.count;
  return { mode, learning: "not_trained", totals, open_incidents: 2 };
}

function timeline(): Timeline {
  const buckets = Array.from({ length: 6 }, (_, i) => ({
    ts: now - (5 - i) * 600,
    allow: 10 + i,
    flag: i % 2,
    would_block: 1,
    block: i % 3,
    revoke: 0,
  }));
  return { buckets };
}

let mode: Mode = "alert";
let version = 1;
const rules: AccessItem[] = ["GET /orders/{order_id}", "POST /checkout"].map((operation, i) => ({
  id: i + 1,
  operation,
  method: operation.split(" ")[0],
  path: operation.split(" ")[1],
  public: false,
  flow: i ? "checkout" : null,
  roles: ["customer"],
  sensitivity: "sensitive",
  object_refs: i ? [] : [{ type: "order", location: "path", name: "order_id" }],
  creates: i ? { type: "payment", response_field: "payment_id" } : null,
  prev_step: null,
  admin_any_object: false,
  rate_limit_per_min: 120,
  approved: false,
  change: "new",
}));

export async function mockApi<T>(method: string, path: string, body?: unknown): Promise<T> {
  const url = new URL(path, "http://mock.local");
  const route = url.pathname;
  if (method === "GET" && route === "/auth/me") return { username: "mock.admin", company: "demo", role: "admin", csrf_token: "mock" } as T;
  if (method === "POST" && route === "/auth/login") return { next: "verify" } as T;
  if (method === "POST" && route === "/auth/mfa/verify") return { username: "mock.admin", company: "demo", role: "admin", csrf_token: "mock" } as T;
  if (method === "POST" && route === "/auth/logout") return undefined as T;
  if (method === "GET" && route === "/summary") return summary() as T;
  if (method === "GET" && route === "/insights") {
    return { operations: [{ operation: "GET /orders/{order_id}", refused: 7 }], latency: { p95_ms: 6 }, false_positives: 0 } as T;
  }
  if (method === "GET" && route === "/guidance/reasons") return { items: [] } as T;
  if (method === "GET" && route === "/timeline") return timeline() as T;
  if (method === "GET" && route === "/events") {
    const decision = url.searchParams.get("decision");
    const items = decision === "refused" ? events.filter((e) => ["would_block", "block", "revoke"].includes(e.decision))
      : decision ? events.filter((e) => e.decision === decision) : events;
    return { items: items.slice(0, 50), next: null } as T;
  }
  if (method === "GET" && route.startsWith("/events/")) return detail(route.slice("/events/".length)) as T;
  const allApproved = rules.every((r) => r.approved);
  if (method === "GET" && route === "/settings") return { mode, all_approved: allApproved } as T;
  if (method === "PUT" && route === "/settings/mode") {
    const next = (body as { mode: Mode }).mode;
    if (next === "block" && !allApproved) throw new ApiError(409, "Unapproved rules.");
    mode = next;
    return { mode, all_approved: allApproved } as T;
  }
  if (method === "GET" && route === "/access-rules") return { version, items: rules.map((r) => ({ ...r })) } as T;
  if (method === "POST" && route === "/access-rules/approve") {
    for (const r of rules) if ((body as { ids: number[] }).ids.includes(r.id)) Object.assign(r, { approved: true, change: null });
    version += 1;
    return { applied: true } as T;
  }
  if (method === "PATCH" && route.startsWith("/access-rules/")) {
    const patch = body as Partial<AccessItem> & { version: number };
    const rule = rules.find((r) => route.endsWith(`/${r.id}`));
    if (!rule || patch.version !== version) throw new ApiError(409, "Stale version.");
    version += 1;
    Object.assign(rule, patch, { approved: false, change: "changed" });
    return { ...rule } as T;
  }
  if (method === "POST" && route === "/specs") return { added: [], changed: [], removed: [] } as T;
  if (route.startsWith("/learning")) {
    return { status: "not_trained", trained_at: null, data_hash: null, counts: {} } as T;
  }
  if (method === "GET" && route === "/blocks") {
    return {
      revoked_sessions: [{ session_ref: "sess-ref-1", user_id: "user-2", reason: "NOT_OWNER", since: now - 600, until: now + 3000 }],
      locked_users: [{ user_id: "user-5", reason: "BURST", since: now - 120, until: now + 900 }],
    } as T;
  }
  if (method === "GET" && route === "/audit") {
    return { items: [{ ts: now, actor: "mock.admin", action: "login", target: "demo", detail: "" }], next: null } as T;
  }
  if (method === "POST") return undefined as T;
  throw new ApiError(404, "Mock route not found.");
}
