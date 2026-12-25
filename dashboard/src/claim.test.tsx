// @vitest-environment jsdom
// Issue #65: the event drawer releases a stuck payment or coupon claim. GET /events/{id} returns
// claim: {id, kind, state} or null (contracts.md section 11); POST /claims/{id}/release takes {reason}.
// Proves the button appears only for a claimed claim, admin-only, reason required, and the request path and body.
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Drawer from "./pages/Drawer";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response | Promise<Response>;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const admin: Me = { username: "a", company: "demo", role: "admin" };
const viewer: Me = { username: "v", company: "demo", role: "viewer" };

const event = (claim: unknown) => ({
  id: "e1",
  kind: "decision",
  ts: 1798000000,
  request_id: "req-1",
  company: "demo",
  user_id: "user-2",
  role: "customer",
  session_ref: null,
  operation: "payment.capture",
  status: 502,
  decision: "would_block",
  reasons: ["PAYMENT_MISSING"],
  score: 0.9,
  mode: "block",
  latency_ms: 12,
  snapshot: { owner_match: null, grant_id: null, unusual_index: null, unusual_step: null, expected_next: null },
  messages: ["Payment attempt has no backend outcome."],
  action: "Blocked",
  call_chain: ["payment.capture"],
  session_revoked: false,
  claim,
});

const claimed = { id: 42, kind: "payment", state: "claimed" };

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render(me = admin) {
  await act(async () => root.render(<Drawer id="e1" me={me} onClose={() => {}} />));
  await settle();
}

const buttons = (label: string) => [...host.querySelectorAll<HTMLButtonElement>("button")].filter((b) => b.textContent === label);
const releaseButton = () => buttons("Release claim")[0];
const confirmButton = () =>
  [...host.querySelectorAll<HTMLButtonElement>("dialog.dialog button")].find((b) => b.textContent === "Confirm") as HTMLButtonElement;

function typeReason(text: string) {
  const textarea = host.querySelector("dialog.dialog textarea") as HTMLTextAreaElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  setter.call(textarea, text);
  textarea.dispatchEvent(new Event("input", { bubbles: true }));
}

beforeEach(() => {
  (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
  // jsdom has no modal dialogs.
  HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
    this.open = false;
  };
  calls.length = 0;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const path = url.replace("/admin/v1", "");
    const body = init.body ? JSON.parse(init.body as string) : undefined;
    calls.push({ method: init.method as string, path, body });
    return handler(init.method as string, path, body);
  });
  host = document.body.appendChild(document.createElement("div"));
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("a claimed payment claim shows Release claim for an admin, enabled", async () => {
  handler = () => json(event(claimed));
  await render();
  expect(releaseButton()).toBeDefined();
  expect(releaseButton().disabled).toBe(false);
});

test("a viewer sees the admin role message and Release claim is disabled", async () => {
  handler = () => json(event(claimed));
  await render(viewer);
  expect(host.textContent).toContain("Admin role required");
  expect(releaseButton()).toBeDefined();
  expect(releaseButton().disabled).toBe(true);
});

test("no claim, or a claim that is already released, shows no Release claim button", async () => {
  handler = () => json(event(null));
  await render();
  expect(buttons("Release claim").length).toBe(0);
  await act(async () => root.unmount());
  root = createRoot(host);
  handler = () => json(event({ id: 42, kind: "payment", state: "released" }));
  await render();
  expect(buttons("Release claim").length).toBe(0);
});

test("release needs a reason, then posts the trimmed reason to the claim's own release path", async () => {
  handler = (method) => (method === "POST" ? new Response(null, { status: 204 }) : json(event(claimed)));
  await render();
  await act(async () => releaseButton().click());
  await settle();
  expect(confirmButton().disabled).toBe(true);
  expect(calls.some((c) => c.method === "POST")).toBe(false);

  typeReason("  stuck payment, backend unknown  ");
  await settle();
  await act(async () => confirmButton().click());
  await settle();

  const post = calls.find((c) => c.method === "POST");
  expect(post?.path).toBe("/claims/42/release");
  expect(post?.body).toEqual({ reason: "stuck payment, backend unknown" });
  expect(host.textContent).toContain("Saved.");
});

test("a refused release shows the server message and does not say saved", async () => {
  handler = (method) => (method === "POST" ? json({ error: "already settled" }, 409) : json(event(claimed)));
  await render();
  await act(async () => releaseButton().click());
  await settle();
  typeReason("stuck payment");
  await settle();
  await act(async () => confirmButton().click());
  await settle();
  expect(host.textContent).toContain("Not saved: already settled");
  expect(host.textContent).not.toContain("Saved.");
});

test("no answer to release says the change may have gone through, and the event reloads", async () => {
  handler = (method) => {
    if (method === "POST") throw new TypeError("network down");
    return json(event(claimed));
  };
  await render();
  await act(async () => releaseButton().click());
  await settle();
  typeReason("stuck payment");
  await settle();
  const before = calls.filter((c) => c.method === "GET").length;
  await act(async () => confirmButton().click());
  await settle();
  expect(host.textContent).toContain("No answer from the server.");
  expect(calls.filter((c) => c.method === "GET").length).toBeGreaterThan(before);
});
