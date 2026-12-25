// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import AccessTable from "./pages/AccessTable";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const admin: Me = { username: "a", company: "demo", role: "admin" };

// One API-owner-defined operation as the company admin sees it (docs/contracts.md section 10).
const rule = (extra = {}) => ({
  id: 1,
  operation: "GET /orders/{order_id}",
  public: false,
  flow: "checkout",
  roles: ["customer"],
  sensitivity: "normal",
  object_refs: ["order"],
  creates: null,
  prev_step: null,
  admin_any_object: false,
  rate_limit_per_min: 60,
  approved: true,
  change: null,
  ...extra,
});

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render() {
  await act(async () => root.render(<AccessTable me={admin} />));
  await settle();
}

beforeEach(() => {
  (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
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

test("company admin edits roles, admin access and limit only; API-owner fields are read-only text", async () => {
  handler = (_method, path) => (path === "/identifiers" ? json({ path_ids: [], fields: [], names: [] }) : json({ version: 1, items: [rule()] }));
  await render();
  await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label^="Edit GET /orders/{order_id}"]')!.click());
  await settle();
  // The operation's fields are shown as plain text, so the admin cannot change them.
  expect(host.textContent).toContain("checkout");
  const labels = [...host.querySelectorAll("label")].map((l) => l.textContent ?? "");
  for (const forbidden of ["Public", "Flow", "Sensitivity", "Object", "Creates", "Previous step"]) {
    expect(labels.some((l) => l.startsWith(forbidden))).toBe(false);
  }
  expect(labels.some((l) => l.startsWith("Limit per min"))).toBe(true);
});

const approveButton = () => [...host.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Approve")) as HTMLButtonElement;
const unmapped = { path_ids: [{ operation: "GET /orders/{order_id}", name: "order_id" }], fields: [], names: [] };

test("approval is disabled while a selected rule uses an unmapped path ID, and the reason names it", async () => {
  handler = (_method, path) => (path === "/identifiers" ? json(unmapped) : json({ version: 1, items: [rule({ approved: false })] }));
  await render();
  await act(async () => host.querySelector<HTMLInputElement>('input[aria-label^="Select GET /orders/{order_id}"]')!.click());
  await settle();
  expect(host.textContent).toContain("Unmapped path IDs in the selection: order_id");
  expect(approveButton().disabled).toBe(true);
  expect(calls.some((c) => c.path === "/access-rules/approve")).toBe(false);
});

test("an unmapped path ID on a rule that is not selected does not block approval", async () => {
  handler = (_method, path) =>
    path === "/identifiers" ? json(unmapped) : path === "/access-rules/approve" ? json({ applied: true }) : json({ version: 1, items: [rule({ id: 1, approved: false }), rule({ id: 2, operation: "GET /other", object_refs: [], approved: false })] });
  await render();
  await act(async () => host.querySelector<HTMLInputElement>('input[aria-label^="Select GET /other"]')!.click());
  await settle();
  expect(approveButton().disabled).toBe(false);
  await act(async () => approveButton().click());
  await settle();
  expect(calls.find((c) => c.path === "/access-rules/approve")).toMatchObject({ body: { version: 1, ids: [2] } });
});

test("a company admin has no specification upload", async () => {
  handler = (_method, path) => (path === "/identifiers" ? json({ path_ids: [], fields: [], names: [] }) : json({ version: 1, items: [rule()] }));
  await render();
  expect(host.querySelector('input[type="file"]')).toBeNull();
});

test("an unapproved rule reads as refused in block mode", async () => {
  handler = (_method, path) => (path === "/identifiers" ? json({ path_ids: [], fields: [], names: [] }) : json({ version: 1, items: [rule({ approved: false })] }));
  await render();
  expect(host.textContent).toContain("Not approved. Refused in block mode.");
});
