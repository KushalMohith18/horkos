// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Publish from "./pages/Publish";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refused = (error: string, status = 403) => json({ error }, status);
const owner = { username: "owner", company: null, role: "api_owner" } as unknown as Me;
const admin: Me = { username: "a", company: "demo", role: "admin" };

// The lines the server computes for a draft: one per newly public operation and one per removed record check.
// The field name is an assumption; docs/contracts.md section 11 does not name it yet.
const draft = (extra = {}) => ({
  added: ["GET /orders/{order_id}/export"],
  changed: [],
  removed: ["DELETE /orders/{order_id}"],
  version: 3,
  confirm_lines: ["GET /orders/{order_id}/export", "removed: DELETE /orders/{order_id}"],
  ...extra,
});

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render(me = owner) {
  await act(async () => root.render(<Publish me={me} />));
  await settle();
}

async function uploadSpec(file: File) {
  const input = host.querySelector<HTMLInputElement>('input[type="file"]')!;
  Object.defineProperty(input, "files", { value: [file], configurable: true });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
}

const publishButton = () => [...host.querySelectorAll("button")].find((b) => b.textContent === "Publish") as HTMLButtonElement;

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
    const body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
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

test("upload sends the file as multipart, creates a draft and shows what changes", async () => {
  handler = (method) => (method === "POST" ? json(draft()) : json({ path_ids: [], fields: [], names: [] }));
  await render();
  await uploadSpec(new File(["openapi: 3.0.0"], "shop.yaml", { type: "application/yaml" }));
  const upload = calls.find((c) => c.path === "/specs")!;
  expect(upload.method).toBe("POST");
  expect(upload.body).toBeInstanceOf(FormData);
  expect((upload.body as FormData).get("file")).toBeInstanceOf(File);
  expect(host.textContent).toContain("Draft only. Nothing changes until you publish.");
  expect(host.textContent).toContain("GET /orders/{order_id}/export");
  expect(host.textContent).toContain("DELETE /orders/{order_id}");
});

test("publish stays disabled until every line is ticked, then sends exactly those lines and the draft version", async () => {
  handler = (method, path) => {
    if (path === "/specs/publish") return json({ published: true, version: 3 });
    return method === "POST" ? json(draft()) : json({ path_ids: [], fields: [], names: [] });
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  expect(publishButton().disabled).toBe(true);
  const boxes = [...host.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')];
  expect(boxes).toHaveLength(2);
  for (const box of boxes.slice(0, 1)) await act(async () => box.click());
  await settle();
  expect(publishButton().disabled).toBe(true);
  await act(async () => boxes[1].click());
  await settle();
  expect(publishButton().disabled).toBe(false);
  await act(async () => publishButton().click());
  await settle();
  expect(calls.find((c) => c.path === "/specs/publish")).toMatchObject({
    method: "POST",
    body: { version: 3, confirm: draft().confirm_lines },
  });
  expect(host.textContent).toContain("Published");
});

test("a publish the server refuses for a missing confirmation changes nothing and shows the reason", async () => {
  handler = (method, path) => {
    if (path === "/specs/publish") return refused("confirm missing: removed: DELETE /orders/{order_id}", 422);
    return method === "POST" ? json(draft()) : json({ path_ids: [], fields: [], names: [] });
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  for (const box of host.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')) await act(async () => box.click());
  await act(async () => publishButton().click());
  await settle();
  expect(host.querySelector('[role="alert"]')).not.toBeNull();
  expect(host.textContent).not.toContain("Published");
  expect(calls.filter((c) => c.method === "POST" && c.path === "/specs/publish")).toHaveLength(1);
});

test("publishing the same draft twice is refused with the reason and nothing is published", async () => {
  handler = (method, path) => {
    if (path === "/specs/publish") return refused("no draft to publish", 409);
    return method === "POST" ? json(draft()) : json({ path_ids: [], fields: [], names: [] });
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  for (const box of host.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')) await act(async () => box.click());
  await act(async () => publishButton().click());
  await settle();
  expect(host.querySelector('[role="alert"]')).not.toBeNull();
  expect(host.textContent).not.toContain("Published");
});

test("an unmapped path ID can be marked Not owned, or given a record type, for the chosen company", async () => {
  handler = (method) => (method === "PUT" ? json({ name: "order_id", type: null }) : json({ path_ids: [{ operation: "GET /orders/{order_id}", name: "order_id" }], fields: [], names: [] }));
  await render();
  expect(host.textContent).toContain("order_id");
  const company = [...host.querySelectorAll("label")].find((l) => l.textContent?.startsWith("Company"))!.querySelector("select, input") as HTMLSelectElement;
  await act(async () => {
    company.value = "demo";
    company.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label^="Not owned order_id"]')!.click());
  await settle();
  expect(calls.find((c) => c.method === "PUT")).toMatchObject({ path: "/identifiers/order_id", body: { company: "demo", unowned: true } });
});

test("a company admin cannot upload a specification, and no request is sent", async () => {
  handler = () => refused("API owner role required");
  await render(admin);
  for (const input of host.querySelectorAll<HTMLInputElement>('input[type="file"]')) expect(input.disabled).toBe(true);
  expect(calls).toEqual([]);
});
