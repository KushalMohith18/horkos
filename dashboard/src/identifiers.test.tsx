// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import AccessTable from "./pages/AccessTable";
import type { Me } from "./types";

// Ticket #47, open item 1: the API owner resolves unmapped path IDs per company.
// Contract: docs/contracts.md section 11, GET /identifiers?company= and PUT /identifiers/{name}.
// Accessible names used here are the test's spec for the UI: company select labelled "Company",
// record-type select "Record type for {name}", buttons "Map {name}" and "Mark {name} not owned".

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refused = (error: string, status = 403) => json({ error }, status);
const owner = { username: "owner", company: null, role: "api_owner" } as unknown as Me;
const admin: Me = { username: "a", company: "demo", role: "admin" };

const rule = () => ({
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
  approved: false,
  change: null,
});

// Path ID still unmapped for the chosen company (type null = not yet mapped).
const unmapped = { path_ids: [{ operation: "GET /orders/{order_id}", name: "order_id" }], fields: [], names: [{ name: "order_id", type: null as string | null }] };
const mapped = { path_ids: [], fields: [], names: [{ name: "order_id", type: "order" }] };

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render(me: Me = owner) {
  await act(async () => root.render(<AccessTable me={me} />));
  await settle();
}

async function chooseCompany(name: string) {
  const label = [...host.querySelectorAll("label")].find((l) => l.textContent?.startsWith("Company"))!;
  const select = label.querySelector<HTMLSelectElement>("select")!;
  select.value = name;
  await act(async () => select.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
}

const byLabel = (label: string) => host.querySelector<HTMLElement>(`[aria-label="${label}"]`);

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
    // The API owner's company list comes from GET /accounts (docs/contracts.md section 11 / accounts).
    if (path === "/accounts") return json({ items: [{ username: "a", company: "demo", role: "admin", disabled: false }] });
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

test("the API owner sees no path IDs until a company is chosen, then reads only that company's identifiers", async () => {
  handler = (_method, path) => (path.startsWith("/identifiers") ? json(unmapped) : json({ version: 1, items: [rule()] }));
  await render();
  expect(calls.some((c) => c.path.startsWith("/identifiers"))).toBe(false);
  await chooseCompany("demo");
  expect(calls.filter((c) => c.method === "GET" && c.path === "/identifiers?company=demo")).toHaveLength(1);
  expect(host.textContent).toContain("order_id");
});

test("mapping a path ID to a record type sends company and type only, then the list shows the new mapping", async () => {
  let current = unmapped;
  handler = (method, path) => {
    if (method === "PUT" && path === "/identifiers/order_id") {
      current = mapped;
      return json({ name: "order_id", type: "order" });
    }
    return path.startsWith("/identifiers") ? json(current) : json({ version: 1, items: [rule()] });
  };
  await render();
  await chooseCompany("demo");
  const select = byLabel("Record type for order_id") as HTMLSelectElement;
  select.value = "order";
  await act(async () => select.dispatchEvent(new Event("change", { bubbles: true })));
  await act(async () => byLabel("Map order_id")!.click());
  await settle();
  const put = calls.find((c) => c.method === "PUT")!;
  expect(put.path).toBe("/identifiers/order_id");
  expect(put.body).toEqual({ company: "demo", type: "order" });
  // Reloaded for the same company, and the path ID is no longer unmapped.
  expect(calls.filter((c) => c.path === "/identifiers?company=demo").length).toBeGreaterThanOrEqual(2);
  expect(host.textContent).not.toContain("Map every path ID first.");
});

test("marking a path ID Not owned sends unowned:true and no type", async () => {
  handler = (method, path) => {
    if (method === "PUT") return json({ name: "order_id", type: null });
    return path.startsWith("/identifiers") ? json(unmapped) : json({ version: 1, items: [rule()] });
  };
  await render();
  await chooseCompany("demo");
  await act(async () => byLabel("Mark order_id not owned")!.click());
  await settle();
  const put = calls.find((c) => c.method === "PUT")!;
  expect(put.path).toBe("/identifiers/order_id");
  expect(put.body).toEqual({ company: "demo", unowned: true });
  expect(Object.keys(put.body as object)).not.toContain("type");
});

test("approval stays blocked with the design's reason while a path ID is still unmapped", async () => {
  handler = (_method, path) => (path.startsWith("/identifiers") ? json(unmapped) : json({ version: 1, items: [rule()] }));
  await render();
  await chooseCompany("demo");
  expect(host.textContent).toContain("Map every path ID first.");
});

test("a server refusal on mapping shows its reason and the path ID stays unmapped", async () => {
  handler = (method, path) => {
    if (method === "PUT") return refused("built-in ID names cannot be mapped", 422);
    return path.startsWith("/identifiers") ? json(unmapped) : json({ version: 1, items: [rule()] });
  };
  await render();
  await chooseCompany("demo");
  await act(async () => byLabel("Mark order_id not owned")!.click());
  await settle();
  expect(host.querySelector('[role="alert"]')!.textContent).toContain("built-in ID names cannot be mapped");
  expect(host.textContent).toContain("Map every path ID first.");
});

test("a company admin gets no company picker and no mapping controls, and sends no PUT", async () => {
  handler = (_method, path) => (path.startsWith("/identifiers") ? json(unmapped) : json({ version: 1, items: [rule()] }));
  await render(admin);
  expect([...host.querySelectorAll("label")].some((l) => l.textContent?.startsWith("Company"))).toBe(false);
  expect(byLabel("Map order_id")).toBeNull();
  expect(byLabel("Mark order_id not owned")).toBeNull();
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});
