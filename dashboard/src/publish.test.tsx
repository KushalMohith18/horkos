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

// Without the field the publish asks for the confirmations: the 422 names them, as the server does.
const draft = () => ({
  added: ["GET /orders/{order_id}/export"],
  changed: [],
  removed: ["DELETE /orders/{order_id}"],
  version: 3,
});
const NEEDED = "GET /orders/{order_id}/export, removed: DELETE /orders/{order_id}";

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
  handler = (method) => (method === "POST" ? json(draft()) : json({}));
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

test("publish stays disabled until every line the server names is ticked, then sends exactly those lines and the draft version", async () => {
  handler = (method, path, body) => {
    if (path !== "/specs/publish") return method === "POST" ? json(draft()) : json({});
    const confirm = (body as { confirm: string[] }).confirm;
    return confirm.length === 2 ? json({ published: true, version: 3 }) : refused(`confirm: ${NEEDED}`, 422);
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  await act(async () => publishButton().click());
  await settle();
  const boxes = [...host.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')];
  expect(boxes.map((b) => b.checked)).toEqual([false, false]);
  expect(host.textContent).toContain("removed: DELETE /orders/{order_id}");
  expect(publishButton().disabled).toBe(true);
  await act(async () => boxes[0].click());
  await settle();
  expect(publishButton().disabled).toBe(true);
  await act(async () => boxes[1].click());
  await settle();
  expect(publishButton().disabled).toBe(false);
  await act(async () => publishButton().click());
  await settle();
  expect(calls.filter((c) => c.path === "/specs/publish")).toMatchObject([
    { method: "POST", body: { version: 3, confirm: [] } },
    { method: "POST", body: { version: 3, confirm: ["GET /orders/{order_id}/export", "removed: DELETE /orders/{order_id}"] } },
  ]);
  expect(host.textContent).toContain("Published version 3.");
});

test("a publish refused for a missing confirmation changes nothing and shows the reason", async () => {
  handler = (method, path) => {
    if (path === "/specs/publish") return refused(`confirm: ${NEEDED}`, 422);
    return method === "POST" ? json(draft()) : json({});
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  await act(async () => publishButton().click());
  await settle();
  expect(host.querySelector('[role="alert"]')!.textContent).toContain("Nothing changed");
  expect(host.textContent).not.toContain("Published");
  expect(calls.filter((c) => c.method === "POST" && c.path === "/specs/publish")).toHaveLength(1);
});

test("a publish refused for unmapped public path IDs shows the server's reason and publishes nothing", async () => {
  handler = (method, path) => {
    if (path === "/specs/publish") return refused("map these public path IDs or mark them unowned first: demo: order_id", 422);
    return method === "POST" ? json({ ...draft(), added: [], removed: [] }) : json({});
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  await act(async () => publishButton().click());
  await settle();
  expect(host.querySelector('[role="alert"]')!.textContent).toContain("demo: order_id");
  expect(host.textContent).not.toContain("Published");
  expect(host.querySelectorAll('input[type="checkbox"]')).toHaveLength(0);
});

test("publishing the same draft twice is refused with the reason and nothing is published", async () => {
  handler = (method, path) => {
    if (path === "/specs/publish") return refused("no draft to publish", 409);
    return method === "POST" ? json({ ...draft(), added: [], removed: [] }) : json({});
  };
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  await act(async () => publishButton().click());
  await settle();
  expect(host.querySelector('[role="alert"]')!.textContent).toContain("no draft to publish");
  expect(host.textContent).not.toContain("Published");
});

test("a company admin cannot upload a specification, and no request is sent", async () => {
  handler = () => refused("API owner role required");
  await render(admin);
  for (const input of host.querySelectorAll<HTMLInputElement>('input[type="file"]')) expect(input.disabled).toBe(true);
  expect(calls).toEqual([]);
});

test.each([
  ["a rejected file", () => refused("not an OpenAPI document", 422), "Specification rejected: not an OpenAPI document"],
  ["a role refusal", () => refused("route changes need the API owner role"), "Specification rejected: route changes need the API owner role"],
  ["a gateway timeout", () => new Response("", { status: 504 }), "No answer from the server"],
  ["no answer", () => { throw new TypeError("Failed to fetch"); }, "No answer from the server"],
])("an upload that got %s says so and makes no draft", async (_, answer, message) => {
  handler = (method) => (method === "POST" ? answer() : json({}));
  await render();
  await uploadSpec(new File(["x"], "shop.yaml"));
  expect(host.querySelector('[role="alert"]')!.textContent).toContain(message);
  expect(publishButton()).toBeUndefined();
});
