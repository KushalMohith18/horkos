// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Shares from "./pages/Shares";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refused = () => json({ error: "admin role required" }, 403);
const share = (extra = {}) => ({
  id: "s1", type: "order", record_id: "o-42", user_id: "u-7", level: "read", expires_at: 4102444800, ...extra,
});
const admin: Me = { username: "a", company: "demo", role: "admin" };
const viewer: Me = { username: "v", company: "demo", role: "viewer" };

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render(me = admin) {
  await act(async () => root.render(<Shares me={me} />));
  await settle();
}

beforeEach(() => {
  (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
  // jsdom has no modal dialogs.
  HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
    this.open = false;
    // A real dialog gives up focus on close.
    (document.activeElement as HTMLElement | null)?.blur();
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

test("admin sees the grants table with their level and expiry", async () => {
  handler = () => json({ items: [share()] });
  await render();
  const text = host.textContent ?? "";
  expect(text).toContain("order o-42");
  expect(text).toContain("u-7");
  expect(text).toContain("Read");
  expect(host.querySelector("th")?.textContent).toBe("Record");
});

test("empty list says nothing is shared", async () => {
  handler = () => json({ items: [] });
  await render();
  expect(host.textContent).toContain("Nothing is shared.");
});

test("viewer sees the admin refusal and no table", async () => {
  handler = () => refused();
  await render(viewer);
  expect(host.querySelector("table")).toBeNull();
  expect(host.textContent).toContain("Admin role required");
  expect(host.textContent).not.toContain("Could not load shares.");
});

test("a past expiry is refused before any request is sent", async () => {
  handler = () => json({ items: [] });
  await render();
  const set = (label: string, value: string) => {
    const el = [...host.querySelectorAll("label")].find((l) => l.textContent?.startsWith(label))!;
    const input = el.querySelector("input, select") as HTMLInputElement;
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value")!.set!;
    setter.call(input, value);
    input.dispatchEvent(new Event(input.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
  };
  set("Record ID", "o-1");
  set("Grantee email", "a@example.com");
  set("Expires", "2020-01-01T10:00");
  set("Reason", "support ticket");
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  await settle();
  expect(host.textContent).toContain("Expiry must be in the future.");
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("withdraw asks first, then sends DELETE for that share", async () => {
  handler = (method) => (method === "DELETE" ? new Response(null, { status: 204 }) : json({ items: [share()] }));
  await render();
  const withdraw = host.querySelector<HTMLButtonElement>('button[aria-label^="Withdraw order o-42"]')!;
  await act(async () => withdraw.click());
  await settle();
  expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  const confirm = [...host.querySelectorAll("button")].find((b) => b.textContent === "Withdraw" && !b.getAttribute("aria-label"))!;
  await act(async () => confirm.click());
  await settle();
  expect(calls.find((c) => c.method === "DELETE")?.path).toBe("/shares/s1");
  expect(host.textContent).toContain("Share withdrawn.");
  expect(document.activeElement?.id).toBe("shares-title");
});

test("only order can be chosen: the server refuses every other record type", async () => {
  handler = () => json({ items: [] });
  await render();
  const options = [...host.querySelector("form select")!.querySelectorAll("option")].map((o) => o.value);
  expect(options).toEqual(["order"]);
});
