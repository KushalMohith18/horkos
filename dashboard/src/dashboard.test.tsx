// @vitest-environment jsdom
import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import App from "./App";
import AccessTable from "./pages/AccessTable";
import Audit from "./pages/Audit";
import Timeline from "./pages/Timeline";
import { api } from "./api";
import { usePoll } from "./usePoll";
import { formatTime } from "./types";

type Handler = (method: string, path: string) => unknown;
let handler: Handler;
const calls: string[] = [];

const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
const never = () => new Promise<never>(() => {});
const admin = { username: "a", company: "demo", role: "admin" as const };
const event = (id: string) => ({
  id, ts: 1, user_id: id, role: "customer", operation: "GET /x", decision: "allow", reasons: [], status: 200, count: 1,
});
const rule = (extra = {}) => ({
  id: 1, operation: "GET /x", method: "GET", path: "/x", public: false, flow: null, roles: ["customer"],
  sensitivity: "normal", object_refs: [], creates: { type: "order", response_field: "id" }, prev_step: "GET /cart", admin_any_object: false,
  rate_limit_per_min: 10, approved: true, change: null, ...extra,
});

let root: Root;
let host: HTMLElement;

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
  vi.useFakeTimers();
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const path = url.replace("/admin/v1", "");
    calls.push(`${init.method} ${path}`);
    const body = await handler(init.method as string, path);
    return body instanceof Response ? body : json(body);
  });
  host = document.body.appendChild(document.createElement("div"));
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const tick = (ms = 0) => act(() => vi.advanceTimersByTimeAsync(ms));
async function show(node: ReactNode) {
  act(() => root.render(node));
  await tick();
}
async function click(el: Element) {
  act(() => (el as HTMLElement).click());
  await tick();
}
const button = (text: string) => {
  const found = [...host.querySelectorAll("button")].find((b) => b.textContent === text);
  if (!found) throw new Error(`no button ${text}`);
  return found;
};
async function type(el: HTMLInputElement | HTMLSelectElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value")!.set!;
  act(() => {
    setter.call(el, value);
    el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }));
  });
  await tick();
}

test("1: answers slower than the poll interval are still applied", async () => {
  let n = 0;
  function Probe() {
    const poll = usePoll(() => new Promise<number>((done) => setTimeout(() => done(++n), 3000)), 2000);
    return <p>{poll.data ?? "none"}</p>;
  }
  await show(<Probe />);
  await tick(3000);
  expect(host.textContent).toBe("1");
});

test("1: a hung read is aborted, a write has no timeout", async () => {
  const hung = new AbortController();
  const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(hung.signal);
  vi.stubGlobal("fetch", (_: string, init: RequestInit) =>
    new Promise((_done, fail) => init.signal?.addEventListener("abort", () => fail(new Error("aborted")))),
  );
  const read = expect(api("GET", "/summary")).rejects.toThrow("aborted");
  hung.abort();
  await read;
  void api("POST", "/learning/train");
  expect(timeout).toHaveBeenCalledTimes(1);
});

function timelineHandler(events: (path: string) => unknown): Handler {
  return (_, path) => {
    if (path.startsWith("/summary")) return never();
    if (path.startsWith("/timeline")) return { buckets: [] };
    if (path === "/events/u1") return never();
    return events(path);
  };
}

test("2 and 6: the drawer is a modal dialog and focus returns to the row after it left the list", async () => {
  let items = [event("u1")];
  handler = timelineHandler(() => ({ items, next: null }));
  const modal = vi.spyOn(HTMLDialogElement.prototype, "showModal");
  await show(<Timeline me={admin} />);
  const opener = host.querySelector<HTMLButtonElement>("tbody .link-btn")!;
  await click(host.querySelector("tbody td.mono")!); // a cell, not the button
  const drawer = host.querySelector("dialog.drawer") as HTMLDialogElement;
  expect(modal.mock.contexts).toContain(drawer);
  expect(drawer.contains(document.activeElement)).toBe(true);
  items = [event("u2")];
  await tick(4000);
  await click(button("Close"));
  await tick(4000);
  expect(host.querySelector("dialog.drawer")).toBeNull();
  expect(document.activeElement).toBe(opener);
});

test("2: Escape closes the drawer, but not when it comes from the confirm dialog", async () => {
  handler = (m, path) =>
    path === "/events/u1"
      ? { ...event("u1"), session_ref: null, messages: [], call_chain: [], snapshot: {}, score: null, latency_ms: null }
      : timelineHandler(() => ({ items: [event("u1")], next: null }))(m, path);
  await show(<Timeline me={admin} />);
  await click(host.querySelector("tbody .link-btn")!);
  const cancel = (el: Element) => act(() => void el.dispatchEvent(new Event("cancel", { cancelable: true })));
  cancel(host.querySelector("dialog.dialog")!);
  expect(host.querySelector("dialog.drawer")).not.toBeNull();
  cancel(host.querySelector("dialog.drawer")!);
  expect(host.querySelector("dialog.drawer")).toBeNull();
});

test("3: a late 'Load older' answer for the old filter is dropped", async () => {
  let answer!: (body: unknown) => void;
  handler = timelineHandler((path) =>
    path.includes("before=")
      ? new Promise((done) => (answer = done))
      : { items: [event(path.includes("decision=") ? "new" : "u1")], next: "c1" },
  );
  await show(<Timeline me={admin} />);
  await click(button("Load older"));
  await type(host.querySelector("select")!, "block");
  await act(async () => answer({ items: [event("stale")], next: null }));
  await tick();
  expect(host.querySelector("tbody")!.textContent).not.toContain("stale");
  expect(button("Load older").disabled).toBe(false);
});

test("3: rows of the old filter are not shown or frozen under a new one", async () => {
  let answer!: (body: unknown) => void;
  handler = timelineHandler((path) =>
    path.includes("decision=") ? new Promise((done) => (answer = done)) : { items: [event("old")], next: null },
  );
  await show(<Timeline me={admin} />);
  await type(host.querySelector("select")!, "block");
  expect(host.querySelector("tbody")).toBeNull();
  await act(async () => answer({ items: [event("new")], next: null }));
  await tick();
  expect(host.querySelector("tbody")!.textContent).toContain("new");
  expect(host.querySelector("tbody")!.textContent).not.toContain("old");
});

test("1: a failing chart reports the age of the chart, not of the events", async () => {
  vi.setSystemTime(new Date(2026, 0, 1, 10, 0, 0));
  let down = false;
  handler = (_, path) => {
    if (path.startsWith("/summary")) return never();
    if (path.startsWith("/timeline")) return down ? new Response("{}", { status: 500 }) : { buckets: [] };
    return { items: [], next: null };
  };
  await show(<Timeline me={admin} />);
  down = true;
  await tick(60_000);
  expect(host.textContent).toContain(`Showing data from ${formatTime(new Date(2026, 0, 1, 10, 0, 0).getTime() / 1000)}.`);
});

test.each([
  ["rate limit raised", 'input[type="number"]', "11", true],
  ["previous step cleared", 'input[maxlength="200"]', "", true],
  ["previous step changed", 'input[maxlength="200"]', "GET /y", true],
  ["rate limit lowered", 'input[type="number"]', "9", false],
  ["creates cleared", 'select[id$="-creates"]', "", true],
])("4: %s", async (_, selector, value, asks) => {
  handler = () => ({ version: 1, items: [rule()] });
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  await type(host.querySelector<HTMLInputElement>(selector)!, value);
  await click(button("Save"));
  expect(host.querySelector("dialog")!.open).toBe(asks);
  expect(calls.some((c) => c.startsWith("PATCH"))).toBe(!asks);
});

test("5: Edit works again when the edited row disappears", async () => {
  let items = [rule()];
  handler = (method) => {
    if (method !== "POST") return { version: 1, items };
    items = [rule({ id: 2 })];
    return { added: [], changed: [], removed: [] };
  };
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  const input = host.querySelector<HTMLInputElement>('input[type="file"]')!;
  Object.defineProperty(input, "files", { value: [new File(["{}"], "api.json")] });
  act(() => void input.dispatchEvent(new Event("change", { bubbles: true })));
  await tick();
  expect(button("Edit").disabled).toBe(false);
  expect(host.textContent).toContain("Your edit was not saved.");
});

test("7: skeletons on first load", async () => {
  handler = never;
  await show(<Timeline me={admin} />);
  expect(host.querySelectorAll(".cards .skeleton")).toHaveLength(6);
  expect(host.textContent).toContain("Loading events...");
  await show(<AccessTable me={admin} />);
  expect(host.querySelector(".skeleton")).not.toBeNull();
  await show(<Audit me={admin} />);
  expect(host.querySelector(".skeleton")).not.toBeNull();
});

test("7: signing out shows the session ended message", async () => {
  handler = (_, path) => {
    if (path === "/auth/me") return { ...admin, csrf_token: "t" };
    if (path === "/auth/logout") return new Response(null, { status: 204 });
    return never();
  };
  await show(<App />);
  await click(button("Sign out"));
  expect(host.textContent).toContain("Your session ended. Sign in again.");
});
