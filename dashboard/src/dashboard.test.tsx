// @vitest-environment jsdom
import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import App from "./App";
import AccessTable from "./pages/AccessTable";
import Shares from "./pages/Shares";
import Audit from "./pages/Audit";
import Drawer from "./pages/Drawer";
import LearningBadge from "./pages/LearningBadge";
import ModeSwitch from "./pages/ModeSwitch";
import Timeline from "./pages/Timeline";
import { api } from "./api";
import { usePoll } from "./usePoll";
import { DECISION_INFO, formatTime } from "./types";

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
  ["rate limit lowered", 'input[type="number"]', "9", false],
])("4: %s", async (_, selector, value, asks) => {
  handler = () => ({ version: 1, items: [rule()] });
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  await type(host.querySelector<HTMLInputElement>(selector)!, value);
  await click(button("Save"));
  expect(host.querySelector("dialog")!.open).toBe(asks);
  expect(calls.some((c) => c.startsWith("PATCH"))).toBe(!asks);
});

test.each([
  ["a role added", ".form-group input[type=checkbox]:not(:checked)"],
  ["admin access to any object turned on", ".edit-form > label.check input"],
])("4: %s asks first", async (_, selector) => {
  handler = () => ({ version: 1, items: [rule()] });
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  await click(host.querySelector<HTMLButtonElement>(selector)!);
  await click(button("Save"));
  expect(host.querySelector("dialog")!.open).toBe(true);
  expect(calls.some((c) => c.startsWith("PATCH"))).toBe(false);
});

test("4: save sends only the three editable fields and shows the rest read-only", async () => {
  let body: Record<string, unknown> = {};
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
    if (init.method !== "PATCH") return json({ version: 1, items: [rule()] });
    body = JSON.parse(init.body as string);
    return json({});
  });
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  expect(host.querySelector('select[id$="-creates"]')).toBeNull();
  expect(host.querySelector('input[maxlength="200"]')).toBeNull();
  expect(host.querySelector("dl")!.textContent).toContain("GET /cart");
  await click(button("Save"));
  expect(Object.keys(body).sort()).toEqual(["admin_any_object", "rate_limit_per_min", "roles", "version"]);
});

test("5: Edit works again when the edited row disappears", async () => {
  let items = [rule()];
  handler = (method) => {
    if (method !== "PATCH") return { version: 1, items };
    items = [rule({ id: 2 })];
    return refused(409, "version conflict");
  };
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  await click(button("Save"));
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

test("7: a deliberate sign out does not show the session ended message", async () => {
  handler = (_, path) => {
    if (path === "/auth/me") return { ...admin, csrf_token: "t" };
    if (path === "/auth/logout") return new Response(null, { status: 204 });
    return never();
  };
  await show(<App />);
  await click(button("Sign out"));
  expect(host.textContent).not.toContain("Your session ended. Sign in again.");
});

test("drawer shows latency rounded to whole milliseconds", async () => {
  handler = (_, path) =>
    path === "/events/u1" ? { ...detail, latency_ms: 3.1671969991293736 } : { items: [event("u1")], next: null };
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  expect(host.textContent).toContain("3 ms");
  expect(host.textContent).not.toContain("3.1671");
});

test("a failed sign-out message sits in the page column, not at the window edges", async () => {
  handler = (_, path) => {
    if (path === "/auth/me") return { ...admin, csrf_token: "t" };
    if (path === "/auth/logout") return refused(500, "down");
    return never();
  };
  await show(<App />);
  await click(button("Sign out"));
  const message = [...host.querySelectorAll('[role="alert"]')].find((a) => a.textContent!.startsWith("Sign-out failed"))!;
  expect(message).toBeDefined();
  expect(message.closest("main.content")).not.toBeNull();
});

test("the table wrapper contains its absolutely positioned screen-reader labels", async () => {
  // @ts-expect-error node types are not part of the dashboard build
  const css: string = (await import("node:fs")).readFileSync("src/styles.css", "utf8");
  expect(css).toMatch(/\.table-wrap \{ overflow-x: auto; position: relative; \}/);
});

const session = (who = admin, csrf_token = "t1") => ({ ...who, csrf_token });
const refused = (status: number, error: string) => new Response(JSON.stringify({ error }), { status });

test("another tab signing in as another company resets this tab", async () => {
  let who = admin;
  handler = (_, path) => {
    if (path === "/auth/me") return session(who);
    if (path.startsWith("/events")) return { items: [event(`${who.company}-row`)], next: null };
    return never();
  };
  await show(<App />);
  expect(host.querySelector("tbody")!.textContent).toContain("demo-row");
  who = { ...admin, company: "other" };
  await tick(2000);
  expect(host.querySelector(".company")!.textContent).toBe("other");
  expect(host.textContent).not.toContain("demo-row");
});

test("a sign-in announced by another tab is checked without waiting for the poll", async () => {
  let who = admin;
  handler = (_, path) => (path === "/auth/me" ? session(who) : never());
  await show(<App />);
  who = { ...admin, company: "other" };
  const channel = new BroadcastChannel("horkos-session");
  channel.postMessage("signed-in");
  // well under the 2 s poll: waitFor advances the fake clock by at most 1 s
  await vi.waitFor(() => expect(calls.filter((c) => c === "GET /auth/me").length).toBeGreaterThanOrEqual(3), { interval: 5 });
  await tick();
  expect(host.querySelector(".company")!.textContent).toBe("other");
  channel.close();
});

test.each([
  ["the same user: sign-out is resent with the new token", admin, 2],
  ["another user: nothing is resent", { ...admin, username: "b" }, 1],
])("stale CSRF token, %s", async (_, after, posts) => {
  let now = session();
  const sent: (string | undefined)[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (url.endsWith("/auth/me")) return json(now);
    if (!url.endsWith("/auth/logout")) return never();
    const token = (init.headers as Record<string, string>)["X-CSRF-Token"];
    sent.push(token);
    return token === now.csrf_token ? new Response(null, { status: 204 }) : refused(403, "csrf token missing or wrong");
  });
  await show(<App />);
  now = session(after, "t2");
  await click(button("Sign out"));
  expect(sent).toHaveLength(posts);
  expect(host.textContent).not.toContain("Admin role required");
  // A deliberate sign out never shows the session-ended text. Only the same user reaches the signed-out screen.
  expect(host.textContent).not.toContain("Your session ended.");
  expect(host.querySelector("#login-title")?.textContent ?? null).toBe(posts === 2 ? "Sign in to Horkos" : null);
});

const at = (id: string, ts: number) => ({ ...event(id), ts });

test.each([
  ["overlapping the rows on screen keeps them all", ["e4", "e3"], ["e4", "e3", "e2", "e1"], "before=c1"],
  ["after a burst restarts from the latest page", ["e6", "e5"], ["e6", "e5"], "before=c9"],
])("new events %s", async (_, latest, shown, nextPage) => {
  const row = (id: string) => at(id, Number(id.slice(1)));
  let page = { items: [row("e3"), row("e2")], next: "c1" };
  handler = timelineHandler((path) => (path.includes("before=") ? { items: [row("e1")], next: "c1" } : page));
  await show(<Timeline me={admin} />);
  await click(button("Load older"));
  page = { items: latest.map(row), next: "c9" };
  await tick(2000);
  await click([...host.querySelectorAll("button")].find((b) => b.textContent!.includes("new events"))!);
  expect([...host.querySelectorAll("tbody .user-btn")].map((c) => c.textContent)).toEqual(shown);
  await click(button("Load older"));
  expect(calls[calls.length - 1]).toContain(nextPage);
});

test("Load older continues from the rows on screen, not from a page that arrived meanwhile", async () => {
  let answer!: (body: unknown) => void;
  let page = { items: [at("e3", 3), at("e2", 2)], next: "c1" };
  handler = timelineHandler((path) => (path.includes("before=") ? new Promise((done) => (answer = done)) : page));
  await show(<Timeline me={admin} />);
  await click(button("Load older"));
  page = { items: [at("e5", 5), at("e4", 4)], next: "c9" };
  await tick(2000);
  await act(async () => answer({ items: [at("e1", 1)], next: null }));
  await tick();
  expect([...host.querySelectorAll("tbody .user-btn")].map((c) => c.textContent)).toEqual(["e3", "e2", "e1"]);
});

test("approval shows what else it grants", async () => {
  handler = () => ({ version: 1, items: [rule({ public: true, admin_any_object: true, approved: false })] });
  await show(<AccessTable me={admin} />);
  expect(host.querySelector("tbody")!.textContent).toContain("Public \u00B7 Creates order \u00B7 Admin may access any object");
});

test.each([
  ["another rule changed: the typed input is saved on the new version", 10, "20"],
  ["this rule changed: the form shows the latest values", 5, "5"],
])("409 on save, %s", async (_, serverLimit, expected) => {
  let version = 1;
  let limit = 10;
  const sent: { version: number }[] = [];
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
    if (init.method !== "PATCH") return json({ version, items: [rule({ rate_limit_per_min: limit })] });
    sent.push(JSON.parse(init.body as string));
    if (sent[sent.length - 1].version === version) return json({});
    return refused(409, "stale version");
  });
  await show(<AccessTable me={admin} />);
  await click(button("Edit"));
  const input = () => host.querySelector<HTMLInputElement>('input[type="number"]')!;
  await type(input(), "20");
  version = 2;
  limit = serverLimit;
  await click(button("Save"));
  await click(host.querySelector("dialog .btn-danger")!); // raising a limit asks first
  expect(input().value).toBe(expected);
  await click(button("Save"));
  if (host.querySelector("dialog")!.open) await click(host.querySelector("dialog .btn-danger")!);
  expect(sent[sent.length - 1].version).toBe(2);
  expect(host.textContent).toContain("Rule saved.");
});

test("409 on approve reports the conflict and unticks the rules", async () => {
  handler = (method) => (method === "POST" ? refused(409, "stale version") : { version: 1, items: [rule({ approved: false })] });
  await show(<AccessTable me={admin} />);
  await click(host.querySelector("tbody input")!);
  await click(button("Approve selected (1)"));
  expect(host.textContent).toContain("Someone else changed this table.");
  expect(button("Approve selected (0)").disabled).toBe(true);
});

test("a public operation cannot be edited, as the server refuses it", async () => {
  handler = () => ({ version: 1, items: [rule({ public: true })] });
  await show(<AccessTable me={admin} />);
  expect(button("Edit").disabled).toBe(true);
});

test("a viewer cannot change the access table or the mode", async () => {
  const viewer = { ...admin, role: "viewer" as const };
  handler = (_, path) =>
    path === "/settings" ? { mode: "alert", all_approved: true } : { version: 1, items: [rule({ approved: false })] };
  await show(
    <>
      <AccessTable me={viewer} />
      <ModeSwitch me={viewer} />
    </>,
  );
  const controls = [...host.querySelectorAll<HTMLInputElement>("input, .toolbar button, tbody button")];
  expect(controls.length).toBeGreaterThan(4);
  expect(controls.every((c) => c.disabled)).toBe(true);
});

test("mode switch: Block needs every rule approved, a confirmation and the server's answer", async () => {
  let settings = { mode: "alert", all_approved: false };
  let reply: () => unknown = () => refused(409, "unapproved rules");
  handler = (method) => (method === "PUT" ? reply() : settings);
  await show(<ModeSwitch me={admin} />);
  const block = () => host.querySelector<HTMLInputElement>('input[value="block"]')!;
  expect(block().disabled).toBe(true);
  settings = { mode: "alert", all_approved: true };
  await tick(2000);
  await click(block());
  expect(calls.some((c) => c.startsWith("PUT"))).toBe(false);
  await click(button("Switch to Block"));
  expect(host.textContent).toContain("Approve every access rule first.");
  expect(block().checked).toBe(false);
  reply = () => (settings = { mode: "block", all_approved: true });
  await click(block());
  await click(button("Switch to Block"));
  expect(block().checked).toBe(true);
});

test("a new table version unticks the rules", async () => {
  let version = 1;
  handler = (method) => (method === "PATCH" ? ((version = 2), {}) : { version, items: [rule({ approved: false })] });
  await show(<AccessTable me={admin} />);
  await click(host.querySelector("tbody input")!);
  expect(button("Approve selected (1)").disabled).toBe(false);
  await click(button("Edit"));
  await click(button("Save"));
  expect(button("Approve selected (0)").disabled).toBe(true);
});

test("audit: Load older appends the next page and then goes away", async () => {
  const entry = (actor: string) => ({ ts: 1, actor, action: "auth.login", target: "t", detail: "" });
  handler = (_, path) =>
    !path.startsWith("/audit") ? { items: [], next: null }
      : path.includes("before=7") ? { items: [entry("older")], next: null } : { items: [entry("newer")], next: 7 };
  await show(<Audit me={admin} />);
  await click(button("Administrator actions"));
  await click(button("Load older"));
  expect([...host.querySelectorAll("tbody td:nth-child(2)")].map((c) => c.textContent)).toEqual(["newer", "older"]);
  expect(host.textContent).not.toContain("Load older");
});

test("audit: refused requests show code, sentence, user, operation, object, status; revocations and locks too", async () => {
  const refused = { id: "e1", ts: 1, user_id: "u-1", role: "customer", operation: "GET /orders/{order_id}", decision: "block",
    reasons: ["NOT_OWNER"], messages: ["The object belongs to another user."], object_id: "order:o-9", status: 403, count: 1 };
  const lock = { user_id: "u-2", reason: "automatic: repeated revocations", created_by: "gateway", since: 1, until: 2, lifted_at: null };
  handler = (_, path) =>
    path.startsWith("/events?decision=refused&group=false") ? { items: [refused], next: null }
      : path.startsWith("/blocks?history=true") ? { revoked_sessions: [], locked_users: [lock] } : { items: [], next: null };
  await show(<Audit me={{ ...admin, role: "viewer" }} />);
  for (const text of ["NOT_OWNER", "The object belongs to another user.", "u-1", "GET /orders/{order_id}", "order:o-9",
    "403", "User locked", "u-2", "automatic: repeated revocations"]) expect(host.textContent).toContain(text);
});

test.each([
  ["admin, not trained: can train", admin, "not_trained", "Train", false],
  ["admin, training: cannot start again", admin, "training", "Training...", true],
  ["viewer: cannot train", { ...admin, role: "viewer" as const }, "ready", "Train", true],
])("model panel, %s", async (_, me, status, label, disabled) => {
  handler = () => ({ status, counts: {} });
  await show(<LearningBadge me={me} />);
  await click(host.querySelector(".learning-badge")!);
  expect(button(label).disabled).toBe(disabled);
});

test("model panel: a refused train request shows the server reason, not the admin role message", async () => {
  handler = (method) => (method === "POST" ? refused(403, "csrf token missing or wrong") : { status: "not_trained", counts: {} });
  await show(<LearningBadge me={admin} />);
  await click(host.querySelector(".learning-badge")!);
  await click(button("Train"));
  expect(host.querySelector('[role="alert"]')!.textContent).toBe("Training not started: csrf token missing or wrong");
});

const hostile = '<img src=x onerror="alert(1)">';
const detail = {
  ...event("u1"), user_id: hostile, operation: hostile, session_ref: "s1", mode: "block", request_id: hostile,
  messages: [hostile], action: hostile, call_chain: [hostile], snapshot: {}, score: null, latency_ms: null,
};

test("event strings render as text, in the list and the drawer", async () => {
  handler = (_, path) => (path === "/events/u1" ? detail : { items: [event("u1")], next: null });
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  expect(host.textContent).toContain(hostile);
  expect(host.querySelector("img")).toBeNull();
});

test("drawer: the unusual step is named in the warning and marked in the call chain", async () => {
  handler = (_, path) =>
    path === "/events/u1"
      ? {
          ...detail,
          operation: "GET /b",
          call_chain: ["GET /a", "GET /b", "GET /a", "GET /b"],
          snapshot: { unusual_step: "GET /b", unusual_index: 1 },
        }
      : { items: [], next: null };
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  expect(host.textContent).toContain("Unusual step: GET /b");
  const items = [...host.querySelectorAll("ol li")].map((li) => li.textContent);
  expect(items[1]).toContain("(unusual step)");
  expect(items[3]).not.toContain("(unusual step)");
  expect(items.filter((t) => t?.includes("(unusual step)"))).toHaveLength(1);
});

test("drawer: revoke needs a reason, then posts it; feedback is posted", async () => {
  handler = (method) => (method === "POST" ? new Response(null, { status: 204 }) : detail);
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  await click(button("Revoke session"));
  expect(button("Confirm").disabled).toBe(false); // the event verdict button
  const confirm = () => host.querySelector<HTMLButtonElement>("dialog.dialog .btn-primary")!;
  expect(confirm().disabled).toBe(true);
  const box = host.querySelector("textarea")!;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  act(() => {
    setter.call(box, "abuse");
    box.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await click(confirm());
  await click(button("Mark false positive"));
  expect(calls.filter((c) => c.startsWith("POST"))).toEqual(["POST /sessions/s1/revoke", "POST /events/u1/feedback"]);
});

function typeReason(text: string) {
  const box = host.querySelector("textarea")!;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  act(() => {
    setter.call(box, text);
    box.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
const confirmAction = () => host.querySelector<HTMLButtonElement>("dialog.dialog .btn-primary")!;

test("drawer: unblock session and unblock user need a reason and post to their own paths", async () => {
  handler = (method) => (method === "POST" ? new Response(null, { status: 204 }) : detail);
  const send = fetch;
  const bodies: unknown[] = [];
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    if (init.method === "POST") bodies.push(JSON.parse(String(init.body)));
    return send(url, init);
  });
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  await click(button("Unblock session"));
  expect(confirmAction().disabled).toBe(true);
  typeReason("false alarm");
  await click(confirmAction());
  await click(button("Unblock user"));
  typeReason("false alarm");
  await click(confirmAction());
  expect(calls.filter((c) => c.startsWith("POST"))).toEqual([
    "POST /sessions/s1/unblock",
    `POST /users/${encodeURIComponent(hostile)}/unblock`,
  ]);
  expect(bodies).toEqual([{ reason: "false alarm" }, { reason: "false alarm" }]);
});

test("drawer: a revoke that got no answer says the outcome is unknown and reloads the event", async () => {
  handler = (method) => {
    if (method === "POST") throw new TypeError("Failed to fetch");
    return detail;
  };
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  await click(button("Revoke session"));
  typeReason("abuse");
  await click(confirmAction());
  expect(host.textContent).toContain("No answer from the server");
  expect(host.textContent).not.toContain("Not saved");
  expect(calls[calls.length - 1]).toBe("GET /events/u1");
});

test("drawer: feedback behind a gateway timeout is an unknown outcome and reloads the event", async () => {
  handler = (method) => (method === "POST" ? new Response("<html>504</html>", { status: 504 }) : detail);
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  await click(button("Mark false positive"));
  expect(host.textContent).toContain("No answer from the server");
  expect(host.textContent).not.toContain("Not saved");
  expect(calls[calls.length - 1]).toBe("GET /events/u1");
});

test("drawer: the recorded-only note is linked to Confirm and Mark false positive, not to revoke or unblock", async () => {
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  const note = host.querySelector("#feedback-note")!;
  expect(note.textContent).toBe("Recorded only. Does not allow or train.");
  const described = [...host.querySelectorAll("button[aria-describedby]")].map((b) => b.textContent);
  expect(described).toEqual(["Confirm", "Mark false positive"]);
  for (const label of ["Revoke session", "Unblock session", "Unblock user"]) {
    expect(button(label).hasAttribute("aria-describedby")).toBe(false);
  }
});

test("drawer: a viewer has no usable admin action", async () => {
  handler = () => detail;
  await show(<Drawer id="u1" me={{ ...admin, role: "viewer" }} onClose={() => {}} />);
  const actions = [...host.querySelectorAll<HTMLButtonElement>(".action-row button")];
  expect(actions).toHaveLength(5);
  expect(actions.every((b) => b.disabled)).toBe(true);
  expect([...host.querySelectorAll("p.muted")].map((p) => p.textContent)).toContain("Admin role required");
});

test.each([
  ["Cancel", false],
  ["Save", true],
])("rule edit by keyboard: focus moves into the form and %s returns it to the row", async (label) => {
  handler = (method) => (method === "PATCH" ? {} : { version: 1, items: [rule(), rule({ id: 2, operation: "GET /z" })] });
  await show(<AccessTable me={admin} />);
  const edit = () => host.querySelector<HTMLButtonElement>('button[aria-label="Edit GET /z"]')!;
  edit().focus();
  await click(edit());
  expect(document.activeElement!.textContent).toBe("Edit GET /z");
  expect(document.activeElement!.tagName).toBe("H3");
  await click(button(label));
  expect(document.activeElement).toBe(edit());
});

test("access table and audit have a top level heading", async () => {
  handler = () => ({ version: 1, items: [], next: null });
  await show(<AccessTable me={admin} />);
  expect(host.querySelector("h1")!.textContent).toBe("Access table");
  await show(<Audit me={admin} />);
  expect(host.querySelector("h1")!.textContent).toBe("Audit");
});

test("chart shows the first and last bucket time and the maximum count as text", async () => {
  const first = { ts: 1_700_000_000, allow: 2, flag: 0, would_block: 0, block: 0, revoke: 0 };
  const last = { ts: 1_700_000_600, allow: 1, flag: 5, would_block: 0, block: 0, revoke: 0 };
  handler = (_, path) =>
    path.startsWith("/timeline") ? { buckets: [first, last] } : path.startsWith("/summary") ? never() : { items: [], next: null };
  await show(<Timeline me={admin} />);
  const axis = host.querySelector(".chart-axis")!;
  expect(axis.querySelectorAll("time")[0].textContent).toBe(formatTime(first.ts));
  expect(axis.querySelectorAll("time")[1].textContent).toBe(formatTime(last.ts));
  const labels = [...host.querySelectorAll(".chart > svg .chart-label")].map((t) => t.textContent);
  expect(labels).toEqual(["Refused and flagged, max 5", "Allowed, max 2"]);
});

test("chart segments differ by pattern, not colour alone, and the legend shows the same patterns", async () => {
  const bucket = { ts: 1, allow: 1, flag: 1, would_block: 1, block: 1, revoke: 1 };
  handler = (_, path) =>
    path.startsWith("/timeline") ? { buckets: [bucket] } : path.startsWith("/summary") ? never() : { items: [], next: null };
  await show(<Timeline me={admin} />);
  const fills = (selector: string) => [...host.querySelectorAll(selector)].map((r) => r.getAttribute("fill"));
  const segments = fills(".chart > svg g rect:nth-child(2)");
  expect(new Set(segments).size).toBe(5);
  expect(fills(".legend rect:nth-child(2)")).toEqual(segments);
  for (const fill of segments.filter((f) => f !== "none")) expect(host.querySelector(fill!.slice(4, -1))).not.toBeNull();
});

test("failed loads show the shared error banner with Retry", async () => {
  handler = () => Promise.reject(new Error("down"));
  await show(<Timeline me={admin} />);
  const alerts = [...host.querySelectorAll('.banner.error[role="alert"]')];
  expect(alerts.length).toBeGreaterThan(0);
  for (const a of alerts) expect(a.textContent).toBe("Could not load events. Retry");
});

test("status icons are inline SVG hidden from assistive tech, and the open incidents count has no decision colour", async () => {
  handler = (_, path) =>
    path.startsWith("/timeline") ? { buckets: [] } : path.startsWith("/summary") ? never() : { items: [], next: null };
  await show(<Timeline me={admin} />);
  const cards = host.querySelector(".cards")!;
  expect(cards.querySelectorAll("svg.icon[aria-hidden='true'][focusable='false']").length).toBe(6);
  expect(cards.textContent).not.toMatch(/[\u2691\u2713\u25C9\u2298\u2715\u26A0]/);
  const incidents = [...cards.querySelectorAll(".tag")].find((t) => t.textContent!.includes("Open incidents"))!;
  expect(incidents.classList.contains("d-neutral")).toBe(true);
  expect(incidents.classList.contains("d-flag")).toBe(false);
});

test("access table shows sensitivity as words, not stored values", async () => {
  handler = () => ({ version: 1, items: [rule({ sensitivity: "public_read" })] });
  await show(<AccessTable me={admin} />);
  expect(host.querySelector("tbody")!.textContent).toContain("Public read");
  expect(host.querySelector("tbody")!.textContent).not.toContain("public_read");
});

test("a failed refresh keeps the table and reports 'Connection lost' as a status, not an alert", async () => {
  let down = false;
  handler = (method) => {
    if (method === "POST") {
      down = true;
      return { applied: true };
    }
    return down ? new Response("{}", { status: 500 }) : { version: 1, items: [rule({ approved: false })] };
  };
  await show(<AccessTable me={admin} />);
  await click(host.querySelector('tbody input[type="checkbox"]')!);
  await click(button("Approve selected (1)"));
  const banner = [...host.querySelectorAll(".banner")].find((b) => b.textContent!.startsWith("Connection lost"))!;
  expect(banner).toBeDefined();
  expect(banner.closest("[role]")!.getAttribute("role")).toBe("status");
  expect(host.querySelector("tbody")!.textContent).toContain("GET /x");
});

test("the mode group's legend is its first child, so it names the group for screen readers", async () => {
  handler = () => ({ mode: "alert", all_approved: true });
  await show(<ModeSwitch me={admin} />);
  const group = host.querySelector("fieldset.mode-group")!;
  expect(group.firstElementChild!.tagName).toBe("LEGEND");
  expect(group.querySelector("legend")!.textContent).toBe("Mode: alert");
});

test("a missing mode reads as not published and neither option is selected", async () => {
  handler = () => ({ mode: null, all_approved: true });
  await show(<ModeSwitch me={admin} />);
  expect(host.querySelector("legend")!.textContent).toBe("Mode: not published");
  expect(host.querySelector("input:checked")).toBeNull();
});

test.each([
  ["origin not allowed", "origin not allowed"],
  ["admin role required", "Admin role required"],
])("mode switch: a 403 shows the server's own reason (%s)", async (serverText, shown) => {
  handler = (method) => (method === "PUT" ? refused(403, serverText) : { mode: "alert", all_approved: true });
  await show(<ModeSwitch me={admin} />);
  await click(host.querySelector<HTMLInputElement>('input[value="block"]')!);
  await click(button("Switch to Block"));
  expect(host.textContent).toContain(shown);
  expect(host.textContent!.includes("Admin role required")).toBe(shown === "Admin role required");
});

test("the connection-lost live region is mounted before there is anything to announce", async () => {
  handler = () => ({ items: [], next: null });
  await show(<Audit me={admin} />);
  const regions = [...host.querySelectorAll('[role="status"]')];
  expect(regions.some((r) => r.textContent === "")).toBe(true);
});

test("the chart sizing rule does not stretch the legend icons", async () => {
  handler = (_, path) =>
    path.startsWith("/timeline")
      ? { buckets: [{ ts: 0, allow: 1, flag: 0, would_block: 0, block: 0, revoke: 0 }] }
      : path.startsWith("/summary") ? never() : { items: [], next: null };
  await show(<Timeline me={admin} />);
  // @ts-expect-error node types are not part of the dashboard build
  const css: string = (await import("node:fs")).readFileSync("src/styles.css", "utf8");
  const selector = /^([^{\n]+?)\s*\{ width: 100%; height: 200px/m.exec(css)![1];
  expect(host.querySelectorAll(selector).length).toBe(1);
  expect(host.querySelector(".legend svg.icon")!.matches(selector)).toBe(false);
});

test("sign-in: a wrong password shows one message and clears the password field", async () => {
  handler = (_, path) => {
    if (path === "/auth/me") return refused(401, "no session");
    if (path === "/auth/login") return refused(401, "username or password is wrong");
    return never();
  };
  await show(<App />);
  const form = host.querySelector("form")!;
  await type(form.querySelector<HTMLInputElement>("input[name=username]")!, "a");
  await type(form.querySelector<HTMLInputElement>("input[name=password]")!, "wrong");
  await click(button("Sign in"));
  expect(host.querySelector("[role=alert]")?.textContent).toBe("Username or password is wrong.");
  expect(form.querySelector<HTMLInputElement>("input[name=password]")!.value).toBe("");
});

test("sign-in: a rate-limited attempt says to wait, not that the password is wrong", async () => {
  handler = (_, path) => {
    if (path === "/auth/me") return refused(401, "no session");
    if (path === "/auth/login") return refused(429, "too many attempts");
    return never();
  };
  await show(<App />);
  const form = host.querySelector("form")!;
  await type(form.querySelector<HTMLInputElement>("input[name=username]")!, "a");
  await type(form.querySelector<HTMLInputElement>("input[name=password]")!, "x");
  await click(button("Sign in"));
  expect(host.querySelector("[role=alert]")?.textContent).toContain("Too many attempts");
});

test("a 401 on a poll ends the session and returns to sign-in", async () => {
  handler = (_, path) => {
    if (path === "/auth/me") return { ...admin, csrf_token: "t" };
    if (path.startsWith("/summary")) return refused(401, "no session");
    return never();
  };
  await show(<App />);
  await tick(2000);
  expect(host.textContent).toContain("Your session ended. Sign in again.");
});

test("every status tag on the access table and timeline pairs an icon with a word", async () => {
  handler = (_, path) => {
    if (path.startsWith("/access-rules")) {
      return {
        version: 1,
        items: [
          rule({ id: 1, approved: true }),
          rule({ id: 2, approved: false }),
          rule({ id: 3, approved: false, change: "new" }),
          rule({ id: 4, approved: false, change: "changed" }),
          rule({ id: 5, approved: false, change: "removed" }),
        ],
      };
    }
    if (path.startsWith("/timeline")) return { buckets: [] };
    if (path.startsWith("/summary")) return never();
    return { items: [event("e1"), { ...event("e2"), decision: "block" }], next: null };
  };
  const expectIconAndWord = (nodes: Element[]) => {
    expect(nodes.length).toBeGreaterThan(0);
    for (const n of nodes) {
      expect(n.querySelector("svg.icon[aria-hidden='true']")).not.toBeNull();
      expect(n.textContent!.replace(/\s+/g, " ").trim()).toMatch(/[A-Za-z]{3}/);
    }
  };
  await show(<AccessTable me={admin} />);
  const access = [...host.querySelectorAll(".status")];
  expectIconAndWord(access);
  expect(access.map((n) => n.textContent!.trim())).toEqual(["Approved", "Needs approval", "New", "Changed", "Removed"]);
  await show(<Timeline me={admin} />);
  expectIconAndWord([...host.querySelectorAll(".tag")]);
  const words = [...host.querySelectorAll(".tag")].map((n) => n.textContent!.trim());
  expect(words).toEqual(expect.arrayContaining(Object.values(DECISION_INFO).map((d) => d.label)));
});

test("access table and timeline render without console warnings or errors", async () => {
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  handler = (_, path) =>
    path.startsWith("/access-rules")
      ? { version: 1, items: [rule({ approved: false, change: "new" })] }
      : path.startsWith("/timeline") ? { buckets: [] } : path.startsWith("/summary") ? never() : { items: [event("e1")], next: null };
  await show(<AccessTable me={admin} />);
  await show(<Timeline me={admin} />);
  expect(warn).not.toHaveBeenCalled();
  expect(error).not.toHaveBeenCalled();
});

test("access table controls are native buttons and checkboxes, so keyboard users reach them with Tab", async () => {
  handler = () => ({ version: 1, items: [rule({ approved: false })] });
  await show(<AccessTable me={admin} />);
  const box = host.querySelector<HTMLInputElement>('tbody input[type="checkbox"]')!;
  const edit = host.querySelector<HTMLButtonElement>("tbody button")!;
  expect(box.tagName).toBe("INPUT");
  expect(edit.tagName).toBe("BUTTON");
  expect(box.tabIndex).toBeGreaterThanOrEqual(0);
  expect(edit.tabIndex).toBeGreaterThanOrEqual(0);
});

test("4: a newly stored event is on screen within one second", async () => {
  let items = [event("u1")];
  handler = timelineHandler(() => ({ items, next: null }));
  await show(<Timeline me={admin} />);
  expect(host.querySelectorAll("tbody .link-btn")).toHaveLength(1);
  items = [event("u2"), event("u1")];
  await tick(1000);
  expect(host.querySelectorAll("tbody .link-btn")).toHaveLength(2);
});

// Sharing (#46). Texts follow docs/design.md section 7 (Sharing) and the corrected form in the ticket.
const share = (extra = {}) => ({
  id: "s1", type: "order", record_id: "o-42", user_id: "u-7", level: "read", expires_at: 1900000000, ...extra,
});
const labelled = (text: string) => {
  const label = [...host.querySelectorAll("label")].find((l) => l.textContent?.trim().startsWith(text));
  if (!label) throw new Error(`no label ${text}`);
  return (label.htmlFor ? document.getElementById(label.htmlFor) : label.querySelector("input, select")) as HTMLInputElement | HTMLSelectElement;
};
const formButton = () => {
  const found = host.querySelector<HTMLButtonElement>("form button[type=submit]");
  if (!found) throw new Error("no submit button in the share form");
  return found;
};

test("sharing: the list shows record and user as text, not markup", async () => {
  handler = (_, path) => (path === "/shares" ? { items: [share({ record_id: "<img src=x>" })] } : {});
  await show(<Shares me={admin} />);
  expect(host.querySelector("tbody img")).toBeNull();
  expect(host.textContent).toContain("<img src=x>");
  expect(host.textContent).toContain("u-7");
});

test("sharing: Withdraw asks for confirmation naming the record and user before it sends DELETE", async () => {
  handler = (_, path) => (path === "/shares" ? { items: [share()] } : {});
  await show(<Shares me={admin} />);
  await click(button("Withdraw"));
  expect(calls).not.toContain("DELETE /shares/s1");
  const dialog = host.querySelector("dialog, [role=dialog]");
  expect(dialog?.textContent).toContain("o-42");
  expect(dialog?.textContent).toContain("u-7");
  await click([...dialog!.querySelectorAll("button")].find((b) => b.textContent === "Withdraw")!);
  expect(calls).toContain("DELETE /shares/s1");
});

test("sharing: an empty list says Nothing is shared.", async () => {
  handler = (_, path) => (path === "/shares" ? { items: [] } : {});
  await show(<Shares me={admin} />);
  expect(host.textContent).toContain("Nothing is shared.");
});

test("sharing: a viewer sees Admin role required, with no New share or Withdraw control", async () => {
  const viewer = { ...admin, role: "viewer" as const };
  handler = (_, path) => (path === "/shares" ? new Response(JSON.stringify({ error: "admin role required" }), { status: 403 }) : {});
  await show(<Shares me={viewer} />);
  expect(host.textContent).toContain("Admin role required");
  const controls = [...host.querySelectorAll<HTMLElement>("form input, form select, form button, tbody button")];
  expect(controls.length).toBeGreaterThan(3);
  expect(controls.every((c) => (c as HTMLInputElement).disabled)).toBe(true);
});

test("sharing: the form sends the grantee's email, level, reason and expiry as unix seconds", async () => {
  let body: Record<string, unknown> | undefined;
  const base = globalThis.fetch;
  handler = (_, path) => (path === "/shares" ? { items: [] } : {});
  await show(<Shares me={admin} />);
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    if (init.method === "POST") body = JSON.parse(String(init.body));
    return base(url, init);
  });
  await type(labelled("Record type"), "order");
  await type(labelled("Record ID"), "o-1");
  await type(labelled("Grantee email (same company)"), "bob@example.com");
  await type(labelled("Level"), "update");
  await type(labelled("Reason (max"), "support ticket 9");
  await type(labelled("Expires"), "2027-06-01T10:00");
  await click(formButton());
  expect(calls).toContain("POST /shares");
  expect(body).toEqual({
    type: "order",
    id: "o-1",
    email: "bob@example.com",
    level: "update",
    reason: "support ticket 9",
    expires_at: Math.floor(new Date("2027-06-01T10:00").getTime() / 1000),
  });
});

test("sharing: a 404 on create reads as a message", async () => {
  handler = (method, path) => {
    if (method === "POST") return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
    return path === "/shares" ? { items: [] } : {};
  };
  await show(<Shares me={admin} />);
  await type(labelled("Record type"), "order");
  await type(labelled("Record ID"), "o-404");
  await type(labelled("Grantee email (same company)"), "nobody@example.com");
  await type(labelled("Reason (max"), "test");
  await type(labelled("Expires"), "2027-06-01T10:00");
  await click(formButton());
  expect(host.textContent).toContain("No such record or user in your company.");
});

test("sharing: the Sharing link sits between Access table and Audit and opens the sharing screen", async () => {
  window.location.hash = "#/sharing";
  handler = (_, path) => {
    if (path === "/auth/me") return { ...admin, csrf_token: "t" };
    if (path === "/shares") return { items: [] };
    if (path.startsWith("/summary")) return never();
    return never();
  };
  try {
    await show(<App />);
    const links = [...host.querySelectorAll("nav[aria-label='Main'] a")].map((a) => a.textContent);
    expect(links).toEqual(["Timeline", "Blocks", "Access table", "Sharing", "Audit"]);
    expect(host.querySelector("h1#shares-title")?.textContent).toBe("Sharing");
    expect(host.querySelector("a[href='#/sharing']")?.getAttribute("aria-current")).toBe("page");
  } finally {
    window.location.hash = "";
  }
});

test.each([
  ["no answer", () => Promise.reject(new TypeError("Failed to fetch"))],
  ["a gateway timeout", () => new Response("", { status: 504 })],
])("a mode switch or approval with %s is an unknown outcome, not 'Not saved'", async (_, lost) => {
  let reads = 0;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (init.method !== "GET") return lost();
    reads++;
    return json(url.endsWith("/settings") ? { mode: "alert", all_approved: true } : { version: 1, items: [rule({ approved: false })] });
  });
  await show(
    <>
      <ModeSwitch me={admin} />
      <AccessTable me={admin} />
    </>,
  );
  const unsure = () => [...host.querySelectorAll('[role="alert"]')].filter((a) => a.textContent!.startsWith("No answer"));

  await act(async () => host.querySelector<HTMLInputElement>('input[value="block"]')!.click());
  await act(async () => host.querySelector<HTMLButtonElement>("dialog.dialog .btn-danger")!.click());
  await tick();
  expect(unsure()).toHaveLength(1);

  await act(async () => host.querySelector<HTMLInputElement>('tbody input[type="checkbox"]')!.click());
  const before = reads;
  await act(async () => button("Approve selected (1)").click());
  await tick();
  expect(unsure()).toHaveLength(2);
  expect(reads).toBeGreaterThan(before);

  await act(async () => button("Edit").click());
  await act(async () => button("Save").click());
  await tick();
  expect(host.querySelector(".edit-form")).toBeNull();
  expect(unsure()).toHaveLength(2);
  expect(host.textContent).not.toContain("Not saved");
});

test.each([
  ["no answer", () => Promise.reject(new TypeError("Failed to fetch"))],
  ["a gateway timeout", () => new Response("", { status: 504 })],
])("model panel: training that got %s says the outcome is unknown and reloads the model state", async (_, lost) => {
  handler = (method) => (method === "POST" ? lost() : { status: "not_trained", counts: {} });
  await show(<LearningBadge me={admin} />);
  await click(host.querySelector(".learning-badge")!);
  const before = calls.length;
  await click(button("Train"));
  expect(host.querySelector('[role="alert"]')!.textContent).toContain("No answer from the server");
  expect(host.textContent).not.toContain("Not started");
  expect(calls.slice(before)).toContain("GET /learning");
});

test("drawer: verdict sentence, refusing check, next step and the current rule", async () => {
  handler = (_, path) =>
    path === "/guidance/reasons"
      ? { items: [{ code: "NOT_OWNER", suggestion: "Confirm the caller should reach this object." }] }
      : path === "/access-rules"
        ? { version: 1, items: [rule({ approved: false, object_refs: [{ type: "order", location: "path", name: "order_id" }] })] }
        : {
            ...detail, user_id: "u-1", operation: "GET /x", decision: "block", status: 403,
            reasons: ["NOT_OWNER"], messages: ["The object belongs to another user."], snapshot: { owner_match: false },
          };
  await show(<Drawer id="u1" me={admin} onClose={() => {}} />);
  for (const text of [
    "u-1 (customer) called GET /x. Refused with 403: The object belongs to another user.",
    "403, refused", "Ownership", "Confirm the caller should reach this object.",
    "order, path order_id", "unapproved draft", "The caller does not own the object",
  ]) expect(host.textContent).toContain(text);
});

test("a refused count and a user ID set the event filters", async () => {
  handler = (_, path) =>
    path.startsWith("/summary")
      ? { mode: "block", learning: "ready", totals: { allow: 1, flag: 0, would_block: 0, block: 2, revoke: 0 }, open_incidents: 0 }
      : path.startsWith("/timeline") ? { buckets: [] } : { items: [event("u1")], next: null };
  await show(<Timeline me={admin} />);
  await click(host.querySelector("button.count")!);
  expect(calls).toContain("GET /events?limit=50&decision=block");
  await click(host.querySelector(".user-btn")!);
  expect(calls).toContain("GET /events?limit=50&decision=block&user=u1");
  expect(host.querySelector("dialog.drawer")).toBeNull();
});

test("audit: View event on a refused request opens the event drawer", async () => {
  handler = (_, path) =>
    path === "/events/u1" ? detail
      : path.startsWith("/events?") ? { items: [event("u1")], next: null } : { revoked_sessions: [], locked_users: [] };
  await show(<Audit me={admin} />);
  await click(button("View event"));
  expect(host.querySelector("dialog.drawer")).not.toBeNull();
  expect(calls).toContain("GET /events/u1");
});

test("timeline: every refusal reason is written out, not only the first", async () => {
  handler = (_, path) =>
    path.startsWith("/events")
      ? { items: [{ ...event("u1"), reasons: ["NOT_OWNER", "RATE_LIMITED"], messages: ["The object belongs to another user.", "Too many requests."] }], next: null }
      : path.startsWith("/timeline") ? { buckets: [] } : { mode: "block", totals: {} };
  await show(<Timeline me={admin} />);
  expect(host.querySelector("tbody")!.textContent).toContain("The object belongs to another user.");
  expect(host.querySelector("tbody")!.textContent).toContain("Too many requests.");
});
