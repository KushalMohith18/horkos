// @vitest-environment jsdom
// Issue #65: the Blocks screen lists revoked sessions and locked users from GET /blocks (contracts.md section 11)
// and unblocks them with a reason. Proves the list, the states, the viewer limit and the unblock requests.
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Blocks from "./pages/Blocks";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refused = () => json({ error: "admin role required" }, 403);
const now = 1798000000;
const blocks = (extra = {}) => ({
  revoked_sessions: [{ session_ref: "sess-ref-1", user_id: "user-2", reason: "NOT_OWNER", since: now - 600, until: now + 3000 }],
  locked_users: [{ user_id: "user-5", reason: "BURST", since: now - 120, until: now + 900 }],
  ...extra,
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
  await act(async () => root.render(<Blocks me={me} />));
  await settle();
}

const button = (label: string) => [...host.querySelectorAll("button")].find((b) => b.textContent === label) as HTMLButtonElement | undefined;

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

test("lists revoked sessions and locked users with user, reason and time", async () => {
  handler = () => json(blocks());
  await render();
  const text = host.textContent ?? "";
  expect(text).toContain("Revoked sessions");
  expect(text).toContain("Locked users");
  expect(text).toContain("user-2");
  expect(text).toContain("NOT_OWNER");
  expect(text).toContain("user-5");
  expect(text).toContain("BURST");
  // Each row has a since and until time cell.
  expect(host.querySelectorAll("time").length).toBe(4);
});

test("an empty answer says nothing is blocked and shows no tables", async () => {
  handler = () => json({ revoked_sessions: [], locked_users: [] });
  await render();
  expect(host.textContent).toContain("Nothing is blocked.");
  expect(host.querySelector("table")).toBeNull();
});

test("first load shows a skeleton, not an empty state", async () => {
  handler = () => new Promise<Response>(() => {});
  await render();
  expect(host.textContent).toContain("Loading blocks...");
  expect(host.textContent).not.toContain("Nothing is blocked.");
});

test("a failed load shows the error with Retry, and Retry asks again", async () => {
  handler = () => json({ error: "boom" }, 500);
  await render();
  expect(host.textContent).toContain("Could not load blocks.");
  const before = calls.length;
  handler = () => json(blocks());
  await act(async () => button("Retry")!.click());
  await settle();
  expect(calls.length).toBeGreaterThan(before);
  expect(host.textContent).toContain("user-5");
});

test("text from the server renders as text, never as markup", async () => {
  handler = () => json(blocks({ revoked_sessions: [{ session_ref: "x", user_id: "<img src=x onerror=alert(1)>", reason: "<b>bold</b>", since: now, until: now + 1 }], locked_users: [] }));
  await render();
  expect(host.querySelector("img")).toBeNull();
  expect(host.querySelector("b")).toBeNull();
  expect(host.textContent).toContain("<b>bold</b>");
});

test("viewer sees the admin role message and every Unblock control is disabled", async () => {
  handler = () => json(blocks());
  await render(viewer);
  expect(host.textContent).toContain("Admin role required");
  const unblocks = [...host.querySelectorAll("table button")].filter((b) => b.textContent === "Unblock");
  expect(unblocks.length).toBe(2);
  expect(unblocks.every((b) => b.disabled)).toBe(true);
});

test("unblock session needs a reason before Confirm works, then posts the trimmed reason to its own path", async () => {
  handler = (method) => (method === "POST" ? new Response(null, { status: 204 }) : json(blocks()));
  await render();
  await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label="Unblock session of user user-2"]')!.click());
  await settle();
  const confirm = [...host.querySelectorAll("dialog button")].find((b) => b.textContent === "Unblock") as HTMLButtonElement;
  expect(confirm.disabled).toBe(true);
  expect(calls.some((c) => c.method === "POST")).toBe(false);

  const textarea = host.querySelector("dialog textarea") as HTMLTextAreaElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  setter.call(textarea, "  false alarm  ");
  textarea.dispatchEvent(new Event("input", { bubbles: true }));
  await settle();
  await act(async () => confirm.click());
  await settle();

  const post = calls.find((c) => c.method === "POST");
  expect(post?.path).toBe("/sessions/sess-ref-1/unblock");
  expect(post?.body).toEqual({ reason: "false alarm" });
  expect(host.textContent).toContain("Unblocked.");
});

test("unblock user posts to the user path and encodes the id", async () => {
  handler = (method) => (method === "POST" ? new Response(null, { status: 204 }) : json(blocks({ revoked_sessions: [] })));
  await render();
  await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label="Unblock user user-5"]')!.click());
  await settle();
  const textarea = host.querySelector("dialog textarea") as HTMLTextAreaElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  setter.call(textarea, "checked with customer");
  textarea.dispatchEvent(new Event("input", { bubbles: true }));
  await settle();
  await act(async () => ([...host.querySelectorAll("dialog button")].find((b) => b.textContent === "Unblock") as HTMLButtonElement).click());
  await settle();
  expect(calls.find((c) => c.method === "POST")?.path).toBe("/users/user-5/unblock");
});

test("a 404 on unblock says the block no longer exists and reloads the list", async () => {
  handler = (method) => (method === "POST" ? json({ error: "not found" }, 404) : json(blocks()));
  await render();
  await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label="Unblock user user-5"]')!.click());
  await settle();
  const textarea = host.querySelector("dialog textarea") as HTMLTextAreaElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  setter.call(textarea, "reason");
  textarea.dispatchEvent(new Event("input", { bubbles: true }));
  await settle();
  await act(async () => ([...host.querySelectorAll("dialog button")].find((b) => b.textContent === "Unblock") as HTMLButtonElement).click());
  await settle();
  expect(host.textContent).toContain("This block no longer exists.");
  expect(calls[calls.length - 1].method).toBe("GET");
});

test("a gateway timeout on unblock is an unknown outcome, not a failure", async () => {
  handler = (method) => (method === "POST" ? json({ error: "timeout" }, 504) : json(blocks()));
  await render();
  await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label="Unblock user user-5"]')!.click());
  await settle();
  const textarea = host.querySelector("dialog textarea") as HTMLTextAreaElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  setter.call(textarea, "reason");
  textarea.dispatchEvent(new Event("input", { bubbles: true }));
  await settle();
  await act(async () => ([...host.querySelectorAll("dialog button")].find((b) => b.textContent === "Unblock") as HTMLButtonElement).click());
  await settle();
  expect(host.textContent).toContain("No answer from the server.");
  expect(host.textContent).not.toContain("Unblocked.");
});
