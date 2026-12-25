// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Accounts from "./pages/Accounts";
import { onStepUp } from "./api";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refused = (error: string, status = 403) => json({ error }, status);
const account = (extra = {}) => ({ username: "u1", company: "demo", role: "viewer", disabled: false, ...extra });
// The API owner has no company (docs/contracts.md section 11).
const owner = { username: "owner", company: null, role: "api_owner" } as unknown as Me;
const admin: Me = { username: "a", company: "demo", role: "admin" };
const viewer: Me = { username: "v", company: "demo", role: "viewer" };

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render(me = owner) {
  await act(async () => root.render(<Accounts me={me} />));
  await settle();
}

// Sets a form field by the start of its label text, the way a user types into it.
function fill(values: Record<string, string>) {
  for (const [label, value] of Object.entries(values)) {
    const el = [...host.querySelectorAll("label")].find((l) => l.textContent?.startsWith(label))!;
    const input = el.querySelector("input, select") as HTMLInputElement;
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value")!.set!;
    setter.call(input, value);
    input.dispatchEvent(new Event(input.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
  }
}

// The row's button with this visible text; the row is found by the account name.
function rowButton(user: string, text: string) {
  const row = [...host.querySelectorAll("tbody tr")].find((tr) => tr.textContent?.includes(user))!;
  return [...row.querySelectorAll("button")].find((b) => b.textContent?.trim() === text);
}

// Confirm dialogs name the target; the confirm button sends the change.
async function confirmDialog(target: string, label: string) {
  expect(host.textContent).toContain(target);
  const confirm = [...host.querySelectorAll<HTMLButtonElement>("dialog button, [role=dialog] button")].find((b) => b.textContent === label)!;
  await act(async () => confirm.click());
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
  onStepUp(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("API owner sees every account with company, role and state", async () => {
  handler = () => json({ items: [account(), account({ username: "u2", role: "admin", disabled: true })] });
  await render();
  const headers = [...host.querySelectorAll("th")].map((th) => th.textContent);
  expect(headers).toEqual(expect.arrayContaining(["Username", "Company", "Role", "State"]));
  expect(host.textContent).toContain("u2");
  expect(calls[0]).toMatchObject({ method: "GET", path: "/accounts" });
});

test("company admin and viewer get no account list", async () => {
  handler = () => refused("API owner role required");
  await render(admin);
  expect(host.querySelector("table")).toBeNull();
  await act(async () => root.render(<Accounts me={viewer} />));
  await settle();
  expect(host.querySelector("table")).toBeNull();
});

test("the API owner's own row has no role or disable control", async () => {
  handler = () => json({ items: [account({ username: "owner", company: null, role: "api_owner" })] });
  await render();
  // Absent or disabled both count as no control.
  for (const text of ["Change role", "Disable"]) expect(rowButton("owner", text)?.disabled ?? true).toBe(true);
});

test("new account sends the chosen fields and shows the setup code once", async () => {
  const code = "K7m-Setup-9xQ";
  const logged = vi.spyOn(console, "log").mockImplementation(() => {});
  const errored = vi.spyOn(console, "error").mockImplementation(() => {});
  handler = (method) => (method === "POST" ? json({ username: "u3", company: "demo", role: "viewer", setup_code: code }, 201) : json({ items: [account()] }));
  await render();
  fill({ Username: "u3", Company: "demo", Role: "viewer" });
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  await settle();
  expect(calls.find((c) => c.method === "POST")).toMatchObject({
    path: "/accounts",
    body: { username: "u3", company: "demo", role: "viewer" },
  });
  expect(host.textContent).toContain(code);
  // A password must never reach the logs.
  expect(logged.mock.calls.flat().join(" ")).not.toContain(code);
  expect(errored.mock.calls.flat().join(" ")).not.toContain(code);
});

test("a taken name is shown and nothing else changes", async () => {
  handler = (method) => (method === "POST" ? refused("username is taken", 409) : json({ items: [account()] }));
  await render();
  fill({ Username: "u1", Company: "demo", Role: "viewer" });
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  await settle();
  expect(host.textContent).toContain("username is taken");
  expect(host.textContent).not.toMatch(/temporary password|setup code/i);
});

test("change role asks first, naming the account, then sends PATCH for that account", async () => {
  handler = (method) => (method === "PATCH" ? json({ username: "u1", company: "demo", role: "admin" }) : json({ items: [account()] }));
  await render();
  await act(async () => rowButton("u1", "Change role")!.click());
  await settle();
  expect(calls.some((c) => c.method === "PATCH")).toBe(false);
  fill({ Role: "admin" });
  await confirmDialog("u1", "Change role");
  expect(calls.find((c) => c.method === "PATCH")).toMatchObject({ path: "/accounts/u1", body: { role: "admin" } });
});

test("cancelling a role change does not change the role chosen for a new account", async () => {
  handler = (method) => (method === "POST" ? json({ username: "u3", company: "demo", role: "viewer", setup_code: "x" }, 201) : json({ items: [account()] }));
  await render();
  await act(async () => rowButton("u1", "Change role")!.click());
  await settle();
  await act(async () => [...host.querySelectorAll("button")].find((b) => b.textContent === "Cancel")!.click());
  await settle();
  fill({ Username: "u3", Company: "demo" });
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  await settle();
  expect(calls.find((c) => c.method === "POST")).toMatchObject({ body: { role: "viewer" } });
});

test("disable asks first, naming the account, then posts to its disable route", async () => {
  handler = (method) => (method === "POST" ? new Response(null, { status: 204 }) : json({ items: [account()] }));
  await render();
  await act(async () => rowButton("u1", "Disable")!.click());
  await settle();
  expect(calls.some((c) => c.path === "/accounts/u1/disable")).toBe(false);
  await confirmDialog("u1", "Disable");
  expect(calls.find((c) => c.path === "/accounts/u1/disable")?.method).toBe("POST");
});

test("reset shows the new temporary password once and posts to the reset route", async () => {
  const temp = "Temp-Reset-4420-Zz";
  handler = (method) => (method === "POST" ? json({ username: "u1", setup_code: temp }) : json({ items: [account()] }));
  await render();
  await act(async () => rowButton("u1", "Reset")!.click());
  await settle();
  await confirmDialog("u1", "Reset");
  expect(calls.find((c) => c.path === "/accounts/u1/reset")?.method).toBe("POST");
  expect(host.textContent).toContain(temp);
});

test("a fresh code is asked for and the refused create is sent once more after it is accepted", async () => {
  let refusals = 0;
  onStepUp(async () => true);
  handler = (method) => {
    if (method === "POST" && refusals++ === 0) return refused("fresh code required");
    if (method === "POST") return json({ username: "u3", company: "demo", role: "viewer", setup_code: "x" }, 201);
    return json({ items: [account()] });
  };
  await render();
  fill({ Username: "u3", Company: "demo", Role: "viewer" });
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  await settle();
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(2);
});

test("a cancelled fresh code leaves the form unchanged and says why", async () => {
  onStepUp(async () => false);
  handler = (method) => (method === "POST" ? refused("fresh code required") : json({ items: [account()] }));
  await render();
  fill({ Username: "u3", Company: "demo", Role: "viewer" });
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  await settle();
  expect(host.textContent).toContain("Not saved: a fresh code is needed.");
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
});
