// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Import from "./pages/Import";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refused = (error: string, status = 403) => json({ error }, status);
const owner = { username: "owner", company: null, role: "api_owner" } as unknown as Me;
const admin: Me = { username: "a", company: "demo", role: "admin" };

// File format is an assumption (CSV with a header row, column names from docs/contracts.md section 11).
const OWNERS = "type,id,owner,company\norder,o-1,u-1,demo\n";
const USERS = "email,user_id,company\nann@example.com,u-1,demo\n";
const ownersFile = () => new File([OWNERS], "owners.csv", { type: "text/csv" });
const usersFile = () => new File([USERS], "users.csv", { type: "text/csv" });

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function render(me = owner) {
  await act(async () => root.render(<Import me={me} />));
  await settle();
}

async function chooseFile(labelStart: string, file: File) {
  const label = [...host.querySelectorAll("label")].find((l) => l.textContent?.startsWith(labelStart))!;
  const input = label.querySelector<HTMLInputElement>('input[type="file"]')!;
  Object.defineProperty(input, "files", { value: [file], configurable: true });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
}

const button = (text: string) => [...host.querySelectorAll("button")].find((b) => b.textContent === text) as HTMLButtonElement;

async function chooseBoth() {
  await chooseFile("Users file", usersFile());
  await chooseFile("Owners file", ownersFile());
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

test("preview sends the parsed files as a dry run, shows rejected rows, and writes nothing", async () => {
  handler = () => json({ imported: 1, rejected: [{ row: 2, reason: "record already has a mapping" }] });
  await render();
  await chooseBoth();
  await act(async () => button("Preview").click());
  await settle();
  expect(calls).toHaveLength(1);
  expect(calls[0]).toMatchObject({
    method: "POST",
    path: "/ownership/import?dry_run=1",
    body: {
      objects: [{ type: "order", id: "o-1", owner: "u-1", company: "demo" }],
      accounts: [{ email: "ann@example.com", user_id: "u-1", company: "demo" }],
    },
  });
  expect(host.textContent).toContain("record already has a mapping");
});

test("Import stays disabled until a preview of the same files, and is disabled again when a file changes", async () => {
  handler = () => json({ imported: 1, rejected: [] });
  await render();
  await chooseBoth();
  expect(button("Import").disabled).toBe(true);
  await act(async () => button("Preview").click());
  await settle();
  expect(button("Import").disabled).toBe(false);
  await chooseFile("Owners file", new File([OWNERS.replace("o-1", "o-9")], "owners.csv", { type: "text/csv" }));
  expect(button("Import").disabled).toBe(true);
  expect(calls.some((c) => c.path === "/ownership/import")).toBe(false);
});

test("Import sends the same rows without the dry run flag and reports the count", async () => {
  handler = () => json({ imported: 1, rejected: [] });
  await render();
  await chooseBoth();
  await act(async () => button("Preview").click());
  await settle();
  await act(async () => button("Import").click());
  await settle();
  const imports = calls.filter((c) => c.method === "POST");
  expect(imports).toHaveLength(2);
  expect(imports[1]).toMatchObject({ path: "/ownership/import", body: imports[0].body });
});

test("a refused preview keeps Import disabled and shows the reason", async () => {
  handler = () => refused("unknown company", 422);
  await render();
  await chooseBoth();
  await act(async () => button("Preview").click());
  await settle();
  expect(host.querySelector('[role="alert"]')).not.toBeNull();
  expect(button("Import").disabled).toBe(true);
});

test("a company admin cannot pick files or preview, and no request is sent", async () => {
  handler = () => refused("API owner role required");
  await render(admin);
  for (const input of host.querySelectorAll<HTMLInputElement>('input[type="file"]')) expect(input.disabled).toBe(true);
  expect(button("Preview")?.disabled ?? true).toBe(true);
  expect(calls).toEqual([]);
});

test("rows the real import rejects stay visible after it, with the reason", async () => {
  handler = (_method, path) =>
    path.startsWith("/ownership/import?dry_run=1")
      ? json({ imported: 1, rejected: [] })
      : json({ imported: 0, rejected: [{ row: { type: "order", id: "o-1" }, reason: "claimed after the preview" }] });
  await render();
  await chooseBoth();
  await act(async () => button("Preview").click());
  await settle();
  await act(async () => button("Import").click());
  await settle();
  expect(host.textContent).toContain("0 rows imported. 1 rejected.");
  expect(host.textContent).toContain("claimed after the preview");
});
