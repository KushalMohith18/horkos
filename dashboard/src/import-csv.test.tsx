// @vitest-environment jsdom
// CSV format for /ownership/import: header row, standard quoted fields, columns matched by name.
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import Import from "./pages/Import";
import type { Me } from "./types";

type Handler = (method: string, path: string, body?: unknown) => Response;
let handler: Handler;
const calls: { method: string; path: string; body?: unknown }[] = [];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const owner = { username: "owner", company: null, role: "api_owner" } as unknown as Me;

const OWNERS = "type,id,owner,company\norder,o-1,u-1,demo\n";
const USERS = "email,user_id,company\nann@example.com,u-1,demo\n";

let root: Root;
let host: HTMLElement;

async function settle() {
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
}

async function chooseFile(labelStart: string, content: string, name = "f.csv") {
  const label = [...host.querySelectorAll("label")].find((l) => l.textContent?.startsWith(labelStart))!;
  const input = label.querySelector<HTMLInputElement>('input[type="file"]')!;
  const file = new File([content], name, { type: "text/csv" });
  Object.defineProperty(input, "files", { value: [file], configurable: true });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
}

const button = (text: string) => [...host.querySelectorAll("button")].find((b) => b.textContent === text) as HTMLButtonElement;
const alertText = () => host.querySelector('[role="alert"]')?.textContent ?? "";

async function chooseBoth(users = USERS, owners = OWNERS) {
  await chooseFile("Users file", users, "users.csv");
  await chooseFile("Owners file", owners, "owners.csv");
}

beforeEach(() => {
  (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
  calls.length = 0;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const path = url.replace("/admin/v1", "");
    const body = init.body ? JSON.parse(init.body as string) : undefined;
    calls.push({ method: init.method as string, path, body });
    return handler(init.method as string, path, body);
  });
  host = document.body.appendChild(document.createElement("div"));
  root = createRoot(host);
  handler = () => json({ imported: 1, rejected: [] });
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function renderOwner() {
  await act(async () => root.render(<Import me={owner} />));
  await settle();
}

test("columns are matched by name in any order, extra columns are dropped, CRLF and blank lines and spaces are accepted", async () => {
  await renderOwner();
  await chooseBoth(
    "company, email ,extra,user_id\r\n\r\ndemo, ann@example.com ,x,u-1\r\n",
    "owner,company,id,type\r\nu-1,demo,o-1,order\r\n",
  );
  await act(async () => button("Preview").click());
  await settle();
  expect(calls).toHaveLength(1);
  expect(calls[0].body).toEqual({
    objects: [{ type: "order", id: "o-1", owner: "u-1", company: "demo" }],
    accounts: [{ email: "ann@example.com", user_id: "u-1", company: "demo" }],
  });
});

test("a file whose header lacks a required column is refused before any request, and Preview stays disabled", async () => {
  await renderOwner();
  await chooseBoth(USERS, "type,id,owner\norder,o-1,u-1\n");
  expect(alertText()).toContain("Owners file: the header must contain type, id, owner, company.");
  expect(button("Preview").disabled).toBe(true);
  expect(calls).toEqual([]);
});

test("a header-only file is refused, because each file needs at least one row", async () => {
  await renderOwner();
  await chooseFile("Users file", "email,user_id,company\n", "users.csv");
  expect(alertText()).toContain("Users file: needs a header row and at least one row.");
  expect(button("Preview").disabled).toBe(true);
  expect(calls).toEqual([]);
});

test("an empty file is refused, because the users and owners files are both required", async () => {
  await renderOwner();
  await chooseBoth(USERS, "");
  expect(alertText()).toContain("Owners file: needs a header row and at least one row.");
  expect(button("Preview").disabled).toBe(true);
  expect(calls).toEqual([]);
});

test("quoted fields keep commas and doubled quotes, and a preview only asks for a dry run", async () => {
  await renderOwner();
  await chooseBoth('"email","user_id",company\r\n "ann@example.com" ,"u,""1""",demo\r\n', 'type,id,owner,company\norder,"","u,1",demo\n');
  await act(async () => button("Preview").click());
  await settle();
  expect(calls).toHaveLength(1);
  expect(calls[0].path).toBe("/ownership/import?dry_run=1");
  expect(calls[0].body).toEqual({
    objects: [{ type: "order", id: "", owner: "u,1", company: "demo" }],
    accounts: [{ email: "ann@example.com", user_id: 'u,"1"', company: "demo" }],
  });
});

test.each([
  ["unclosed", '"ann@example.com,u-1,demo'],
  ["stray", 'ann@"example.com,u-1,demo'],
  ["text after the closing quote", '"ann"x,u-1,demo'],
])("a %s quote refuses the file before any request", async (_, line) => {
  await renderOwner();
  await chooseBoth(`email,user_id,company\n${line}\n`, OWNERS);
  expect(alertText()).toContain("Users file: line 2 has a stray or unclosed quote.");
  expect(button("Preview").disabled).toBe(true);
  expect(calls).toEqual([]);
});

test("a file over 1 MB is refused before it is read", async () => {
  await renderOwner();
  const big = "email,user_id,company\n" + "a@example.com,u-1,demo\n".repeat(60000);
  await chooseFile("Users file", big, "users.csv");
  expect(alertText()).toContain("Users file: the file is larger than 1 MB.");
  expect(calls).toEqual([]);
});
