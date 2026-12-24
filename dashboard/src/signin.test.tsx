// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import App from "./App";
import Login from "./pages/Login";
import { StepUp } from "./pages/Account";
import { api, onStepUp, onUnauthorized } from "./api";

const calls: [string, unknown][] = [];
let replies: Record<string, unknown[]> = {};
let root: Root;
let host: HTMLElement;

const refused = (status: number, error: string) => new Response(JSON.stringify({ error }), { status });
const session = { username: "a", company: "demo", role: "admin", csrf_token: "t" };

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
    calls.push([path, init.body ? JSON.parse(init.body as string) : undefined]);
    // Pages behind the sign-in poll other paths: those never answer.
    if (!(path in replies)) return new Promise<Response>(() => {});
    const body = replies[path].shift() ?? refused(401, "unauthorized");
    return body instanceof Response ? body : new Response(JSON.stringify(body), { status: 200 });
  });
  host = document.body.appendChild(document.createElement("div"));
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  onStepUp(null);
  onUnauthorized(null);
  vi.unstubAllGlobals();
});

const settle = () => act(() => new Promise<void>((done) => setTimeout(done, 20)));
const input = (name: string) => host.querySelector<HTMLInputElement>(`input[name=${name}]`)!;
const button = (text: string) => [...host.querySelectorAll("button")].find((b) => b.textContent === text)!;

async function fill(values: Record<string, string>) {
  for (const [name, value] of Object.entries(values)) input(name).value = value;
  await act(async () => host.querySelector("form")!.requestSubmit());
  await settle();
}

test("first sign-in: new password with setup code, enrolment, recovery codes, then signed in", async () => {
  replies = {
    "/auth/login": [{ next: "password" }],
    "/auth/password": [{ next: "enroll" }],
    "/auth/mfa/enroll": [{ secret: "ABC234" }],
    "/auth/mfa/enroll/confirm": [refused(401, "code is wrong"), { ...session, recovery_codes: ["aaaaa-bbbbb"] }],
  };
  const signedIn = vi.fn();
  act(() => root.render(<Login sessionEnded={false} onSignedIn={signedIn} />));
  await fill({ username: "a", password: "seeded" });
  await fill({ setup_code: "s", new_password: "one-long-password", repeat: "different-password" });
  expect(host.querySelector("[role=alert]")!.textContent).toBe("The two passwords do not match.");
  await fill({ setup_code: "s", new_password: "one-long-password", repeat: "one-long-password" });
  expect(host.textContent).toContain("ABC234");
  await fill({ code: "000000" });
  expect(host.querySelector("[role=alert]")!.textContent).toBe("That code is not valid.");
  await fill({ code: "123456" });
  expect(host.textContent).toContain("aaaaa-bbbbb");
  expect(signedIn).not.toHaveBeenCalled();
  act(() => host.querySelector<HTMLInputElement>("input[type=checkbox]")!.click());
  await fill({});
  expect(signedIn).toHaveBeenCalledWith({ username: "a", company: "demo", role: "admin" }, "t");
  expect(calls[1]).toEqual(["/auth/password", { new_password: "one-long-password", setup_code: "s" }]);
  expect(localStorage.length + sessionStorage.length).toBe(0);
});

test("later sign-in with a recovery code; an expired pending sign-in goes back to the password", async () => {
  replies = {
    "/auth/login": [{ next: "verify" }, { next: "verify" }],
    "/auth/mfa/verify": [refused(401, "sign in again"), session],
  };
  const signedIn = vi.fn();
  act(() => root.render(<Login sessionEnded={false} onSignedIn={signedIn} />));
  await fill({ username: "a", password: "p" });
  await fill({ code: "123456" });
  expect(host.textContent).toContain("Your sign-in timed out. Sign in again.");
  await fill({ username: "a", password: "p" });
  act(() => button("Use a recovery code instead").click());
  await fill({ recovery_code: "aaaaa-bbbbb" });
  expect(calls[calls.length - 1]).toEqual(["/auth/mfa/verify", { recovery_code: "aaaaa-bbbbb" }]);
  expect(signedIn).toHaveBeenCalled();
});

test("a write refused for a fresh code is sent once more after step-up; a cancel sends nothing", async () => {
  replies = { "/x": [refused(403, "fresh code required"), { ok: 1 }, refused(403, "fresh code required")] };
  onStepUp(async () => true);
  expect(await api("POST", "/x", {})).toEqual({ ok: 1 });
  onStepUp(async () => false);
  await expect(api("POST", "/x", {})).rejects.toThrow("a fresh code is needed.");
  expect(calls).toHaveLength(3);
});

test("a wrong step-up code keeps the session and the dialog", async () => {
  replies = { "/auth/step-up": [refused(401, "code is wrong"), new Response(null, { status: 204 })] };
  const ended = vi.fn();
  const done = vi.fn();
  onUnauthorized(ended);
  act(() => root.render(<StepUp onDone={done} />));
  const enter = async () => {
    const field = host.querySelector("input")!;
    act(() => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(field, "123456");
      field.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await act(async () => host.querySelector("form")!.requestSubmit());
    await settle();
  };
  await enter();
  expect(host.querySelector("[role=alert]")!.textContent).toBe("That code is not valid.");
  expect(ended).not.toHaveBeenCalled();
  await enter();
  expect(done).toHaveBeenCalledWith(true);
});

test("the user name opens change password, and success signs out", async () => {
  replies = { "/auth/me": [session, session, session], "/auth/password": [new Response(null, { status: 204 })] };
  act(() => root.render(<App />));
  await settle();
  act(() => (host.querySelector('[title="Change password"]') as HTMLElement).click());
  const fields = [...host.querySelectorAll<HTMLInputElement>("dialog input[type=password]")];
  fields.forEach((field, i) => act(() => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!
      .call(field, i ? "a-brand-new-password" : "the-current-password");
    field.dispatchEvent(new Event("input", { bubbles: true }));
  }));
  await act(async () => fields[0].form!.requestSubmit());
  await settle();
  expect(host.textContent).toContain("Your session ended. Sign in again.");
});

test("reads are marked idle only after a minute without input", async () => {
  const sent: (string | undefined)[] = [];
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
    sent.push((init.headers as Record<string, string>)["X-Horkos-Idle"]);
    return new Response("{}", { status: 200 });
  });
  const now = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 120_000);
  await api("GET", "/summary");
  window.dispatchEvent(new Event("keydown"));
  await api("GET", "/summary");
  now.mockRestore();
  expect(sent).toEqual(["1", undefined]);
});
