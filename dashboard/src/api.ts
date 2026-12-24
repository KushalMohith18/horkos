// Same-origin client for the admin API (docs/contracts.md section 11).
// The CSRF token lives in memory only; it is refetched from /auth/me after a reload.

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

let staleCsrfHandler: (() => Promise<boolean>) | null = null;

// The handler re-reads the session; true means same user with a fresh token, so the refused write can be resent.
export function onStaleCsrf(handler: (() => Promise<boolean>) | null): void {
  staleCsrfHandler = handler;
}

let stepUpHandler: (() => Promise<boolean>) | null = null;

// The handler asks for a fresh code; true means the server accepted one, so the refused write can be resent.
export function onStepUp(handler: (() => Promise<boolean>) | null): void {
  stepUpHandler = handler;
}

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function onUnauthorized(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// Pages poll, so the server must be told when nobody is using them, or the idle expiry never fires.
const IDLE_AFTER = 60_000;
let lastInput = Date.now();
for (const type of ["pointerdown", "pointermove", "keydown", "wheel"]) {
  window.addEventListener(type, () => (lastInput = Date.now()), { capture: true, passive: true });
}

export async function api<T>(method: string, path: string, body?: unknown, retried = false): Promise<T> {
  if (import.meta.env.VITE_MOCK === "1") {
    const mock = await import("./mock");
    return mock.mockApi<T>(method, path, body);
  }

  const headers: Record<string, string> = {};
  let payload: BodyInit | undefined;
  if (body instanceof FormData) {
    payload = body; // the browser sets the multipart boundary
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  if (WRITE_METHODS.has(method.toUpperCase()) && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  if (method === "GET" && Date.now() - lastInput > IDLE_AFTER) headers["X-Horkos-Idle"] = "1";

  const response = await fetch("/admin/v1" + path, {
    method,
    headers,
    body: payload,
    credentials: "same-origin",
    // Reads must fail rather than hang. Writes are left alone: aborting one leaves its outcome unknown.
    signal: method === "GET" ? AbortSignal.timeout(10_000) : undefined,
  });

  if (!response.ok) {
    let message = "Request failed.";
    try {
      const data = (await response.json()) as { error?: unknown };
      if (typeof data.error === "string") message = data.error;
    } catch {
      // no JSON body; keep the generic message
    }
    // A wrong step-up code is not an ended session.
    if (response.status === 401 && path !== "/auth/login" && !(path === "/auth/step-up" && message === "code is wrong")) {
      csrfToken = null;
      unauthorizedHandler?.();
    }
    // Signing in again in another tab replaces the token. The server refused the write, so nothing was done yet.
    if (response.status === 403 && message === "csrf token missing or wrong" && !retried && staleCsrfHandler) {
      if (await staleCsrfHandler()) return api<T>(method, path, body, true);
      throw new ApiError(0, "Your session changed. Try again.");
    }
    if (response.status === 403 && message === "fresh code required" && !retried && stepUpHandler) {
      if (await stepUpHandler()) return api<T>(method, path, body, true);
      throw new ApiError(0, "a fresh code is needed.");
    }
    throw new ApiError(response.status, message);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}
