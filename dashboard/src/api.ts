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

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function onUnauthorized(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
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
    if (response.status === 401 && path !== "/auth/login") {
      csrfToken = null;
      unauthorizedHandler?.();
    }
    throw new ApiError(response.status, message);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}
