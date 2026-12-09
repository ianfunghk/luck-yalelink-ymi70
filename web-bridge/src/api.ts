/**
 * Client for the JSON API of ``yale_server.py`` — the only module in this app
 * that touches the network.
 *
 * Every call sends the admin token as ``Authorization: Bearer`` (never in a
 * URL), times out, and turns every failure into a ``BridgeApiError`` with a
 * ``kind`` the UI can translate.
 */

export type ErrorKind = "network" | "timeout" | "unauthorized" | "rate" | "lock" | "jam" | "server" | "cors";

export class BridgeApiError extends Error {
  constructor(
    public readonly kind: ErrorKind,
    message: string,
    public readonly status: number | null = null,
    /** Seconds the server asked us to wait (429), when it said so. */
    public readonly retryAfter: number | null = null,
  ) {
    super(message);
    this.name = "BridgeApiError";
  }
}

export interface Health {
  ok: true;
  server: string;
  version: number;
  key_mode: string;
}

export interface LockState {
  ok: boolean;
  /** true = locked, false = unlocked, null = unknown / not asked. */
  locked: boolean | null;
  dry_run?: boolean;
  error?: string;
}

/** The server's own worst case is ~240 s (BLE scan + connect + handshake + motor). */
export const REQUEST_TIMEOUT_MS = 250_000;
/** Health needs no BLE, so it should answer at once. */
export const HEALTH_TIMEOUT_MS = 10_000;

function join(endpoint: string, path: string): string {
  return `${endpoint.replace(/\/+$/, "")}${path}`;
}

async function request<T>(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal, cache: "no-store", credentials: "omit" });
  } catch (err) {
    // fetch() rejects with TypeError for a network failure *and* for a CORS
    // rejection — the two are indistinguishable from script.  The abort we
    // triggered ourselves is a DOMException in browsers and a plain Error with
    // ``name === "AbortError"`` elsewhere; accept both.
    const aborted = (err instanceof DOMException && err.name === "AbortError") || (err instanceof Error && err.name === "AbortError");
    if (aborted) {
      throw new BridgeApiError("timeout", `no answer within ${Math.round(timeoutMs / 1000)} s`);
    }
    throw new BridgeApiError("network", err instanceof Error ? err.message : String(err));
  } finally {
    clearTimeout(timer);
  }
}

async function readError(res: Response): Promise<{ message: string; retryAfter: number | null }> {
  let message = `HTTP ${res.status}`;
  let retryAfter: number | null = null;
  try {
    const body = (await res.json()) as { error?: unknown };
    if (typeof body.error === "string") message = body.error;
  } catch {
    /* not JSON — keep the status line */
  }
  const m = /retry in (\d+)s/i.exec(message);
  if (m) retryAfter = Number(m[1]);
  return { message, retryAfter };
}

/** Classify a failed response by its status (and, for a jam, its message). */
function kindFor(status: number, message: string): ErrorKind {
  if (status === 401) return "unauthorized";
  if (status === 429) return "rate";
  if (status === 502 && /did not move/i.test(message)) return "jam";
  if (status === 502 || status === 504) return "lock";
  return "server";
}

/** ``GET /api/health`` — no token.  Tells a wrong URL from a wrong token. */
export async function health(endpoint: string): Promise<Health> {
  const res = await request(join(endpoint, "/api/health"), { method: "GET" }, HEALTH_TIMEOUT_MS);
  if (!res.ok) {
    const { message } = await readError(res);
    throw new BridgeApiError(kindFor(res.status, message), message, res.status);
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new BridgeApiError("server", "not a yalelink bridge", res.status);
  }
  const h = body as Partial<Health>;
  if (h.ok !== true || typeof h.server !== "string" || typeof h.version !== "number") {
    throw new BridgeApiError("server", "not a yalelink bridge", res.status);
  }
  return h as Health;
}

export async function lockStatus(endpoint: string, token: string): Promise<LockState> {
  const res = await request(
    join(endpoint, "/api/status"),
    { method: "GET", headers: { Authorization: `Bearer ${token}` } },
    REQUEST_TIMEOUT_MS,
  );
  if (!res.ok) {
    const { message, retryAfter } = await readError(res);
    throw new BridgeApiError(kindFor(res.status, message), message, res.status, retryAfter);
  }
  return (await res.json()) as LockState;
}

export async function unlock(endpoint: string, token: string): Promise<LockState> {
  return setState(endpoint, token, false);
}

export async function lock(endpoint: string, token: string): Promise<LockState> {
  return setState(endpoint, token, true);
}

async function setState(endpoint: string, token: string, locked: boolean): Promise<LockState> {
  const res = await request(
    join(endpoint, locked ? "/api/lock" : "/api/unlock"),
    { method: "POST", headers: { Authorization: `Bearer ${token}` } },
    REQUEST_TIMEOUT_MS,
  );
  if (!res.ok) {
    const { message, retryAfter } = await readError(res);
    throw new BridgeApiError(kindFor(res.status, message), message, res.status, retryAfter);
  }
  const body = (await res.json()) as LockState;
  if (body.ok !== true) {
    // Defensive: a 2xx with ok=false must never read as success.
    throw new BridgeApiError("lock", body.error ?? "the bolt did not move", res.status);
  }
  return body;
}
