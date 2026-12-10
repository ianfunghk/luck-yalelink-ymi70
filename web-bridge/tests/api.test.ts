/**
 * ``src/api.ts`` — the bridge client against a stubbed ``fetch``: bearer
 * header, timeout, and the error → ``kind`` mapping the UI translates.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { BridgeApiError, health, lock, lockStatus, unlock } from "../src/api";

const EP = "https://bridge.example:8787";
const TOKEN = "secret-token-value";

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("health", () => {
  it("GETs /api/health without a token and parses it", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, { ok: true, server: "yalelink-bridge", version: 1, key_mode: "server" }));
    vi.stubGlobal("fetch", fetchMock);
    const h = await health(EP);
    expect(h).toEqual({ ok: true, server: "yalelink-bridge", version: 1, key_mode: "server" });
    const [url, init] = fetchMock.mock.calls[0]! as [string, RequestInit];
    expect(url).toBe(`${EP}/api/health`);
    expect(init.method).toBe("GET");
    expect((init.headers as Record<string, string> | undefined)?.Authorization).toBeUndefined();
    expect(init.cache).toBe("no-store");
    expect(init.credentials).toBe("omit");
  });

  it("a non-bridge page is reported as 'server', not thrown as a parse error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>not us</html>", { status: 200 })));
    await expect(health(EP)).rejects.toMatchObject({ kind: "server", message: "not a yalelink bridge" });
  });

  it("a 401 from health (some other service) maps to unauthorized", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(401, { error: "nope" })));
    await expect(health(EP)).rejects.toMatchObject({ kind: "unauthorized", status: 401 });
  });
});

describe("lockStatus / unlock / lock", () => {
  it("sends the token as a Bearer header, never in the URL", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, { ok: true, locked: true, dry_run: false }));
    vi.stubGlobal("fetch", fetchMock);
    const res = await lockStatus(EP, TOKEN);
    expect(res.locked).toBe(true);
    const [url, init] = fetchMock.mock.calls[0]! as [string, RequestInit];
    expect(url).toBe(`${EP}/api/status`);
    expect(url).not.toContain(TOKEN);
    expect((init.headers as Record<string, string>).Authorization).toBe(`Bearer ${TOKEN}`);
    expect(init.method).toBe("GET");
  });

  it("unlock POSTs /api/unlock and lock POSTs /api/lock", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(200, { ok: true, locked: false, dry_run: true }))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true, locked: true, dry_run: true }));
    vi.stubGlobal("fetch", fetchMock);
    expect(await unlock(EP, TOKEN)).toEqual({ ok: true, locked: false, dry_run: true });
    expect(await lock(EP, TOKEN)).toEqual({ ok: true, locked: true, dry_run: true });
    expect((fetchMock.mock.calls[0] as [string, RequestInit])[0]).toBe(`${EP}/api/unlock`);
    expect((fetchMock.mock.calls[0] as [string, RequestInit])[1].method).toBe("POST");
    expect((fetchMock.mock.calls[1] as [string, RequestInit])[0]).toBe(`${EP}/api/lock`);
  });

  it("a trailing slash on the endpoint is tolerated", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, { ok: true, locked: true }));
    vi.stubGlobal("fetch", fetchMock);
    await lockStatus(`${EP}/`, TOKEN);
    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(`${EP}/api/status`);
  });

  it("maps 401 → unauthorized", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(401, { ok: false, error: "unauthorized" })));
    await expect(unlock(EP, "wrong")).rejects.toMatchObject({ kind: "unauthorized", status: 401 });
  });

  it("maps 429 → rate and extracts the retry seconds", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(429, { ok: false, error: "rate limited; retry in 14s" })));
    const err: BridgeApiError = await unlock(EP, TOKEN).then(
      () => {
        throw new Error("should have rejected");
      },
      (e: unknown) => e as BridgeApiError,
    );
    expect(err).toBeInstanceOf(BridgeApiError);
    expect(err.kind).toBe("rate");
    expect(err.retryAfter).toBe(14);
  });

  it("429 without a number still maps to rate", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(429, { ok: false, error: "slow down" })));
    await expect(unlock(EP, TOKEN)).rejects.toMatchObject({ kind: "rate", retryAfter: null });
  });

  it("maps a jammed bolt (502 'did not move') → jam", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(502, { ok: false, error: "command ACKed but the bolt did not move" })));
    await expect(unlock(EP, TOKEN)).rejects.toMatchObject({ kind: "jam", status: 502 });
  });

  it("a 502 that is not a jam is still 'lock' (the lock answered, but wrongly)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(502, { ok: false, error: "lock rejected authentication (SKr no longer valid — re-register)" })));
    await expect(lock(EP, TOKEN)).rejects.toMatchObject({ kind: "lock", status: 502 });
  });

  it("maps 504 → lock (timeout on the server side)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(504, { ok: false, error: "lock still busy after 240s" })));
    await expect(lock(EP, TOKEN)).rejects.toMatchObject({ kind: "lock", status: 504 });
  });

  it("maps 500 → server", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(500, { ok: false, error: "lock address not configured" })));
    await expect(lockStatus(EP, TOKEN)).rejects.toMatchObject({ kind: "server", status: 500 });
  });

  it("a non-JSON error body still carries the status", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("Bad Gateway", { status: 502 })));
    await expect(lockStatus(EP, TOKEN)).rejects.toMatchObject({ kind: "lock", status: 502, message: "HTTP 502" });
  });

  it("a 2xx with ok:false is never reported as success", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(200, { ok: false, error: "weird" })));
    await expect(unlock(EP, TOKEN)).rejects.toMatchObject({ kind: "lock", message: "weird" });
  });

  it("a network failure maps to network", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(lockStatus(EP, TOKEN)).rejects.toMatchObject({ kind: "network" });
  });

  it("aborting after the deadline maps to timeout", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            const e = new Error("aborted");
            e.name = "AbortError";
            reject(e);
          });
        }),
      ),
    );
    // Attach the assertion *before* the abort timer runs: a rejection that is
    // only handled a tick later is reported by Vitest as an unhandled error,
    // which fails the whole run even though every test passed.
    const outcome = expect(unlock(EP, TOKEN)).rejects.toMatchObject({ kind: "timeout" });
    // Let the request start, then run the abort timer.
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(250_000);
    await outcome;
  });
});
