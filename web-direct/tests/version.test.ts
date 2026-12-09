/**
 * ``src/version.ts`` — the footer's build identity and the update wait.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import pkg from "../package.json";
import { APP_VERSION, waitForUpdate } from "../src/version";

/** A minimal stand-in for the pieces of ServiceWorkerRegistration we touch. */
interface FakeRegistration extends EventTarget {
  installing: ServiceWorker | null;
  waiting: ServiceWorker | null;
}

function fakeRegistration(initial: Partial<FakeRegistration> = {}): FakeRegistration {
  return Object.assign(new EventTarget(), { installing: null, waiting: null, ...initial });
}

interface FakeWorker extends EventTarget {
  state: ServiceWorkerState;
}

function fakeWorker(state: ServiceWorkerState): FakeWorker {
  return Object.assign(new EventTarget(), { state });
}

/** Move a worker to ``state`` the way the browser does: by firing statechange. */
function transition(worker: FakeWorker, state: ServiceWorkerState): void {
  worker.state = state;
  worker.dispatchEvent(new Event("statechange"));
}

describe("APP_VERSION", () => {
  it("is the semver from package.json, injected at build time", () => {
    expect(APP_VERSION).toBe(pkg.version);
    expect(APP_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

describe("waitForUpdate()", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function withController(hasController: boolean): void {
    vi.stubGlobal("navigator", { serviceWorker: { controller: hasController ? {} : null } });
  }

  it("does nothing while the new worker is only installing", () => {
    withController(true);
    const onReady = vi.fn();
    const reg = fakeRegistration();
    waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    const worker = fakeWorker("installing");
    reg.installing = worker as unknown as ServiceWorker;
    reg.dispatchEvent(new Event("updatefound"));
    transition(worker, "installing");
    expect(onReady).not.toHaveBeenCalled();
  });

  it("fires when the new worker is installed and an older one controls the page", () => {
    withController(true);
    const onReady = vi.fn();
    const reg = fakeRegistration();
    waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    const worker = fakeWorker("installing");
    reg.installing = worker as unknown as ServiceWorker;
    reg.dispatchEvent(new Event("updatefound"));
    transition(worker, "installed");
    expect(onReady).toHaveBeenCalledTimes(1);
  });

  it("stays silent on the very first install (nothing controls the page yet)", () => {
    withController(false);
    const onReady = vi.fn();
    const reg = fakeRegistration();
    waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    const worker = fakeWorker("installing");
    reg.installing = worker as unknown as ServiceWorker;
    reg.dispatchEvent(new Event("updatefound"));
    transition(worker, "installed");
    expect(onReady).not.toHaveBeenCalled();
  });

  it("picks up a worker that was already installing when we started watching", () => {
    withController(true);
    const onReady = vi.fn();
    const worker = fakeWorker("installing");
    const reg = fakeRegistration({ installing: worker as unknown as ServiceWorker });
    waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    transition(worker, "installed");
    expect(onReady).toHaveBeenCalledTimes(1);
  });

  it("picks up a worker that already finished (waiting) before we started watching", () => {
    withController(true);
    const onReady = vi.fn();
    const reg = fakeRegistration({ waiting: fakeWorker("installed") as unknown as ServiceWorker });
    waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    expect(onReady).toHaveBeenCalledTimes(1);
  });

  it("fires at most once", () => {
    withController(true);
    const onReady = vi.fn();
    const reg = fakeRegistration();
    waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    const worker = fakeWorker("installing");
    reg.installing = worker as unknown as ServiceWorker;
    reg.dispatchEvent(new Event("updatefound"));
    transition(worker, "installed");
    transition(worker, "activated");
    expect(onReady).toHaveBeenCalledTimes(1);
  });

  it("stops listening after cancel()", () => {
    withController(true);
    const onReady = vi.fn();
    const reg = fakeRegistration();
    const cancel = waitForUpdate(reg as unknown as ServiceWorkerRegistration, onReady);
    cancel();
    const worker = fakeWorker("installing");
    reg.installing = worker as unknown as ServiceWorker;
    reg.dispatchEvent(new Event("updatefound"));
    transition(worker, "installed");
    expect(onReady).not.toHaveBeenCalled();
  });
});
