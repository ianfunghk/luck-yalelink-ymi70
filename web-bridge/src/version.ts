/**
 * Build identity, so the footer can show which build is *running* and the
 * service worker can tell when a *newer* build has been downloaded.
 *
 * ``__APP_VERSION__`` is replaced at build time by ``vite.config.ts`` with the
 * ``version`` field of ``package.json`` — one place to bump, and the number in
 * the footer and the test below both follow.
 */
export const APP_VERSION: string = __APP_VERSION__;

/**
 * Call ``onReady`` once a service worker for ``reg`` has finished installing
 * *and* this page is already controlled by an older worker — i.e. a newer
 * build is cached and a reload would pick it up.  Stays silent on the very
 * first install (no controller yet) and when the build did not change.
 *
 * Returns a function that stops watching.
 */
export function waitForUpdate(reg: ServiceWorkerRegistration, onReady: () => void): () => void {
  let cancelled = false;
  let fired = false;

  const check = (worker: ServiceWorker | null): void => {
    if (cancelled || fired || !worker) return;
    if (worker.state === "installed" && navigator.serviceWorker.controller) {
      fired = true;
      onReady();
    }
  };

  const watched = new Set<ServiceWorker>();
  const onStateChange = (event: Event): void => check(event.target as ServiceWorker | null);

  const watch = (worker: ServiceWorker | null): void => {
    if (!worker || watched.has(worker)) return;
    watched.add(worker);
    worker.addEventListener("statechange", onStateChange);
    check(worker);
  };

  const onUpdateFound = (): void => watch(reg.installing);

  reg.addEventListener("updatefound", onUpdateFound);
  // A worker may already be installing, or already done (waiting), when we
  // start watching — pick both up.
  watch(reg.installing);
  watch(reg.waiting);

  return () => {
    cancelled = true;
    reg.removeEventListener("updatefound", onUpdateFound);
    for (const worker of watched) worker.removeEventListener("statechange", onStateChange);
  };
}
