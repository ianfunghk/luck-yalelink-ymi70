/**
 * yalelink-web-bridge service worker — a tiny, dependency-free precache.
 *
 * Only the app *shell* is cached so the installed PWA starts offline.  Every
 * request to the bridge server is made by the page itself with ``fetch`` and
 * carries a bearer token; the worker never sees, stores or caches it.
 * ``vite-plugin-pwa`` in ``injectManifest`` mode replaces ``self.__WB_MANIFEST``
 * with the hashed build file list, so cache-busting is automatic.
 */
const CACHE = "yalelink-bridge-shell-v1";

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(self.__WB_MANIFEST.map((f) => f.url))),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  // Cache-first for same-origin GETs of the shell; everything else — above all
  // the cross-origin API calls — is left to the browser.
  const req = event.request;
  if (req.method !== "GET" || new URL(req.url).origin !== self.location.origin) return;
  event.respondWith(
    caches.match(req, { ignoreSearch: true }).then((hit) => hit || fetch(req).then((res) => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then((cache) => cache.put(req, copy));
      }
      return res;
    })),
  );
});
