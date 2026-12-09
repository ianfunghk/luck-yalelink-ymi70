/**
 * yalelink-web-direct service worker — a tiny, dependency-free precache.
 *
 * The app is fully self-contained (Bluetooth only, no network), so the whole
 * shell can be cached up front and served from the cache when offline.
 * ``vite-plugin-pwa`` in ``injectManifest`` mode replaces ``self.__WB_MANIFEST``
 * with the hashed build file list, so cache-busting is automatic.
 */
const CACHE = "yalelink-shell-v1";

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
  // Cache-first for same-origin GETs: the shell never changes while installed.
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
