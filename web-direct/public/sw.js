/**
 * yalelink-web-direct service worker — a tiny, dependency-free precache.
 *
 * The app is fully self-contained (Bluetooth only, no network), so the whole
 * shell can be cached up front and served from the cache when offline.
 * ``vite-plugin-pwa`` in ``injectManifest`` mode replaces ``self.__WB_MANIFEST``
 * with the hashed build file list, so cache-busting is automatic.
 *
 * The cache name is derived from that build file list (a tiny string hash of
 * it), so every build gets its own cache — even one that forgot to bump
 * ``package.json`` — and the activate handler below deletes the previous one.
 */
// Workbox requires exactly ONE ``self.__WB_MANIFEST`` injection point: inject
// it here and reuse the constant below.
const BUILD_FILES = self.__WB_MANIFEST.map((f) => f.url);
const CACHE = `yalelink-shell-${hashManifest(BUILD_FILES.join("|"))}`;

/** FNV-1a, 32-bit: enough to tell builds apart, tiny to inline. */
function hashManifest(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(BUILD_FILES)),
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
