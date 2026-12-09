import pkg from "./package.json";
import { defineConfig } from "vitest/config";
import { VitePWA } from "vite-plugin-pwa";

// Single source of truth for the version shown in the app footer: package.json.
// Bump "version" there and rebuild; the footer follows.  (The service worker's
// cache name is derived from the hashed build file list instead — Workbox's
// injectManifest does not run `define`, so a placeholder could not reach it.)
if (!/^\d+\.\d+\.\d+$/.test(pkg.version)) {
  throw new Error(`package.json "version" must be semver (x.y.z), got ${JSON.stringify(pkg.version)}`);
}
const APP_VERSION = JSON.stringify(pkg.version);

// Same setup as web-direct/: relative base so the build can be hosted from any
// sub-path (GitHub Pages, a Tailscale-served folder), and a hand-written
// service worker (public/sw.js) via injectManifest so the installed PWA starts
// with no network at all.  This app has no Bluetooth and no crypto — it is a
// thin client for the server's JSON API — so it needs no runtime dependencies.
export default defineConfig({
  base: "./",
  define: {
    __APP_VERSION__: APP_VERSION,
  },
  build: {
    target: "chrome96",
  },
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
  },
  plugins: [
    VitePWA({
      registerType: "autoUpdate",
      injectRegister: "auto",
      includeAssets: ["icons/*.png", "manifest.webmanifest"],
      manifest: false,
      strategies: "injectManifest",
      filename: "sw.js",
      minify: false,
    }),
  ],
});
