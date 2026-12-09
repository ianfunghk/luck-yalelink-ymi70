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

// Web Bluetooth only exists in secure contexts and in Chromium-based browsers,
// so there is no point transpiling for older engines: a browser that cannot run
// ES2022 also cannot run the app.  Keeping the target high leaves the crypto
// code (which does a lot of ``Uint8Array`` work) untouched by the bundler.
export default defineConfig({
  // Relative base so the built ``dist/`` can be opened from any sub-path
  // (GitHub Pages, a Tailscale-served folder, a USB stick) without a rebuild.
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
      // Inject the SW registration into the bundle (no extra script tag needed).
      injectRegister: "auto",
      // The app shell is tiny; pre-cache it so the installed PWA starts with no
      // network at all.  Nothing here ever talks to the Internet — the only
      // radio it touches is Bluetooth.
      includeAssets: ["icons/*.png", "manifest.webmanifest"],
      manifest: false,
      // Hand-written SW (public/sw.js) via injectManifest: avoids workbox-build's
      // in-process terser step, which flakes with "Unexpected early exit" here.
      strategies: "injectManifest",
      filename: "sw.js",
      minify: false,
    }),
  ],
});
