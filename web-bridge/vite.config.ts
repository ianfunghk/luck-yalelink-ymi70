import { defineConfig } from "vitest/config";
import { VitePWA } from "vite-plugin-pwa";

// Same setup as web-direct/: relative base so the build can be hosted from any
// sub-path (GitHub Pages, a Tailscale-served folder), and a hand-written
// service worker (public/sw.js) via injectManifest so the installed PWA starts
// with no network at all.  This app has no Bluetooth and no crypto — it is a
// thin client for the server's JSON API — so it needs no runtime dependencies.
export default defineConfig({
  base: "./",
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
