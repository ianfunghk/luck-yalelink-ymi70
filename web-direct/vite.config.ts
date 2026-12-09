import { defineConfig } from "vitest/config";
import { VitePWA } from "vite-plugin-pwa";

// Web Bluetooth only exists in secure contexts and in Chromium-based browsers,
// so there is no point transpiling for older engines: a browser that cannot run
// ES2022 also cannot run the app.  Keeping the target high leaves the crypto
// code (which does a lot of ``Uint8Array`` work) untouched by the bundler.
export default defineConfig({
  // Relative base so the built ``dist/`` can be opened from any sub-path
  // (GitHub Pages, a Tailscale-served folder, a USB stick) without a rebuild.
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
