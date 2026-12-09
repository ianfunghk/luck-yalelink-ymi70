/**
 * App entry — hash router, settings load, and the PWA install prompt.
 *
 * The hash router keeps the app working from a static file host (and from the
 * service worker cache when offline): every navigation is ``#/screen``.
 */
import "./styles.css";
import { detectLocale, loadSettings } from "../settings";
import type { AppState } from "./common";
import { renderHome } from "./HomeScreen";
import { renderSettings } from "./SettingsScreen";

const state: AppState = {
  settings: { endpoint: "", token: "" },
  locale: "en",
  locked: null,
  lastChecked: null,
};

let teardown: (() => void) | null = null;

function currentScreen(): "home" | "settings" {
  return window.location.hash.startsWith("#/settings") ? "settings" : "home";
}

function render(): void {
  const root = document.getElementById("app")!;
  if (teardown) {
    teardown();
    teardown = null;
  }
  root.replaceChildren();
  document.documentElement.lang = state.locale === "zh-Hant" ? "zh-HK" : "en";
  switch (currentScreen()) {
    case "settings":
      // After "save" or a language switch, re-render so every label updates.
      teardown = renderSettings(root, state, render);
      break;
    default:
      teardown = renderHome(root, state);
  }
}

function boot(): void {
  const saved = loadSettings();
  state.settings = { endpoint: saved.endpoint, token: saved.token };
  state.locale = detectLocale();
  window.addEventListener("hashchange", render);
  render();
}

// --- PWA install prompt ---------------------------------------------------
interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  readonly userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}
let deferredPrompt: BeforeInstallPromptEvent | null = null;
window.addEventListener("beforeinstallprompt", (e: Event) => {
  e.preventDefault();
  deferredPrompt = e as BeforeInstallPromptEvent;
  const btn = document.getElementById("install-btn");
  if (btn) {
    btn.hidden = false;
    btn.addEventListener("click", () => {
      if (!deferredPrompt) return;
      void deferredPrompt.prompt();
      deferredPrompt = null;
      (btn as HTMLButtonElement).hidden = true;
    });
  }
});

boot();
