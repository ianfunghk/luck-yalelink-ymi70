/**
 * App entry — hash router, settings load, the PWA install UI and the version
 * footer.
 *
 * The hash router keeps the app working from a static file host (and from the
 * service worker cache when offline): every navigation is ``#/screen``.
 */
import "./styles.css";
import { detectLocale, loadSettings } from "../settings";
import { APP_VERSION, waitForUpdate } from "../version";
import { t, type MessageKey } from "../i18n";
import { button, el, installState, type AppState, type InstallState } from "./common";
import { renderHome } from "./HomeScreen";
import { renderSettings } from "./SettingsScreen";

const state: AppState = {
  settings: { endpoint: "", token: "" },
  locale: "en",
  locked: null,
  lastChecked: null,
};

let teardown: (() => void) | null = null;
/** Set once the service worker has cached a build newer than this page. */
let updateReady = false;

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
  renderInstall(root);
  renderFooter(root);
}

// --- PWA install ----------------------------------------------------------
interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  readonly userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}
let deferredPrompt: BeforeInstallPromptEvent | null = null;
// Capture the event so the browser's own mini-infobar does not consume it.
// iOS Safari never fires this — see installState().
window.addEventListener("beforeinstallprompt", (e: Event) => {
  e.preventDefault();
  deferredPrompt = e as BeforeInstallPromptEvent;
  // The event can arrive after the first render; show the button when it does.
  render();
});

/** Read the current environment and decide what the install UI should be. */
function currentInstallState(): InstallState {
  const nav = navigator as Navigator & { standalone?: boolean };
  return installState({
    userAgent: nav.userAgent,
    platform: nav.platform,
    maxTouchPoints: nav.maxTouchPoints,
    standalone: nav.standalone,
    standaloneDisplay: window.matchMedia("(display-mode: standalone)").matches,
    canPrompt: deferredPrompt !== null,
  });
}

/**
 * Append the install UI below the screen: a button that triggers the native
 * prompt (Chromium), or instructions for Share → Add to Home Screen (iOS).
 * Nothing when already installed or when the browser offers no prompt.
 */
function renderInstall(root: HTMLElement): void {
  const tr = (key: MessageKey) => t(state.locale, key);
  const kind = currentInstallState();
  if (kind === "chrome" && deferredPrompt) {
    const prompt = deferredPrompt;
    deferredPrompt = null; // one prompt per event, as the browser requires
    const btn = button(tr("install.title"), async () => {
      await prompt.prompt();
      await prompt.userChoice;
      render();
    }, { class: "btn btn-primary" });
    root.append(el("div", { class: "install" }, btn));
    return;
  }
  if (kind === "ios") {
    root.append(el("div", { class: "install notice", role: "note" },
      el("strong", { text: tr("install.ios.title") }),
      el("p", { text: tr("install.ios.body") }),
      el("p", { text: tr("install.ios.hint") }),
    ));
  }
}

// --- Version footer + service-worker update notice ------------------------
/** Show the running build's version; offer a reload once a newer build is cached. */
function renderFooter(root: HTMLElement): void {
  const footer = el("footer", { class: "app-footer" });
  if (updateReady) {
    footer.append(button(t(state.locale, "app.update"), () => window.location.reload(), { class: "btn" }));
  } else {
    footer.append(el("span", { text: t(state.locale, "app.version", { version: APP_VERSION }) }));
  }
  root.append(footer);
}

/** Watch the service worker so the footer can offer a reload when a newer build is cached. */
function watchForUpdate(): void {
  if (!("serviceWorker" in navigator)) return;
  void navigator.serviceWorker.getRegistration().then((reg) => {
    if (!reg) return;
    waitForUpdate(reg, () => {
      if (updateReady) return;
      updateReady = true;
      render();
    });
  }).catch(() => { /* no worker (e.g. dev server): nothing to watch */ });
}

function boot(): void {
  const saved = loadSettings();
  state.settings = { endpoint: saved.endpoint, token: saved.token };
  state.locale = detectLocale();
  window.addEventListener("hashchange", render);
  render();
  watchForUpdate();
}

boot();
