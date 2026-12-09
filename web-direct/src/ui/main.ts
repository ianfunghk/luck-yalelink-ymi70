/**
 * App entry — hash router, first-run credential load, and the PWA install prompt.
 *
 * The hash router keeps the app working from a static file host (and from the
 * service worker cache when offline): every navigation is ``#/screen``.
 */
import "./styles.css";
import { isWebBluetoothAvailable } from "../ble";
import { loadCredential } from "../storage";
import { APP_VERSION, waitForUpdate } from "../version";
import { disconnectSession } from "./session";
import { button, el, installState, type AppState, type InstallState, type Screen } from "./common";
import { renderHome } from "./HomeScreen";
import { renderRegister } from "./RegisterScreen";
import { renderImport } from "./ImportScreen";
import { renderPhones } from "./PhonesScreen";
import { renderSettings } from "./SettingsScreen";

const state: AppState = {
  credential: null,
  client: null,
  device: null,
  unsupported: !isWebBluetoothAvailable(),
};

let teardown: (() => void) | null = null;
/** Set once the service worker has cached a build newer than this page. */
let updateReady = false;

function currentScreen(): Screen {
  const h = window.location.hash;
  if (h.startsWith("#/register")) return "register";
  if (h.startsWith("#/import")) return "import";
  if (h.startsWith("#/phones")) return "phones";
  if (h.startsWith("#/settings")) return "settings";
  return "home";
}

function render(): void {
  const root = document.getElementById("app")!;
  if (teardown) {
    teardown();
    teardown = null;
  }
  root.replaceChildren();
  const screen = currentScreen();
  switch (screen) {
    case "register":
      teardown = renderRegister(root, state, () => { window.location.hash = "#/home"; });
      break;
    case "import":
      teardown = renderImport(root, state, () => { window.location.hash = "#/home"; });
      break;
    case "phones":
      teardown = renderPhones(root, state);
      break;
    case "settings":
      teardown = renderSettings(root, state);
      break;
    default:
      teardown = renderHome(root, state);
  }
  renderInstall(root);
  renderFooter(root);
}

async function boot(): Promise<void> {
  state.credential = await loadCredential();
  window.addEventListener("hashchange", () => {
    void disconnectSession(state);
    render();
  });
  render();
  watchForUpdate();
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
  const kind = currentInstallState();
  if (kind === "chrome" && deferredPrompt) {
    const prompt = deferredPrompt;
    deferredPrompt = null; // one prompt per event, as the browser requires
    const btn = button("Install app", async () => {
      await prompt.prompt();
      await prompt.userChoice;
      render();
    }, { class: "btn btn-primary" });
    root.append(el("div", { class: "install" }, btn));
    return;
  }
  if (kind === "ios") {
    root.append(el("div", { class: "install card", role: "note" },
      el("h2", { text: "Install on iPhone" }),
      el("p", { text: "Tap the Share button, then choose Add to Home Screen." }),
      el("p", { text: "Then open it from the Home Screen — it works like an app, even offline." }),
    ));
  }
}

// --- Version footer + service-worker update notice ------------------------
/** Show the running build's version; offer a reload once a newer build is cached. */
function renderFooter(root: HTMLElement): void {
  const footer = el("footer", { class: "app-footer" });
  if (updateReady) {
    footer.append(button("Update available — tap to refresh", () => window.location.reload(), { class: "btn" }));
  } else {
    footer.append(el("span", { text: `Version ${APP_VERSION}` }));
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

void boot();
