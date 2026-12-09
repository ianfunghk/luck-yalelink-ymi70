/**
 * App entry — hash router, first-run credential load, and the PWA install prompt.
 *
 * The hash router keeps the app working from a static file host (and from the
 * service worker cache when offline): every navigation is ``#/screen``.
 */
import "./styles.css";
import { isWebBluetoothAvailable } from "../ble";
import { loadCredential } from "../storage";
import { disconnectSession } from "./session";
import { el, type AppState, type Screen } from "./common";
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
}

async function boot(): Promise<void> {
  state.credential = await loadCredential();
  window.addEventListener("hashchange", () => {
    void disconnectSession(state);
    render();
  });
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

void boot();
