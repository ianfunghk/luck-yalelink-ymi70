/**
 * Tiny DOM helpers + the shared app state and screen contract.
 *
 * No framework: each screen is a function that renders into a root element
 * and returns a teardown function.  The router in ``main.ts`` swaps them.
 */
import type { YaleBleClient } from "../ble";
import type { StoredCredential } from "../storage";

export type Screen = "home" | "register" | "import" | "phones" | "settings";

export interface AppState {
  credential: StoredCredential | null;
  /** The live session, or null when not connected. */
  client: YaleBleClient | null;
  /** A previously chosen Bluetooth device, kept so reconnects skip the chooser. */
  device: BluetoothDevice | null;
  /** True when this browser cannot use Web Bluetooth at all. */
  unsupported: boolean;
}

export type Attrs = Record<string, string | number | boolean | undefined>;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  ...children: Array<Node | string | null | undefined>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (k === "class") node.className = String(v);
    else if (k === "text") node.textContent = String(v);
    else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

export function screenShell(title: string, subtitle: string | null, ...body: Array<Node | null | undefined>): HTMLElement {
  const header = el("header", { class: "screen-header" },
    el("h1", { text: title }),
    subtitle ? el("p", { class: "subtitle", text: subtitle }) : null,
  );
  return el("section", { class: "screen" }, header, ...body);
}

export function navLink(screen: Screen, label: string, active: Screen): HTMLElement {
  const a = el("a", { href: `#/${screen}`, class: active === screen ? "nav-link active" : "nav-link", text: label });
  return a;
}

/** A status line that is announced to assistive tech when it changes. */
export class StatusLine {
  private readonly node: HTMLElement;
  constructor(parent: HTMLElement) {
    this.node = el("p", { class: "status", role: "status", "aria-live": "polite" }, " ");
    parent.append(this.node);
  }
  set(message: string, kind: "info" | "ok" | "error" | "busy" = "info"): void {
    this.node.textContent = message;
    this.node.className = `status status-${kind}`;
  }
  get text(): string {
    return this.node.textContent ?? "";
  }
}

export function button(label: string, onClick: () => void | Promise<void>, attrs: Attrs = {}): HTMLButtonElement {
  const b = el("button", { type: "button", ...attrs }, label);
  b.addEventListener("click", () => {
    void onClick();
  });
  return b;
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// --- PWA install ----------------------------------------------------------
/** What the install UI should show, decided by ``installState``. */
export type InstallState = "chrome" | "ios" | "installed" | "none";

/** The subset of ``navigator`` / ``window`` the install check looks at. */
export interface InstallEnvironment {
  userAgent: string;
  platform: string;
  maxTouchPoints: number;
  /** iOS Safari only: true when launched from the Home Screen. */
  standalone?: boolean;
  /** ``window.matchMedia("(display-mode: standalone)")``. */
  standaloneDisplay: boolean;
  /** True once the browser fired ``beforeinstallprompt`` (Chromium only). */
  canPrompt: boolean;
}

/**
 * Decide which install UI to show.  Pure, so it is unit-tested without a DOM.
 *
 * * ``installed`` — launched as an app (iOS ``navigator.standalone`` or the
 *   ``standalone`` display mode): there is nothing left to install.
 * * ``chrome`` — the browser offered ``beforeinstallprompt``; a button can
 *   trigger the native prompt.
 * * ``ios`` — iPhone/iPad Safari.  It never fires ``beforeinstallprompt``:
 *   the only way to install is Share → Add to Home Screen, so we explain that
 *   instead of showing a button that cannot do anything.
 * * ``none`` — any other browser without an install prompt (e.g. desktop
 *   Safari, Firefox): use the browser menu, nothing to show.
 */
export function installState(env: InstallEnvironment): InstallState {
  if (env.standalone === true || env.standaloneDisplay) return "installed";
  if (env.canPrompt) return "chrome";
  const isIOS = /iPhone|iPad|iPod/.test(env.userAgent)
    || (env.platform === "MacIntel" && env.maxTouchPoints > 1); // iPadOS reports a Mac
  return isIOS ? "ios" : "none";
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || target.isContentEditable;
}
