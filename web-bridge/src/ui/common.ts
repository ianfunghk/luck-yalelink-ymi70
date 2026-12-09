/**
 * Tiny DOM helpers + the shared app state and screen contract (same pattern as
 * web-direct/src/ui/common.ts, without anything Bluetooth-related).
 *
 * No framework: each screen is a function that renders into a root element
 * and returns a teardown function.  The router in ``main.ts`` swaps them.
 */
import type { Locale } from "../settings";

export type Screen = "home" | "settings";

export interface AppState {
  settings: { endpoint: string; token: string };
  locale: Locale;
  /** Last lock state reported by the server: true = locked. */
  locked: boolean | null;
  /** ISO time of the last successful status read, or null. */
  lastChecked: string | null;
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

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || target.isContentEditable;
}

export function formatTime(iso: string, locale: Locale): string {
  try {
    return new Date(iso).toLocaleTimeString(locale === "zh-Hant" ? "zh-HK" : "en-GB", { hour: "2-digit", minute: "2-digit" });
  } catch {
    return iso;
  }
}
