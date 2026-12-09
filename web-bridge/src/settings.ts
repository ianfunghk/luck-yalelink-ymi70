/**
 * Settings — the bridge endpoint, the admin token and the UI language, kept in
 * ``localStorage`` so an installed PWA does not ask for them on every start.
 *
 * Security note: the token is stored in plain text in the browser profile, the
 * same way a saved password is.  Anyone with access to this browser profile can
 * open the door with it; lock the device, and use the "Forget on this device"
 * button on a shared phone.  Nothing here is ever sent anywhere except the
 * endpoint the user typed.
 */

const KEY = "yalelink-web-bridge.settings.v1";

export type Locale = "zh-Hant" | "en";

export interface BridgeSettings {
  /** Base URL of ``yale_server.py``, no trailing slash, e.g. ``https://mac.tail1234.ts.net:8787``. */
  endpoint: string;
  /** Admin token (``YALELINK_TOKEN`` on the server). */
  token: string;
  locale: Locale;
}

export const DEFAULT_SETTINGS: BridgeSettings = { endpoint: "", token: "", locale: "en" };

export function isLocale(v: unknown): v is Locale {
  return v === "zh-Hant" || v === "en";
}

/**
 * Clean up what the user typed: trim, add ``https://`` when the scheme is
 * missing (``localhost`` / a bare IP get ``http://`` instead, because those
 * are the only hosts a browser lets a non-secure page call … and vice versa),
 * drop a trailing slash and anything after the host such as ``/api``.
 * Returns ``""`` for empty input; throws for input that is not a URL.
 */
export function normalizeEndpoint(raw: string): string {
  let s = raw.trim();
  if (!s) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    const isLoopback = /^(localhost|127\.|0\.0\.0\.0|\[::1\])/i.test(s);
    s = (isLoopback ? "http://" : "https://") + s;
  }
  const url = new URL(s);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("unsupported protocol");
  }
  // The server lives at the root; ignore any path the user pasted along.
  return `${url.protocol}//${url.host}`;
}

/** Short form for the home screen: host only, with the scheme dropped. */
export function shortEndpoint(endpoint: string): string {
  if (!endpoint) return "";
  try {
    return new URL(endpoint).host;
  } catch {
    return endpoint;
  }
}

export function loadSettings(storage: Storage = localStorage): BridgeSettings {
  try {
    const raw = storage.getItem(KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<BridgeSettings>;
    return {
      endpoint: typeof parsed.endpoint === "string" ? parsed.endpoint : "",
      token: typeof parsed.token === "string" ? parsed.token : "",
      locale: isLocale(parsed.locale) ? parsed.locale : DEFAULT_SETTINGS.locale,
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(settings: BridgeSettings, storage: Storage = localStorage): void {
  storage.setItem(
    KEY,
    JSON.stringify({
      endpoint: settings.endpoint,
      token: settings.token,
      locale: settings.locale,
    }),
  );
}

export function clearSettings(storage: Storage = localStorage): void {
  storage.removeItem(KEY);
}

/** Pick the initial language: saved choice, else the browser's, else English. */
export function detectLocale(storage: Storage = localStorage, navigatorLanguage: readonly string[] = typeof navigator === "undefined" ? [] : navigator.languages): Locale {
  const saved = loadSettings(storage).locale;
  if (saved && saved !== DEFAULT_SETTINGS.locale) return saved;
  if (navigatorLanguage.some((l) => l.toLowerCase().startsWith("zh"))) return "zh-Hant";
  return DEFAULT_SETTINGS.locale;
}

export function isConfigured(settings: BridgeSettings): boolean {
  return settings.endpoint.length > 0 && settings.token.trim().length > 0;
}
