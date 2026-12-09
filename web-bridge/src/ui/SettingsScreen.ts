/**
 * Settings screen — bridge endpoint, token, language, and "test connection".
 *
 * The test calls ``GET /api/health`` (no token), so it can tell three things
 * apart: the address is wrong (network), the address is not a bridge (wrong
 * server), and the page's origin is not in the server's CORS list (the browser
 * blocked it).  The token itself is only verified by a real status read.
 */
import { BridgeApiError, health } from "../api";
import { t, type MessageKey } from "../i18n";
import { clearSettings, loadSettings, normalizeEndpoint, saveSettings, type Locale } from "../settings";
import { button, el, screenShell, StatusLine, type AppState } from "./common";

export function renderSettings(root: HTMLElement, state: AppState, onSaved: () => void): () => void {
  const tr = (key: MessageKey, params: Record<string, string | number> = {}) => t(state.locale, key, params);
  const status = new StatusLine(root);

  const saved = loadSettings();
  const endpointInput = el("input", {
    type: "url", class: "input", id: "endpoint", inputmode: "url", autocomplete: "url", spellcheck: "false",
    placeholder: tr("settings.endpoint.placeholder"), value: saved.endpoint,
  }) as HTMLInputElement;
  const tokenInput = el("input", {
    type: "password", class: "input mono", id: "token", autocomplete: "off", spellcheck: "false",
    placeholder: tr("settings.token.placeholder"), value: saved.token,
  }) as HTMLInputElement;

  const zhBtn = button("中文", () => switchLocale("zh-Hant"), { class: "lang-zh", "aria-pressed": state.locale === "zh-Hant" });
  const enBtn = button("English", () => switchLocale("en"), { class: "lang-en", "aria-pressed": state.locale === "en" });
  const langSwitch = el("div", { class: "lang-switch", role: "group", "aria-label": tr("settings.language") }, zhBtn, enBtn);

  const saveBtn = button(tr("common.save"), () => save(), { class: "btn btn-primary" });
  const testBtn = button(tr("settings.test"), () => test(), { class: "btn" });
  const forgetBtn = button(tr("settings.forget"), () => forget(), { class: "btn btn-danger" });
  const backBtn = button(tr("common.back"), () => { window.location.hash = "#/home"; }, { class: "btn btn-ghost" });
  const corsHelp = el("div", { class: "cors-help", id: "cors-help", hidden: true },
    el("strong", { text: tr("settings.forbidden.title") }),
    el("p", { text: tr("settings.forbidden.body") }),
    el("code", { id: "cors-origin", text: "" }),
  );

  const shell = screenShell(tr("settings.title"), tr("settings.subtitle"),
    el("div", { class: "card" },
      el("label", { class: "field" }, el("span", { text: tr("settings.endpoint") }), endpointInput, el("small", { text: tr("settings.endpoint.hint") })),
      el("label", { class: "field" }, el("span", { text: tr("settings.token") }), tokenInput, el("small", { text: tr("settings.token.hint") })),
      el("div", { class: "field" }, el("span", { text: tr("settings.language") }), langSwitch, el("small", { text: tr("settings.language.hint") })),
      el("div", { class: "actions" }, saveBtn, testBtn),
    ),
    corsHelp,
    el("div", { class: "card" }, el("div", { class: "actions" }, forgetBtn)),
    backBtn,
  );
  root.append(shell);

  function current(): { endpoint: string; token: string; locale: Locale } {
    return { endpoint: normalizeEndpoint(endpointInput.value), token: tokenInput.value.trim(), locale: state.locale };
  }

  function apply(next: { endpoint: string; token: string; locale: Locale }): void {
    saveSettings(next);
    state.settings = { endpoint: next.endpoint, token: next.token };
    state.locale = next.locale;
    state.locked = null;
    state.lastChecked = null;
  }

  function switchLocale(locale: Locale): void {
    // Persist language + whatever is typed so far; the router re-renders every
    // label in the new language and the form is re-filled from storage.
    apply({ ...current(), locale });
    onSaved();
  }

  function save(): void {
    try {
      const next = current();
      apply(next);
      status.set(tr("common.saved"), "ok");
    } catch {
      status.set(tr("err.bad_endpoint"), "error");
    }
  }

  async function test(): Promise<void> {
    let next: { endpoint: string; token: string; locale: Locale };
    try {
      next = current();
    } catch {
      status.set(tr("err.bad_endpoint"), "error");
      return;
    }
    if (!next.endpoint) {
      status.set(tr("settings.test.not_configured"), "error");
      return;
    }
    // Save as we go so the home screen can use it; the token is not needed here.
    apply(next);
    corsHelp.hidden = true;
    testBtn.disabled = true;
    saveBtn.disabled = true;
    status.set(tr("settings.testing"), "busy");
    try {
      const h = await health(next.endpoint);
      status.set(tr("settings.test.ok", { server: h.server, version: h.version, mode: h.key_mode }), "ok");
    } catch (err) {
      if (err instanceof BridgeApiError && (err.kind === "network" || err.kind === "timeout")) {
        // fetch() cannot tell "unreachable" from "blocked by CORS"; show both.
        const origin = window.location.origin;
        const originNode = shell.querySelector("#cors-origin");
        if (originNode) originNode.textContent = `YALELINK_API_CORS_ORIGINS=${origin}`;
        corsHelp.hidden = false;
      }
      status.set(describe(err), "error");
    } finally {
      testBtn.disabled = false;
      saveBtn.disabled = false;
    }
  }

  function describe(err: unknown): string {
    if (err instanceof BridgeApiError) {
      switch (err.kind) {
        case "server": return tr("settings.test.wrong_server");
        case "timeout": return tr("err.timeout");
        case "cors": return tr("settings.forbidden.title");
        default: return tr("err.network");
      }
    }
    return err instanceof Error ? err.message : String(err);
  }

  function forget(): void {
    if (!window.confirm(tr("settings.forget.confirm"))) return;
    clearSettings();
    endpointInput.value = "";
    tokenInput.value = "";
    state.settings = { endpoint: "", token: "" };
    state.locked = null;
    state.lastChecked = null;
    status.set(tr("common.saved"), "info");
  }

  return () => {};
}
