/**
 * Home screen — the big Unlock / Lock buttons, the lock state, and the bridge
 * it talks to.  Everything goes through ``api.ts``; nothing happens here until
 * the user taps (no polling, no background requests).
 */
import { BridgeApiError, lock, lockStatus, unlock } from "../api";
import { t, type MessageKey } from "../i18n";
import { shortEndpoint } from "../settings";
import { button, el, formatTime, screenShell, StatusLine, type AppState } from "./common";

export function renderHome(root: HTMLElement, state: AppState): () => void {
  const L = () => state.locale;
  const tr = (key: MessageKey, params: Record<string, string | number> = {}) => t(L(), key, params);

  const status = new StatusLine(root);
  const lockState = el("div", { class: "lock-state", id: "lock-state", text: tr("home.state.unknown") });
  const lockSub = el("div", { class: "lock-sub", id: "lock-sub" }, " ");
  const statusCard = el("div", { class: "card status-card", "data-state": "unknown" }, lockState, lockSub);

  const endpointText = el("span", { class: "ep", id: "via-endpoint" });
  const settingsLink = el("a", { href: "#/settings", text: tr("home.settings") });
  const via = el("div", { class: "via" }, endpointText, settingsLink);

  const unlockBtn = button(tr("home.unlock"), () => act(false), { class: "btn btn-primary btn-big", disabled: true });
  const lockBtn = button(tr("home.lock"), () => act(true), { class: "btn btn-secondary btn-big", disabled: true });
  const refreshBtn = button(tr("home.refresh"), () => refresh(), { class: "btn", disabled: true });

  const shell = screenShell(tr("home.title"), tr("app.tagline"), via, statusCard,
    el("div", { class: "actions" }, unlockBtn, lockBtn),
    el("div", { class: "row" }, refreshBtn),
  );
  root.append(shell);

  const configured = state.settings.endpoint.length > 0 && state.settings.token.trim().length > 0;
  let busy = false;
  let disposed = false;

  paint();
  if (!configured) {
    status.set(tr("home.not_configured"), "info");
  } else {
    unlockBtn.disabled = false;
    lockBtn.disabled = false;
    refreshBtn.disabled = false;
  }

  function paint(): void {
    const s = state.locked;
    lockState.textContent = s === null ? tr("home.state.unknown") : s ? tr("home.state.locked") : tr("home.state.unlocked");
    statusCard.setAttribute("data-state", s === null ? "unknown" : s ? "locked" : "unlocked");
    endpointText.textContent = shortEndpoint(state.settings.endpoint) || "—";
    lockSub.textContent = state.lastChecked ? tr("home.last_checked", { time: formatTime(state.lastChecked, L()) }) : " ";
  }

  function describe(err: unknown): string {
    if (err instanceof BridgeApiError) {
      switch (err.kind) {
        case "unauthorized": return tr("err.unauthorized");
        case "rate":
          return err.retryAfter !== null ? tr("err.rate", { n: err.retryAfter }) : tr("err.rate.unknown");
        case "lock": return tr("err.lock");
        case "jam": return tr("err.jam");
        case "timeout": return tr("err.timeout");
        case "cors": return tr("settings.forbidden.title");
        case "server": return tr("err.server", { msg: err.message });
        default: return tr("err.network");
      }
    }
    return err instanceof Error ? err.message : String(err);
  }

  async function refresh(): Promise<void> {
    if (busy) return;
    busy = true;
    refreshBtn.disabled = true;
    unlockBtn.disabled = true;
    lockBtn.disabled = true;
    lockState.textContent = tr("home.state.moving");
    statusCard.setAttribute("data-state", "moving");
    status.set(tr("home.refreshing"), "busy");
    try {
      const res = await lockStatus(state.settings.endpoint, state.settings.token);
      state.locked = res.locked;
      state.lastChecked = new Date().toISOString();
      paint();
      status.set(tr("status.refreshed") + (res.dry_run ? " " + tr("err.dry_run") : ""), "ok");
    } catch (err) {
      status.set(describe(err), "error");
    } finally {
      busy = false;
      if (disposed) return;
      refreshBtn.disabled = false;
      unlockBtn.disabled = false;
      lockBtn.disabled = false;
      paint();
    }
  }

  async function act(locked: boolean): Promise<void> {
    if (busy) return;
    busy = true;
    unlockBtn.disabled = true;
    lockBtn.disabled = true;
    refreshBtn.disabled = true;
    status.set(locked ? tr("status.locking") : tr("status.unlocking"), "busy");
    lockState.textContent = tr("home.state.moving");
    statusCard.setAttribute("data-state", "moving");
    try {
      const res = locked ? await lock(state.settings.endpoint, state.settings.token) : await unlock(state.settings.endpoint, state.settings.token);
      state.locked = res.locked ?? locked;
      state.lastChecked = new Date().toISOString();
      paint();
      const msg = locked ? tr("status.locked") : tr("status.unlocked");
      status.set(msg + (res.dry_run ? " " + tr("err.dry_run") : ""), "ok");
    } catch (err) {
      status.set(describe(err), "error");
    } finally {
      busy = false;
      if (disposed) return;
      unlockBtn.disabled = false;
      lockBtn.disabled = false;
      refreshBtn.disabled = false;
      paint();
    }
  }

  return () => {
    disposed = true;
  };
}
