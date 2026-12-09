/**
 * Home screen — Unlock / Lock / Status, plus the first-run (no key yet) state.
 */
import { SecureLockError } from "../ble";
import { loadCredential } from "../storage";
import { button, el, errorMessage, navLink, screenShell, StatusLine, type AppState, type Screen } from "./common";
import { disconnectSession, newSession, unsupportedBrowser } from "./session";

export function renderHome(root: HTMLElement, state: AppState): () => void {
  const status = new StatusLine(root);
  const statusCard = el("div", { class: "card status-card" },
    el("div", { class: "lock-state", id: "lock-state", text: "Unknown" }),
  );
  const unlockBtn = button("Unlock", () => act(false), { class: "btn btn-primary btn-big", disabled: true });
  const lockBtn = button("Lock", () => act(true), { class: "btn btn-secondary btn-big", disabled: true });
  const connectBtn = button("Connect", () => connect(), { class: "btn btn-primary" });
  const disconnectBtn = button("Disconnect", () => disconnect(), { class: "btn btn-ghost" });
  const refreshBtn = button("Refresh status", () => refresh(), { class: "btn" });

  const shell = screenShell("yalelink-web-direct", null,
    statusCard,
    el("div", { class: "actions" }, unlockBtn, lockBtn),
    el("div", { class: "row" }, connectBtn, disconnectBtn, refreshBtn),
  );
  const nav = el("nav", { class: "nav" },
    navLink("home", "Home", "home"),
    navLink("phones", "Phones", "home"),
    navLink("import", "Import", "home"),
    navLink("register", "Register", "home"),
  );
  root.append(shell, nav);

  if (unsupportedBrowser()) {
    status.set("This browser does not support Web Bluetooth. Use Chrome or Edge on Android or desktop.", "error");
    connectBtn.disabled = true;
  }
  if (!state.credential) {
    status.set("No key saved on this device. Register the lock, or import the SKr you already have.", "info");
    unlockBtn.disabled = true;
    lockBtn.disabled = true;
    connectBtn.disabled = true;
    root.append(el("div", { class: "card onboarding" },
      el("h2", { text: "Set up this device" }),
      el("p", { text: "Register the lock with this device (the lock must be in registration mode), or import an existing key." }),
      el("div", { class: "actions" },
        el("a", { href: "#/register", class: "btn btn-primary", text: "Register" }),
        el("a", { href: "#/import", class: "btn", text: "Import key" }),
      ),
    ));
  }

  let busy = false;
  let disposed = false;

  async function connect(): Promise<void> {
    if (busy) return;
    busy = true;
    connectBtn.disabled = true;
    status.set("Connecting to the lock…", "busy");
    try {
      await newSession(state, {
        onStatus: (m, k) => status.set(m, k),
        onConnected: () => {
          connectBtn.hidden = true;
          disconnectBtn.hidden = false;
          unlockBtn.disabled = false;
          lockBtn.disabled = false;
          status.set("Connected.", "ok");
        },
        onDisconnected: () => {
          connectBtn.hidden = false;
          disconnectBtn.hidden = true;
          unlockBtn.disabled = true;
          lockBtn.disabled = true;
        },
      });
      await refresh();
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      busy = false;
      connectBtn.disabled = false;
      if (!state.client) {
        // Connection failed; let the user retry.
        connectBtn.hidden = false;
      }
    }
  }

  async function disconnect(): Promise<void> {
    await disconnectSession(state);
    connectBtn.hidden = false;
    disconnectBtn.hidden = true;
    unlockBtn.disabled = true;
    lockBtn.disabled = true;
    status.set("Disconnected.", "info");
  }

  async function refresh(): Promise<void> {
    const client = state.client;
    if (!client) return;
    refreshBtn.disabled = true;
    try {
      const locked = await client.getLockStatus();
      setLockState(locked);
      status.set("Status refreshed.", "ok");
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      refreshBtn.disabled = false;
    }
  }

  async function act(locked: boolean): Promise<void> {
    const client = state.client;
    if (!client || busy) return;
    busy = true;
    unlockBtn.disabled = true;
    lockBtn.disabled = true;
    const verb = locked ? "Locking" : "Unlocking";
    status.set(`${verb}…`, "busy");
    setLockState(null);
    try {
      const ok = await client.setLockState(locked);
      if (ok) {
        setLockState(locked);
        status.set(locked ? "Locked." : "Unlocked.", "ok");
      } else {
        status.set("The bolt did not move. It may be jammed, force-locked from inside, or the battery is low.", "error");
        setLockState(await client.getLockStatus().catch(() => null));
      }
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      busy = false;
      unlockBtn.disabled = false;
      lockBtn.disabled = false;
      if (disposed) return;
    }
  }

  function setLockState(locked: boolean | null): void {
    const node = shell.querySelector("#lock-state");
    if (node) node.textContent = locked === null ? "Moving…" : locked ? "Locked" : "Unlocked";
    const card = shell.querySelector(".status-card");
    if (card) card.setAttribute("data-state", locked === null ? "moving" : locked ? "locked" : "unlocked");
  }

  return () => {
    disposed = true;
  };
}
