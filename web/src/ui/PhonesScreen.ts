/**
 * Phones screen — the list of phones the lock remembers (``_BC``), marking this
 * device's own slot.
 */
import { button, el, errorMessage, screenShell, StatusLine, type AppState } from "./common";
import { newSession } from "./session";

export function renderPhones(root: HTMLElement, state: AppState): () => void {
  const status = new StatusLine(root);
  const list = el("ul", { class: "phone-list" });
  const refreshBtn = button("Read phones from the lock", () => run(), { class: "btn btn-primary" });
  const backBtn = button("Back", () => { window.location.hash = "#/home"; }, { class: "btn btn-ghost" });
  root.append(screenShell("Phones", "The phones the lock remembers, as reported by the lock itself.",
    list,
    el("div", { class: "actions" }, refreshBtn, backBtn),
  ));

  async function run(): Promise<void> {
    if (!state.credential) {
      status.set("Save a key first (Register or Import).", "error");
      return;
    }
    refreshBtn.disabled = true;
    status.set("Reading…", "busy");
    try {
      let client = state.client;
      if (!client) {
        client = await newSession(state, {
          onStatus: (m, k) => status.set(m, k),
          onConnected: () => {},
          onDisconnected: () => {},
        });
      }
      const entries = await client.getSavedPhoneAddresses();
      list.replaceChildren();
      if (entries.length === 0) {
        list.append(el("li", { class: "empty", text: "The lock reports no saved phones." }));
      }
      const own = client.controllerAddress;
      for (const [slot, addr] of entries) {
        const mine = addr === own;
        list.append(el("li", { class: mine ? "phone own" : "phone" },
          el("span", { class: "slot", text: `Slot ${slot}` }),
          el("span", { class: "addr", text: pretty(addr) }),
          mine ? el("span", { class: "badge", text: "this device" }) : null,
        ));
      }
      status.set(`${entries.length} phone${entries.length === 1 ? "" : "s"} saved.`, "ok");
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      refreshBtn.disabled = false;
    }
  }

  return () => {};
}

function pretty(addr: string): string {
  return addr.match(/.{2}/g)!.join(":");
}
