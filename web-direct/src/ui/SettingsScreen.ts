/**
 * Settings screen — encrypted backup / restore, and clearing the saved key.
 * Losing the key means re-registering, so destructive actions are confirmed.
 */
import { clearCredential, exportEncrypted, importEncrypted, loadCredential, saveCredential, type StoredCredential } from "../storage";
import { button, el, errorMessage, screenShell, StatusLine, type AppState } from "./common";

export function renderSettings(root: HTMLElement, state: AppState): () => void {
  const status = new StatusLine(root);
  const backupOut = el("textarea", { class: "input mono", id: "backup-out", readonly: true, rows: 4, placeholder: "Encrypted backup appears here" }) as HTMLTextAreaElement;
  const passInput = el("input", { type: "password", class: "input", id: "backup-pass", placeholder: "Backup passphrase", autocomplete: "new-password" }) as HTMLInputElement;
  const restoreIn = el("textarea", { class: "input mono", id: "restore-in", rows: 4, placeholder: "Paste an encrypted backup" }) as HTMLTextAreaElement;
  const restorePass = el("input", { type: "password", class: "input", id: "restore-pass", placeholder: "Backup passphrase", autocomplete: "off" }) as HTMLInputElement;

  const backupBtn = button("Create encrypted backup", () => backup(), { class: "btn" });
  const restoreBtn = button("Restore from backup", () => restore(), { class: "btn" });
  const clearBtn = button("Forget key on this device", () => clear(), { class: "btn btn-danger" });
  const backBtn = button("Back", () => { window.location.hash = "#/home"; }, { class: "btn btn-ghost" });

  root.append(screenShell("Settings", "Back up the key, or remove it from this device.",
    el("div", { class: "card" },
      el("h2", { text: "Encrypted backup" }),
      el("p", { text: "The backup contains your key and phone address, encrypted with a passphrase you choose. Without a backup, clearing browser data means re-registering the lock." }),
      el("label", { class: "field" }, el("span", { text: "Passphrase (at least 8 characters)" }), passInput),
      el("div", { class: "actions" }, backupBtn),
      backupOut,
    ),
    el("div", { class: "card" },
      el("h2", { text: "Restore" }),
      el("label", { class: "field" }, el("span", { text: "Encrypted backup" }), restoreIn),
      el("label", { class: "field" }, el("span", { text: "Passphrase" }), restorePass),
      el("div", { class: "actions" }, restoreBtn),
    ),
    el("div", { class: "card" },
      el("h2", { text: "Danger zone" }),
      el("p", { text: "Forgetting the key removes it from this browser. You will need to re-register the lock or restore a backup." }),
      el("div", { class: "actions" }, clearBtn),
    ),
    backBtn,
  ));

  async function backup(): Promise<void> {
    if (!state.credential) {
      status.set("No key to back up.", "error");
      return;
    }
    backupBtn.disabled = true;
    try {
      backupOut.value = await exportEncrypted(state.credential, passInput.value);
      status.set("Backup created. Copy it somewhere safe — it is shown above.", "ok");
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      backupBtn.disabled = false;
    }
  }

  async function restore(): Promise<void> {
    restoreBtn.disabled = true;
    try {
      const cred = await importEncrypted(restoreIn.value, restorePass.value);
      await saveCredential(cred);
      state.credential = cred;
      status.set("Restored.", "ok");
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      restoreBtn.disabled = false;
    }
  }

  async function clear(): Promise<void> {
    if (!window.confirm("Forget the key on this device? You will need to re-register the lock or restore a backup.")) return;
    await clearCredential();
    state.credential = null;
    status.set("Key removed.", "info");
  }

  return () => {};
}
