/**
 * Import screen — paste an existing SKr + phone address (from the Python CLI's
 * saved state) so the web app can take over without re-registering.
 */
import { generatePhoneAddress, normalizeCredentialInput, saveCredential, type StoredCredential } from "../storage";
import { button, el, errorMessage, screenShell, StatusLine, type AppState } from "./common";

export function renderImport(root: HTMLElement, state: AppState, onDone: () => void): () => void {
  const status = new StatusLine(root);
  const skrInput = el("input", { type: "text", class: "input", id: "skr", placeholder: "64 hex characters", autocomplete: "off", spellcheck: "false" }) as HTMLInputElement;
  const phoneInput = el("input", { type: "text", class: "input", id: "phone", placeholder: "12 hex characters", autocomplete: "off", spellcheck: "false" }) as HTMLInputElement;
  const saveBtn = button("Save key", () => run(), { class: "btn btn-primary" });
  const genBtn = button("Generate a phone address", () => { phoneInput.value = generatePhoneAddress(); }, { class: "btn" });
  const backBtn = button("Back", () => { window.location.hash = "#/home"; }, { class: "btn btn-ghost" });

  root.append(screenShell("Import a key", "Paste the SKr and phone address saved by the Python CLI, or restore an encrypted backup.",
    el("label", { class: "field" }, el("span", { text: "SKr (64 hex chars)" }), skrInput),
    el("label", { class: "field" }, el("span", { text: "Phone address (12 hex chars)" }), phoneInput, el("small", { text: "Must be the address the lock was registered with — it identifies your credential slot." })),
    el("div", { class: "actions" }, saveBtn, genBtn, backBtn),
  ));

  async function run(): Promise<void> {
    saveBtn.disabled = true;
    try {
      const { skrHex, phoneAddress } = normalizeCredentialInput(skrInput.value, phoneInput.value);
      const cred: StoredCredential = {
        id: "default",
        skrHex,
        phoneAddress,
        createdAt: new Date().toISOString(),
        productInfo: null,
      };
      await saveCredential(cred);
      state.credential = cred;
      status.set("Key saved.", "ok");
      onDone();
    } catch (err) {
      status.set(errorMessage(err), "error");
    } finally {
      saveBtn.disabled = false;
    }
  }

  return () => {};
}
