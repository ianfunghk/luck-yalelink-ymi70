/**
 * Register screen — step-by-step registration wizard (lock must be in registration mode).
 */
import { HandshakeRejected, SecureLockError } from "../ble";
import { generatePhoneAddress, loadCredential, saveCredential, type StoredCredential } from "../storage";
import { button, el, errorMessage, screenShell, StatusLine, type AppState } from "./common";
import { newSession } from "./session";

export function renderRegister(root: HTMLElement, state: AppState, onDone: () => void): () => void {
  const status = new StatusLine(root);
  const steps = [
    "Put the lock in registration mode (see the lock's manual — usually hold the back button until it beeps and the LED flashes).",
    "Keep the phone within a few centimetres of the lock during registration.",
    "Tap Register. The browser asks which Bluetooth device to use — choose the one named iRe_PK…",
  ];
  const list = el("ol", { class: "steps" }, ...steps.map((t) => el("li", { text: t })));
  const registerBtn = button("Register this phone", () => run(), { class: "btn btn-primary btn-big" });
  const backBtn = button("Back", () => { window.location.hash = "#/home"; }, { class: "btn btn-ghost" });
  root.append(screenShell("Register the lock", "The lock must be in registration mode.", list, el("div", { class: "actions" }, registerBtn, backBtn)));

  let busy = false;
  async function run(): Promise<void> {
    if (busy) return;
    busy = true;
    registerBtn.disabled = true;
    status.set("Registering…", "busy");
    // Registration mode: no SKr; the lock issues a fresh one at the end.
    const phoneAddress = generatePhoneAddress();
    const placeholder: StoredCredential = {
      id: "default",
      skrHex: "00".repeat(32),
      phoneAddress,
      createdAt: new Date().toISOString(),
      productInfo: null,
    };
    try {
      const existing = await loadCredential();
      if (existing) {
        // Keep the identity the lock already knows, so the new key lands in the same slot.
        placeholder.phoneAddress = existing.phoneAddress;
        placeholder.productInfo = existing.productInfo;
      }
      state.credential = placeholder;
      const client = await newSession(state, {
        onStatus: (m, k) => status.set(m, k),
        onConnected: () => {},
        onDisconnected: () => {},
      }, { registration: true });
      const skr = client.newSkr;
      if (!skr) throw new SecureLockError("Registration did not return a new key.");
      const cred: StoredCredential = {
        id: "default",
        skrHex: Array.from(skr, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase(),
        phoneAddress: client.controllerAddress,
        createdAt: new Date().toISOString(),
        productInfo: client.productInfo,
      };
      await saveCredential(cred);
      state.credential = cred;
      status.set("Registered. The key is saved on this device.", "ok");
      onDone();
    } catch (err) {
      status.set(errorMessage(err), "error");
      state.credential = null;
      registerBtn.disabled = false;
    } finally {
      busy = false;
    }
  }

  return () => {};
}
