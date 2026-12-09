/**
 * Session controller: the glue between the screens and ``YaleBleClient``.
 *
 * Web Bluetooth rules that shape this file:
 *   * ``requestDevice`` may only be called during a user gesture, so
 *     ``connect`` must be invoked straight from a click handler (no ``await``
 *     before it).  Once a device is chosen it is remembered and later
 *     connects skip the chooser.
 *   * The link drops when the tab is backgrounded or the lock goes out of
 *     range; ``disconnect`` is always safe to call.
 */
import { SecureLockError, YaleBleClient, isWebBluetoothAvailable, requestLockDevice, webBluetoothTransportFor } from "../ble";
import type { AppState } from "./common";

export interface SessionCallbacks {
  onStatus(message: string, kind?: "info" | "ok" | "error" | "busy"): void;
  onConnected(): void;
  onDisconnected(): void;
}

export async function newSession(state: AppState, cb: SessionCallbacks, opts: { registration?: boolean; productInfo?: string | null } = {}): Promise<YaleBleClient> {
  const registration = opts.registration ?? false;
  if (!state.credential && !registration) {
    throw new SecureLockError("No key is saved on this device yet. Register the lock or import an existing key first.");
  }
  // 1. Pick the device inside the gesture (if we do not already have one).
  if (state.device === null) {
    const device = await requestLockDevice();
    if (device === null) throw new SecureLockError("Device selection was cancelled.");
    state.device = device;
  }
  const device = state.device;
  const client = new YaleBleClient(
    () => webBluetoothTransportFor(device),
    {
      skr: registration ? null : hexToBytesSafe(state.credential!.skrHex),
      controllerAddress: state.credential?.phoneAddress ?? "0000AABBCCDD",
      productInfo: opts.productInfo ?? state.credential?.productInfo ?? null,
      linger: registration ? 10 : 0,
    },
  );
  try {
    await client.connect({ registration });
  } catch (err) {
    await client.disconnect().catch(() => {});
    throw err;
  }
  state.client = client;
  cb.onConnected();
  return client;
}

export async function disconnectSession(state: AppState): Promise<void> {
  const client = state.client;
  state.client = null;
  if (client) await client.disconnect();
}

export function unsupportedBrowser(): boolean {
  return !isWebBluetoothAvailable();
}

function hexToBytesSafe(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}
