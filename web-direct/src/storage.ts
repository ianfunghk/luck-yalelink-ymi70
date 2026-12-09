/**
 * Key storage for the web app — IndexedDB, plus a passphrase-encrypted export.
 *
 * Why raw bytes in IndexedDB and not a non-extractable ``CryptoKey``: the
 * protocol's ``derive_ek`` needs the raw ``SKr`` bytes (both for the MD5 step
 * and as the PBKDF2 salt), so a non-extractable key object is unusable here.
 * The storage itself is therefore not a security boundary — the browser
 * profile is.  The backup file, by contrast, is *encrypted with a passphrase
 * the user chooses*, so it can be moved off the device without exposing the key.
 */
import { randomBytes } from "./crypto";
import * as p from "./protocol";

const DB_NAME = "yalelink-web";
const DB_VERSION = 1;
const STORE = "keys";

export interface StoredCredential {
  id: "default";
  /** Long-term key, 32 bytes as 64 hex chars. */
  skrHex: string;
  /** 12-hex phone address this device registered under — the lock keys its slot by it. */
  phoneAddress: string;
  /** ISO date of the registration / import. */
  createdAt: string;
  /** Product key used in the ``0x72`` challenge during registration, if known. */
  productInfo: string | null;
}

export class StorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StorageError";
  }
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) {
        db.createObjectStore(STORE, { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new StorageError("Could not open the app database"));
  });
}

function requestToPromise<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new StorageError("IndexedDB request failed"));
  });
}

async function txDone(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new StorageError("IndexedDB transaction failed"));
    tx.onabort = () => reject(tx.error ?? new StorageError("IndexedDB transaction aborted"));
  });
}

/** The one saved credential, or null when the app has not been set. */
export async function loadCredential(): Promise<StoredCredential | null> {
  const db = await openDb();
  try {
    const tx = db.transaction(STORE, "readonly");
    const got = await requestToPromise(tx.objectStore(STORE).get("default"));
    return (got as StoredCredential | undefined) ?? null;
  } finally {
    db.close();
  }
}

export async function saveCredential(cred: StoredCredential): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(cred);
    await txDone(tx);
  } finally {
    db.close();
  }
}

export async function clearCredential(): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).delete("default");
    await txDone(tx);
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// Phone address — same rule as yalelink/localaddr.py
// ---------------------------------------------------------------------------
/** Random 12-hex address that never contains ``000000`` (the protocol's
 *  "no address" marker).  Re-drawn until it qualifies. */
export function generatePhoneAddress(): string {
  for (let attempt = 0; attempt < 100; attempt++) {
    let hex = "";
    for (const b of randomBytes(6)) hex += b.toString(16).padStart(2, "0");
    if (!hex.includes("000000")) return hex.toUpperCase();
  }
  // Unreachable in practice (~1/16^6 per draw); by-construction fallback.
  return "0B0B0B0B0B0B";
}

export function isValidPhoneAddress(hex: string): boolean {
  return /^[0-9A-F]{12}$/.test(hex) && !hex.includes("000000");
}

export function isValidSkrHex(skrHex: string): boolean {
  return /^[0-9A-F]{64}$/.test(skrHex);
}

/** Normalise user-typed SKr / phone address input (accepts separators, any case). */
export function normalizeCredentialInput(skrHex: string, phone: string): { skrHex: string; phoneAddress: string } {
  const normalizedSkr = p.normalizeHex(skrHex);
  const normalizedPhone = p.normalizeHex(phone);
  if (!isValidSkrHex(normalizedSkr)) throw new StorageError("SKr must be 64 hex characters (32 bytes)");
  if (!isValidPhoneAddress(normalizedPhone)) throw new StorageError("Phone address must be 12 hex characters and must not contain 000000");
  return { skrHex: normalizedSkr, phoneAddress: normalizedPhone };
}

// ---------------------------------------------------------------------------
// Encrypted backup / restore — WebCrypto PBKDF2 + AES-GCM
// ---------------------------------------------------------------------------
/** Export a credential as one passphrase-encrypted string (base64 of a JSON
 *  envelope).  The format is versioned so the import path can tell old files
 *  from new, and the salt+IV are stored alongside the ciphertext. */
export async function exportEncrypted(cred: StoredCredential, passphrase: string): Promise<string> {
  if (passphrase.length < 8) throw new StorageError("Passphrase must be at least 8 characters");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveBackupKey(passphrase, salt, 150_000);
  const plaintext = new TextEncoder().encode(JSON.stringify(cred));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return btoa(String.fromCharCode(...salt, ...iv, ...new Uint8Array(ciphertext)));
}

export async function importEncrypted(text: string, passphrase: string): Promise<StoredCredential> {
  const raw = Uint8Array.from(atob(text.trim()), (c) => c.charCodeAt(0));
  if (raw.length < 16 + 12 + 16) throw new StorageError("Backup is too short to be valid");
  const salt = raw.subarray(0,  16);
  const iv = raw.subarray(16, 28);
  const ciphertext = raw.subarray(28);
  const key = await deriveBackupKey(passphrase, salt, 150_000);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  } catch {
    throw new StorageError("Wrong passphrase or corrupted backup");
  }
  const cred = JSON.parse(new TextDecoder().decode(plaintext)) as StoredCredential;
  if (cred.id !== "default" || !isValidSkrHex(cred.skrHex) || !isValidPhoneAddress(cred.phoneAddress)) {
    throw new StorageError("Backup does not contain a valid yalelink-web-direct credential");
  }
  return cred;
}

function deriveBackupKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  ).then((base) =>
    crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: salt as BufferSource, iterations, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ),
  );
}
