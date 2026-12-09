/**
 * ``src/storage.ts`` tests — run against ``fake-indexeddb`` so the IndexedDB
 * path is exercised without a browser.
 */
import "fake-indexeddb/auto";
import { describe, expect, it } from "vitest";
import {
  clearCredential,
  exportEncrypted,
  generatePhoneAddress,
  importEncrypted,
  isValidPhoneAddress,
  isValidSkrHex,
  loadCredential,
  normalizeCredentialInput,
  saveCredential,
  StorageError,
  type StoredCredential,
} from "../src/storage";

// Synthetic key material — 64 hex chars (bytes 00..1f), never a real lock's SKr.
const SKR_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".slice(0, 64);
// (constructed explicitly so a reader can verify: 00 01 02 … 1f)
const SKR_FIXTURE = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, "0")).join("").toUpperCase();
const PHONE = "0BADCAFE1234";

function sample(overrides: Partial<StoredCredential> = {}): StoredCredential {
  return {
    id: "default",
    skrHex: SKR_FIXTURE,
    phoneAddress: PHONE,
    createdAt: "2026-12-06T00:00:00.000Z",
    productInfo: null,
    ...overrides,
  };
}

describe("phone address", () => {
  it("is 12 hex chars, never containing 000000", () => {
    for (let i = 0; i < 200; i++) {
      const addr = generatePhoneAddress();
      expect(addr).toMatch(/^[0-9A-F]{12}$/);
      expect(addr.includes("000000")).toBe(false);
    }
  });

  it("validates shape and the 000000 rule", () => {
    expect(isValidPhoneAddress(PHONE)).toBe(true);
    expect(isValidPhoneAddress("000000AABBCC")).toBe(false);
    expect(isValidPhoneAddress("AABBCC000000")).toBe(false);
    expect(isValidPhoneAddress("0BADCAFE123")).toBe(false);
    expect(isValidPhoneAddress("0BADCAFE12345")).toBe(false);
    expect(isValidPhoneAddress("0BADCAFE12GG")).toBe(false);
  });

  it("validates SKr shape", () => {
    expect(isValidSkrHex(SKR_FIXTURE)).toBe(true);
    expect(isValidSkrHex(SKR_FIXTURE.slice(0, 62))).toBe(false);
    expect(isValidSkrHex(SKR_FIXTURE + "AA")).toBe(false);
    expect(isValidSkrHex(SKR_FIXTURE.replace(/0/g, "G"))).toBe(false);
  });

  it("normalises pasted input (upper-cases, like the Python normalize_hex)", () => {
    const got = normalizeCredentialInput("  " + SKR_FIXTURE.toLowerCase() + "  ", "0b:ad:ca:fe:12:34");
    expect(got.skrHex).toBe(SKR_FIXTURE);
    expect(got.phoneAddress).toBe(PHONE);
  });

  it("rejects bad input with a reason", () => {
    expect(() => normalizeCredentialInput("ABC", PHONE)).toThrow(/complete bytes/);
    expect(() => normalizeCredentialInput(SKR_FIXTURE + "AA", PHONE)).toThrow(StorageError);
    expect(() => normalizeCredentialInput(SKR_FIXTURE, "000000AABBCC")).toThrow(/000000/);
  });
});

describe("IndexedDB persistence", () => {
  it("starts empty, then round-trips the credential", async () => {
    await clearCredential();
    expect(await loadCredential()).toBeNull();
    const cred = sample();
    await saveCredential(cred);
    const back = await loadCredential();
    expect(back).toEqual(cred);
  });

  it("saving again replaces, it does not duplicate", async () => {
    await clearCredential();
    await saveCredential(sample({ phoneAddress: "111111222222" }));
    await saveCredential(sample());
    const back = await loadCredential();
    expect(back?.phoneAddress).toBe(PHONE);
    expect(await loadCredential()).toEqual(back);
  });

  it("clearCredential removes it", async () => {
    await saveCredential(sample());
    await clearCredential();
    expect(await loadCredential()).toBeNull();
  });
});

describe("encrypted backup", () => {
  it("round-trips with the right passphrase", async () => {
    const cred = sample({ productInfo: "AABBCCDDEEFF0000" });
    const blob = await exportEncrypted(cred, "correct horse battery");
    expect(typeof blob).toBe("string");
    expect(blob).not.toContain(SKR_FIXTURE);
    const back = await importEncrypted(blob, "correct horse battery");
    expect(back).toEqual(cred);
  });

  it("rejects a wrong passphrase", async () => {
    const blob = await exportEncrypted(sample(), "right-passphrase");
    await expect(importEncrypted(blob, "wrong-passphrase")).rejects.toThrow(/Wrong passphrase|corrupted/);
  });

  it("rejects a passphrase that is too short at export", async () => {
    await expect(exportEncrypted(sample(), "abc")).rejects.toThrow(/at least 8/);
    // Seven is still too short; eight is the first accepted length.
    await expect(exportEncrypted(sample(), "1234567")).rejects.toThrow(/at least 8/);
    await expect(exportEncrypted(sample(), "12345678")).resolves.toBeTruthy();
  });

  it("rejects a truncated backup", async () => {
    await expect(importEncrypted("AAAA", "whatever")).rejects.toThrow(/too short|valid/);
  });

  it("rejects a tampered backup", async () => {
    const blob = await exportEncrypted(sample(), "passphrase-1");
    const bytes = Uint8Array.from(atob(blob), (c) => c.charCodeAt(0));
    bytes[bytes.length - 1]! ^= 0x01;
    const tampered = btoa(String.fromCharCode(...bytes));
    await expect(importEncrypted(tampered, "passphrase-1")).rejects.toThrow(/Wrong passphrase|corrupted/);
  });
});
