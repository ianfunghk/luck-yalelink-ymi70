/**
 * Thin wrapper over the ``@noble`` libraries — every primitive the BLE_Main
 * protocol needs, behind one module so ``secure.ts`` stays free of library
 * details.
 *
 * Why noble rather than WebCrypto: the platform API has no MD5 and no AES-ECB,
 * both of which this protocol's key derivation and envelope rely on, and its
 * X25519 support is still uneven across Chromium builds.  The noble libraries
 * are small, audited, and synchronous — which matters because a lock reply
 * has to be decrypted inside the ``characteristicvaluechanged`` handler.
 */
import { x25519 } from "@noble/curves/ed25519";
import { md5 } from "@noble/hashes/legacy";
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha1 } from "@noble/hashes/sha1";
import { sha256 } from "@noble/hashes/sha2";
import { ecb } from "@noble/ciphers/aes";

export type Bytes = Uint8Array;

export function sha256Bytes(data: Bytes): Bytes {
  return sha256(data);
}

export function md5Bytes(data: Bytes): Bytes {
  return md5(data);
}

/** PBKDF2-HMAC-SHA1 (RFC 8018, PRF = HMAC-SHA-1). */
export function pbkdf2HmacSha1(password: Bytes, salt: Bytes, iterations: number, length: number): Bytes {
  return pbkdf2(sha1, password, salt, { c: iterations, dkLen: length });
}

/** AES-128-ECB on a single 16-byte block (NoPadding).
 *
 * ``@noble/ciphers``' ECB is a *stream* cipher that appends a PKCS#7 block by
 * default; the lock's ``AES/ECB/NoPadding`` does not.  ``disablePadding`` gives
 * the raw single-block primitive, which is what every frame here is (one
 * 16-byte block, always — the user data is padded to 16 before encryption).
 */
export function aesEcbEncryptBlock(key: Bytes, block: Bytes): Bytes {
  if (key.length !== 16) throw new Error("AES-128 key must be 16 bytes");
  if (block.length !== 16) throw new Error("AES-ECB block must be exactly 16 bytes (NoPadding)");
  return ecb(key, { disablePadding: true }).encrypt(block);
}

export function aesEcbDecryptBlock(key: Bytes, block: Bytes): Bytes {
  if (key.length !== 16) throw new Error("AES-128 key must be 16 bytes");
  if (block.length !== 16) throw new Error("AES-ECB block must be exactly 16 bytes (NoPadding)");
  return ecb(key, { disablePadding: true }).decrypt(block);
}

export function randomBytes(n: number): Bytes {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

export function randomX25519PrivateKey(): Bytes {
  // ``@noble/curves`` already clamps the scalar before use, so a random
  // 32-byte value is a valid private key.
  return x25519.utils.randomPrivateKey();
}

export function x25519PublicKey(privateKey: Bytes): Bytes {
  return x25519.getPublicKey(privateKey);
}

/** Raw 32-byte X25519 shared secret (before the SHA-256 in ``ecdhSharedSecret``). */
export function x25519SharedSecretRaw(privateKey: Bytes, peerPublic: Bytes): Bytes {
  if (peerPublic.length !== 32) throw new Error("Curve25519 public key must be 32 bytes");
  return x25519.getSharedSecret(privateKey, peerPublic);
}

export function asciiBytes(s: string): Bytes {
  return new TextEncoder().encode(s);
}
