/**
 * "BLE_Main" secure envelope (Curve25519 ECDH + PBKDF2 + AES-128-ECB).
 *
 * Independently written TypeScript implementation of the interface described
 * in ``BLE_MAIN_PROTOCOL.md``.  It shares its known-answer test vectors with
 * the Python implementation (``yalelink/secure.py``) so the two can be
 * cross-checked, but neither is a port of the other or of any vendor code.
 *
 * Layering:
 *
 *     +---------------------------------------------------------------+
 *     | Secure frame  (20-byte GATT frame, this module)               |
 *     |   [type][num][tot][AES-128-ECB(userData 15B)][XOR checksum] |
 *     +---------------------------------------------------------------+
 *              userData plaintext = [len][validData][random padding]
 *
 * For PT_05_APPLICATION_EVENT the inner ``validData`` is the legacy inner-frame
 * string (``protocol.buildFrame``).
 *
 * Keys:
 *
 *     SKr / EKr   long-term handshake key (stored on lock + phone)
 *     SKc / EKc   per-connection key = SHA256(Curve25519(phone_priv, lock_pub))
 *     EK(k)       = PBKDF2-HMAC-SHA1(SHA256(hex(MD5(k)) || counter), salt=k, 128 iters, 16 bytes)
 */

import {
  aesEcbDecryptBlock,
  aesEcbEncryptBlock,
  asciiBytes,
  md5Bytes,
  pbkdf2HmacSha1,
  randomBytes,
  randomX25519PrivateKey,
  sha256Bytes,
  x25519PublicKey,
  x25519SharedSecretRaw,
} from "./crypto";
import { concatBytes, hexToBytes, toHex } from "./protocol";

// ---------------------------------------------------------------------------
// PacketType / NACKType
// ---------------------------------------------------------------------------
export const PT_PUBLIC_KEY = 0x01; // public key (normal mode)
export const PT_PUBLIC_KEY_ACK = 0x02; // public key acknowledged
export const PT_AUTHENTICATION = 0x03; // proof of session key
export const PT_UPDATE_EVENT = 0x04; // update event
export const PT_APPLICATION_EVENT = 0x05; // application event (legacy inner frame)
export const PT_PUBLIC_KEY_REGMODE = 0x06; // public key (registration mode)
export const PT_PUBLIC_KEY_ACK_REGMODE = 0x07; // public key acknowledged (registration mode)
export const PT_NACK = 0x10; // negative acknowledgement (plaintext)

export const NACK_CRC = 0x01;
export const NACK_TIMEOUT = 0x02;
export const NACK_MISSING_FRAME = 0x03;
export const NACK_DECRYPTION_FAIL = 0x04;
export const NACK_DATA_LEN_ERROR = 0x05;
export const NACK_FRAME_COUNT_ERROR = 0x06;

// Pre-auth beacon mode byte.  This is the byte the lock sends in its *beacon*
// (``00 00 <mode> <bd> ...``).
export const MODE_NORMAL = 0x11; // normal mode
export const MODE_REGISTRATION = 0x12; // registration mode
export const MODE_ALREADY_OPEN = 0x13;
export const MODE_DELETED = 0x14;
export const MODE_MASTER_CONFIG = 0x15;
export const MODE_LOCKOUT_3MIN = 0x1a; // 3-minute lockout after repeated auth failures

// Mode byte encoded in the *advertised service UUID*.  A different enumeration
// from the beacon: the same "NORMAL" lock advertises ``10`` but beacons ``11``.
// Do not "fix" one to match the other.
export const ADVT_MODE_NORMAL = 0x10;
export const ADVT_MODE_REGISTRATION = 0x12;
export const ADVT_MODE_MASTER_CONFIG = 0x15;

export const DEFAULT_COUNTER_KEY = "0000000000000000"; // fixed counter used by the KDF
export const FRAME_LEN = 20;
export const USER_DATA_LEN = 16; // [len(1)][valid][random padding] — always exactly one AES block
export const MAX_VALID_LEN = 15; // max valid bytes per frame (1 length byte + 15)
export const CIPHER_LEN = 16;

export class SecureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecureError";
  }
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------
export function sha256(data: Uint8Array): Uint8Array {
  return sha256Bytes(data);
}

export function md5(data: Uint8Array): Uint8Array {
  return md5Bytes(data);
}

/** CRC-32 (IEEE 802.3, reflected) as 8 lowercase hex chars. */
export function crc32Hex(data: Uint8Array): string {
  return crc32(data).toString(16).padStart(8, "0");
}

/** XOR of every byte, masked to 8 bits — the frame checksum. */
export function xorChecksum(data: Uint8Array): number {
  let ck = 0;
  for (const b of data) ck ^= b;
  return ck & 0xff;
}

// IEEE 802.3 polynomial, reflected (the standard CRC-32 table).
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const b of data) crc = CRC32_TABLE[(crc ^ b) & 0xff]! ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** AES/ECB/NoPadding on a single 16-byte block — encrypt. */
export function aes128EcbEncrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
  if (key.length !== 16) throw new SecureError("AES-128 key must be 16 bytes");
  if (block.length !== 16) throw new SecureError("AES-ECB block must be exactly 16 bytes (NoPadding)");
  return aesEcbEncryptBlock(key, block);
}

/** AES/ECB/NoPadding on a single 16-byte block — decrypt. */
export function aes128EcbDecrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
  if (key.length !== 16) throw new SecureError("AES-128 key must be 16 bytes");
  if (block.length !== 16) throw new SecureError("AES-ECB block must be exactly 16 bytes (NoPadding)");
  return aesEcbDecryptBlock(key, block);
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------
/** SHA-256 over the *bytes* a hex string decodes to (not over the ASCII text).
 *
 * The KDF on the lock side hex-decodes its string argument **before** hashing,
 * so a hex string is decoded to bytes first:  ``SHA256(bytes.fromhex(s))``.
 */
export function sha256HexString(s: string): Uint8Array {
  return sha256(hexToBytes(s));
}

/** Uppercase hex, no separators. */
export function toHexUpper(data: Uint8Array): string {
  return toHex(data).toUpperCase();
}

/** Derive an AES-128 envelope key (EKr or EKc) from a 32-byte secret.
 *
 * password = SHA256_hex_string( toHexString(MD5(key)) || counter )
 *            -> ``SHA256(bytes.fromhex(hex(MD5(key)).upper() + counter))``
 *               i.e. the hex string is **hex-decoded before hashing**.
 * salt     = toHexString(key).toLowerCase().getBytes()  -> 64 ASCII bytes
 * PBKDF2-HMAC-SHA1, 128 iterations, 128-bit output.
 */
export function deriveEk(key: Uint8Array, counter: string = DEFAULT_COUNTER_KEY): Uint8Array {
  if (key.length !== 32) throw new SecureError("SKr/SKc must be 32 bytes (SHA256 output)");
  const md5Hex = toHexUpper(md5(key));
  const password = sha256HexString(md5Hex + counter);
  // The PBKDF2 step lowercases its password argument (already 64 lowercase chars here)
  const passwordBytes = asciiBytes(toHexUpper(password).toLowerCase());
  const salt = asciiBytes(toHexUpper(key).toLowerCase());
  return pbkdf2HmacSha1(passwordBytes, salt, 128, 16);
}

/** Raw 32-byte X25519 shared secret (before the SHA-256 in ``ecdhSharedSecret``). */
export function x25519RawShared(privateKey: Uint8Array, peerPublic: Uint8Array): Uint8Array {
  if (peerPublic.length !== 32) throw new SecureError("Curve25519 public key must be 32 bytes");
  return x25519SharedSecretRaw(privateKey, peerPublic);
}

/** Session key: SKc = SHA256(Curve25519(priv, peer_pub)). */
export function ecdhSharedSecret(privateKey: Uint8Array, peerPublic: Uint8Array): Uint8Array {
  return sha256(x25519RawShared(privateKey, peerPublic));
}

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------
export interface SecureFrame {
  packetType: number;
  currentPacketNumber: number;
  totalPacketCount: number;
  /** 16 bytes as transmitted (or plaintext user-data for unencrypted types) */
  cipher: Uint8Array;
  checksum: number;
  validData: Uint8Array;
  randomData: Uint8Array;
  checksumError: boolean;
}

export function secureFrameToBytes(frame: SecureFrame): Uint8Array {
  const body = concatBytes(
    new Uint8Array([frame.packetType, frame.currentPacketNumber & 0xff, frame.totalPacketCount & 0xff]),
    frame.cipher,
  );
  const out = new Uint8Array(body.length + 1);
  out.set(body);
  out[out.length - 1] = xorChecksum(body);
  return out;
}

export function secureFrameParse(raw: Uint8Array): SecureFrame {
  if (raw.length !== FRAME_LEN) {
    throw new SecureError(`Secure frame must be ${FRAME_LEN} bytes, got ${raw.length}`);
  }
  const body = raw.subarray(0, 19);
  const ck = raw[19]!;
  const cipher = raw.slice(3, 19);
  return {
    packetType: body[0]!,
    currentPacketNumber: body[1]!,
    totalPacketCount: body[2]!,
    cipher,
    checksum: ck,
    validData: new Uint8Array(0),
    randomData: new Uint8Array(0),
    checksumError: xorChecksum(body) !== ck,
  };
}

/** Types that are normally AES-encrypted (everything except NACK). */
export function isEncryptedType(frame: SecureFrame): boolean {
  return frame.packetType !== PT_NACK;
}

function padUserData(valid: Uint8Array): Uint8Array {
  if (valid.length > MAX_VALID_LEN) {
    throw new SecureError(`valid data must fit in ${MAX_VALID_LEN} bytes`);
  }
  return concatBytes(new Uint8Array([valid.length]), valid, randomBytes(USER_DATA_LEN - 1 - valid.length));
}

function unpadUserData(block: Uint8Array): { valid: Uint8Array; random: Uint8Array } {
  if (block.length !== USER_DATA_LEN) throw new SecureError("user data must be 16 bytes");
  const n = block[0]!;
  if (n > MAX_VALID_LEN) throw new SecureError(`declared valid length ${n} exceeds frame capacity`);
  return { valid: block.slice(1, 1 + n), random: block.slice(1 + n) };
}

/** Encrypt a 16-byte padded plaintext block into a 16-byte block. */
export function encryptUserData(valid: Uint8Array, key: Uint8Array): Uint8Array {
  return aes128EcbEncrypt(key, padUserData(valid));
}

/** Decrypt a 16-byte block and return the inner ``validData``. */
export function decryptUserData(block: Uint8Array, key: Uint8Array): Uint8Array {
  return unpadUserData(aes128EcbDecrypt(key, block)).valid;
}

/** Split ``valid`` into secure frames ready to send.
 *
 * Payloads are split into ceil(len/15) frames of up to 15 valid bytes each.
 * Each frame's user data is padded to 16 bytes and AES-encrypted with ``key``.
 *
 * ``key=null`` sends the user data **in plaintext** — used for NACK frames
 * and registration-mode PT 06/07 pubkey frames.
 */
export function buildSecureFrames(valid: Uint8Array, packetType: number, key: Uint8Array | null): SecureFrame[] {
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < valid.length || chunks.length === 0; i += MAX_VALID_LEN) {
    chunks.push(valid.slice(i, i + MAX_VALID_LEN));
    if (valid.length === 0) break;
  }
  const total = chunks.length;
  return chunks.map((chunk, idx) => {
    const cipher = key === null ? padUserData(chunk) : encryptUserData(chunk, key);
    return emptyFrame(packetType, idx + 1, total, cipher);
  });
}

function emptyFrame(packetType: number, num: number, total: number, cipher: Uint8Array): SecureFrame {
  return {
    packetType,
    currentPacketNumber: num,
    totalPacketCount: total,
    cipher,
    checksum: 0,
    validData: new Uint8Array(0),
    randomData: new Uint8Array(0),
    checksumError: false,
  };
}

/** Return the inner ``validData`` of a received frame.
 *
 * ``key=null`` for plaintext types (NACK / registration-mode pubkey).  Raises
 * ``SecureError`` on checksum or length errors so the caller can send a NACK.
 */
export function decryptSecureFrame(frame: SecureFrame, key: Uint8Array | null): Uint8Array {
  if (frame.checksumError) throw new SecureError("checksum mismatch");
  if (key === null) return unpadUserData(frame.cipher).valid;
  return decryptUserData(frame.cipher, key);
}

/** Concatenate the ``validData`` of ordered frames. */
export function reassemble(frames: Iterable<Uint8Array>): Uint8Array {
  return concatBytes(...Array.from(frames));
}

// ---------------------------------------------------------------------------
// Advertisement
// ---------------------------------------------------------------------------
// The lock encodes its state in the advertised 128-bit service UUID:
//   FFE0 <bdaddr 12 hex> <mode 2> <source 2> <alarm 8> <moduleVersion 2> + 000000000000
export const ADVT_SERVICE_PREFIX = "ffe0";

export interface AdvertisingData {
  readonly bdAddress: string; // 12 hex chars
  readonly mode: number; // advertised mode (0x10 normal, 0x12 pack-reg, 0x15 master, …)
  readonly source: number; // source byte
  readonly alarm: string; // 8 hex chars
  readonly moduleVersion: number;
}

export function isRegistrationAdvt(advt: AdvertisingData): boolean {
  return advt.mode === ADVT_MODE_REGISTRATION;
}
export function isNormalAdvt(advt: AdvertisingData): boolean {
  // Advert value 0x10 — NOT MODE_NORMAL (0x11), which is the beacon byte.
  return advt.mode === ADVT_MODE_NORMAL;
}

/** Decode a service UUID from a scan into an ``AdvertisingData``.
 *
 * Returns ``null`` if the UUID is not a lock advertisement.  Android
 * reports the UUID little-endian; both the natural and reversed nibble order
 * are accepted.
 */
export function parseAdvertisingUuid(uuid: string): AdvertisingData | null {
  let compact = (uuid.toLowerCase().match(/[0-9a-z]/g) ?? []).join("");
  if (compact.length !== 32) return null;
  if (!compact.startsWith(ADVT_SERVICE_PREFIX)) {
    // macOS may present the 128-bit UUID byte-reversed
    const reversed = compact.match(/.{2}/g)!.reverse().join("");
    if (!reversed.startsWith(ADVT_SERVICE_PREFIX)) return null;
    compact = reversed;
  }
  const bd = compact.slice(4, 16);
  try {
    const mode = parseInt(compact.slice(16, 18), 16);
    const source = parseInt(compact.slice(18, 20), 16);
    const version = parseInt(compact.slice(28, 30), 16);
    return {
      bdAddress: bd.toUpperCase(),
      mode,
      source,
      alarm: compact.slice(20, 28).toUpperCase(),
      moduleVersion: version,
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Security model
// ---------------------------------------------------------------------------
/** Holds the long-term ``skr/ekr`` and per-session ``skc/ekc``. */
export interface SecurityModel {
  skr: Uint8Array | null; // 32 bytes, long-term
  ekr: Uint8Array | null; // 16 bytes
  skc: Uint8Array | null; // 32 bytes, session
  ekc: Uint8Array | null; // 16 bytes
  /** Phone's Curve25519 private key (32 bytes). */
  privateKey: Uint8Array;
  /** Raw X25519 output of the last ``calculateSkcEkc`` (diagnostics only). */
  rawShared: Uint8Array | null;
  /** Lock's ephemeral pubkey (diagnostics only). */
  lockPublicKey: Uint8Array | null;
}

export function newSecurityModel(opts: { skr?: Uint8Array | null; privateKey?: Uint8Array } = {}): SecurityModel {
  return {
    skr: opts.skr ?? null,
    ekr: null,
    skc: null,
  ekc: null,
    privateKey: opts.privateKey ?? randomX25519PrivateKey(),
    rawShared: null,
    lockPublicKey: null,
  };
}

/** Normal mode: start from a known long-term key (SKr). */
export function forNormalMode(skr: Uint8Array): SecurityModel {
  const model = newSecurityModel({ skr });
  model.ekr = deriveEk(skr);
  return model;
}

/** Registration mode: no SKr, plaintext handshake. */
export function forRegistrationMode(): SecurityModel {
  return newSecurityModel();
}

/** Phone's Curve25519 public key (32 bytes). */
export function publicKey(model: SecurityModel): Uint8Array {
  return x25519PublicKey(model.privateKey);
}

/** Derive the session key from the lock's ephemeral key. */
export function calculateSkcEkc(model: SecurityModel, lockPublicKey: Uint8Array, counter: string = DEFAULT_COUNTER_KEY): void {
  model.rawShared = x25519RawShared(model.privateKey, lockPublicKey);
  model.lockPublicKey = lockPublicKey;
  model.skc = sha256(model.rawShared);
  model.ekc = deriveEk(model.skc, counter);
}

/** Authentication proof: CRC32(skc) as 8 lowercase hex chars.
 *
 * This is a *hex string*: the length byte is set to ``len/2`` and the wire
 * carries those 4 bytes, so the lock's parser sees ``04 <crc32 bytes>``.
 */
export function authProof(model: SecurityModel): string {
  if (model.skc === null) throw new SecureError("session key not derived yet");
  return crc32Hex(model.skc);
}

/** Diagnostic keyword → proof value.  Only the keywords the CLI exposes; any
 *  other spec must be exactly 8 hex chars. */
export function resolveProof(model: SecurityModel, spec: string): string {
  const kw = spec.trim().toLowerCase();
  if (kw === "skc") return crc32Hex(model.skc ?? new Uint8Array());
  if (kw === "skr") return crc32Hex(model.skr ?? new Uint8Array());
  if (kw === "ekc") return crc32Hex(model.ekc ?? new Uint8Array());
  if (kw === "ekr") return crc32Hex(model.ekr ?? new Uint8Array());
  if (kw === "raw") {
    if (model.rawShared === null || model.skc === null) throw new SecureError("session key not derived yet");
    return crc32Hex(model.rawShared);
  }
  if (kw === "skr-ecdh") {
    if (model.skr === null || model.lockPublicKey === null) throw new SecureError("need SKr and the lock pubkey for skr-ecdh");
    return crc32Hex(sha256(x25519RawShared(model.skr, model.lockPublicKey)));
  }
  if (/^[0-9a-f]{8}$/.test(kw)) return kw;
  throw new SecureError(`invalid proof spec ${spec}: use skc/skr/ekc/ekr/raw or 8 hex chars`);
}
