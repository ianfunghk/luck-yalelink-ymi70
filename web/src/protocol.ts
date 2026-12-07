/**
 * BLE lock inner protocol — pure functions, no I/O.
 *
 * Independently written from the interface description in PROTOCOL_NOTES.md
 * (legacy dialect) and BLE_MAIN_PROTOCOL.md (how these frames travel inside the
 * BLE_Main secure envelope).  Function names match the Python implementation so
 * the two can be cross-checked against each other.
 *
 * Frame layout (PROTOCOL.md §2):
 *
 *     +--------+--------+--------+--------+--------------------+----------+
 *     | Event  | Source | Count  | Length | Data (Length bytes)| Checksum |
 *     | 1 byte | 1 byte | 1 byte | 1 byte | 0..N byte          | 1 byte   |
 *     +--------+--------+--------+--------+--------------------+----------+
 *
 *     Checksum = XOR of every byte in Event|Source|Count|Length|Data.
 */

// ---------------------------------------------------------------------------
// Event / Source enums (PROTOCOL.md §3, §4)
// ---------------------------------------------------------------------------
export const EVENT_LOCK_OPERATION = 0x10;
export const EVENT_GET_LOCK_STATUS = 0x11;
export const EVENT_ALARM_REPORT = 0x30;
/** ``_34_GET_TIME`` — "yyMMddHHmm" + sub-second mode */
export const EVENT_GET_TIME = 0x34;
/** ``_38_GET_TIME`` — epoch seconds + "09" + "00" + "00" */
export const EVENT_GET_TIME_GMT = 0x38;
export const EVENT_REGISTER_COMPLETE = 0x61;
export const EVENT_CONNECTION = 0x70;
export const EVENT_AUTHENTICATION = 0x72;
export const EVENT_ENCKEY = 0x73;
export const EVENT_MODULE_UNIQUE_KEY = 0x77;
export const EVENT_LOCK_PRODUCT_ID = 0x78;
export const EVENT_LOCK_PROTOCOL_VERSION = 0x79;
/** ``_BC_SUB_MODULE_SAVED_BDADDRESSES`` — the lock lists the phone addresses it
 *  has stored credentials for (``data[6:]`` = ``<slot><bdaddr(6)>`` repeated). */
export const EVENT_SAVED_BD_ADDRESSES = 0xbc;
/** ``_B4_SUB_CHANGE_TO_REG_MODE`` — asks the lock to enter registration mode
 *  without physically holding its button (only honoured while authenticated). */
export const EVENT_CHANGE_TO_REG_MODE = 0xb4;
/** ``_74_IREVO_EVENT`` wraps another event: [74][src][count][len][ev][len][data][key] */
export const EVENT_IREVO = 0x74;

export const SOURCE_SMARTPHONE_EVENT = 0xa0;
export const SOURCE_SMARTPHONE_ACK = 0xa1;
export const SOURCE_MODULE_EVENT = 0xb0;
export const SOURCE_MODULE_ACK = 0xb1;

export const MASTER_TYPE_PHONE = 0x00;
export const MASTER_TYPE_BRIDGE = 0x01;

export const LOCK_STATE_UNLOCKED = 0x00;
export const LOCK_STATE_LOCKED = 0xff;
/** ``_12_MOTOR_UNLOCK_DOOR_CLOSE`` — the motor has pulled the bolt back but the
 *  door is still shut.  A YMI70 answers ``12`` for the whole unlock cycle
 *  (~8 s) and turns into ``00`` only once the door is opened.  It is an
 *  UNLOCKED state, not a failure. */
export const LOCK_STATE_MOTOR_UNLOCK_DOOR_CLOSE = 0x12;
/** ``_21_MOTOR_LOCK_DOOR_OPEN`` — deadbolt out, door still standing open. */
export const LOCK_STATE_MOTOR_LOCK_DOOR_OPEN = 0x21;
export const LOCK_COMMAND_UNLOCK = 0x00;
export const LOCK_COMMAND_LOCK = 0xff;

/** Protocol-version report: any valid 28-hex-char value satisfies the lock. */
export const PROTOCOL_VERSION_REPORT = "0000000000000000000000000000";

/** Connection time after which the phone should disconnect (PROTOCOL.md §5). */
export const SHORT_SESSION_LIMIT = 19;

export class ProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProtocolError";
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const HEX_RE = /^[0-9A-F]+$/;
// Separators that may appear in a pasted address / key and are dropped.
// Anything else that is not a hex digit is an error: silently deleting a
// stray character can turn a typo into a *different* valid-length value.
const HEX_SEPARATORS_RE = /[\s:\-_]/g;
const NON_HEX = /[^0-9A-F]/;

export function normalizeHex(value: string): string {
  const cleaned = value.replace(HEX_SEPARATORS_RE, "").toUpperCase();
  if (cleaned && !HEX_RE.test(cleaned)) {
    const bad = cleaned.match(NON_HEX)?.[0] ?? "?";
    throw new ProtocolError(`Hex value contains non-hex character '${bad}'`);
  }
  if (cleaned.length % 2 !== 0) {
    throw new ProtocolError("Hex value must contain complete bytes");
  }
  return cleaned;
}

/** Normalise a Bluetooth MAC to ``AA:BB:CC:DD:EE:FF``. */
export function normalizeAddress(value: string): string {
  const compact = value.replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
  if (compact.length !== 12) {
    throw new ProtocolError("Bluetooth address must be 12 hexadecimal characters");
  }
  return compact.match(/.{2}/g)!.join(":");
}

/** Normalise a Bluetooth MAC to ``AABBCCDDEEFF``. */
export function compactAddress(value: string): string {
  return normalizeAddress(value).replace(/:/g, "");
}

/** Normalise the productInfo key (6 bytes; some firmware appends 2 padding bytes). */
export function normalizeProductInfo(value: string): string {
  const normalized = normalizeHex(value);
  if (normalized.length !== 12 && normalized.length !== 16) {
    throw new ProtocolError("Product info must be either 12 or 16 hexadecimal characters");
  }
  return normalized;
}

/** XOR every byte together. */
export function checksum(data: Uint8Array): number {
  let ck = 0;
  for (const b of data) ck ^= b;
  return ck & 0xff;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export function hexToBytes(hex: string): Uint8Array {
  // Accept what ``normalizeHex`` accepts (separators, either case) but do NOT
  // silently repair malformed input the way ``normalizeAddress`` does: a
  // pasted key with a typo must fail, not turn into a different key.
  const clean = hex.replace(HEX_SEPARATORS_RE, "");
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9A-Fa-f]+$/.test(clean)) {
    throw new ProtocolError("Hex value must contain complete bytes");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------
export interface Frame {
  readonly event: number;
  readonly source: number;
  readonly count: number;
  readonly data: Uint8Array;
  readonly checksumByte: number;
}

export function frameLength(f: Frame): number {
  return f.data.length;
}

export function frameToBytes(f: Frame): Uint8Array {
  const body = new Uint8Array(4 + f.data.length);
  body[0] = f.event;
  body[1] = f.source;
  body[2] = f.count & 0xff;
  body[3] = f.data.length;
  body.set(f.data, 4);
  const out = new Uint8Array(body.length + 1);
  out.set(body);
  out[out.length - 1] = checksum(body);
  return out;
}

export function frameToHex(f: Frame): string {
  return toHex(frameToBytes(f)).toUpperCase();
}

/** Build a frame and append its XOR checksum. */
export function buildFrame(event: number, source: number, count: number, data: Uint8Array = new Uint8Array(0)): Uint8Array {
  if (!(event >= 0 && event <= 0xff && source >= 0 && source <= 0xff)) {
    throw new ProtocolError("Event and source must be 1 byte");
  }
  if (data.length > 0xff) throw new ProtocolError("Data must be at most 255 bytes");
  const body = new Uint8Array(4 + data.length);
  body[0] = event;
  body[1] = source;
  body[2] = count & 0xff;
  body[3] = data.length;
  body.set(data, 4);
  const out = new Uint8Array(body.length + 1);
  out.set(body);
  out[out.length - 1] = checksum(body);
  return out;
}

/** Parse and checksum-validate a frame received from the lock. */
export function parseFrame(payload: Uint8Array): Frame {
  const raw = payload;
  if (raw.length < 5) throw new ProtocolError("Frame is shorter than the minimum 5 bytes");
  const event = raw[0]!,
    source = raw[1]!,
    count = raw[2]!,
    length = raw[3]!;
  if (raw.length !== 4 + length + 1) throw new ProtocolError("Frame length does not match payload length");
  const data = raw.slice(4, 4 + length);
  const ck = raw[raw.length - 1]!;
  const calculated = checksum(raw.subarray(0, raw.length - 1));
  if (calculated !== ck) {
    throw new ProtocolError(`Checksum mismatch: expected ${hex2(ck)}, calculated ${hex2(calculated)}`);
  }
  return { event, source, count, data, checksumByte: ck };
}

function hex2(n: number): string {
  return n.toString(16).padStart(2, "0").toUpperCase();
}

// ---------------------------------------------------------------------------
// Authentication (PROTOCOL.md §8)
// ---------------------------------------------------------------------------
// Permutation table: challenge byte i is answered with (c[i] + key[PERM[i]]).
const AUTH_PERMUTATION = [0, 1, 2, 3, 4, 2, 5, 3, 2, 1, 0, 5] as const;

/** Compute the 12-byte 0x72 challenge response from the 6-byte product key. */
export function encodeAuthCounter(challenge: Uint8Array, productInfo: string): Uint8Array {
  if (challenge.length !== 12) throw new ProtocolError("Authentication challenge must be exactly 12 bytes");
  const key = hexToBytes(normalizeProductInfo(productInfo));
  if (key.length < 6) throw new ProtocolError("Product key must be at least 6 bytes");
  const out = new Uint8Array(12);
  for (let i = 0; i < 12; i++) {
    out[i] = (challenge[i]! + key[AUTH_PERMUTATION[i]!]!) & 0xff;
  }
  return out;
}

/** Invert ``encodeAuthCounter`` to recover the 6-byte key (owner key recovery).
 *
 * Because ``PERM`` reuses key indices, a genuine pair is *self-checking*: a
 * value seen twice must agree both times, otherwise the pair was not produced
 * by this scheme and we refuse rather than return a plausible-looking key.
 */
export function recoverProductInfo(challenge: Uint8Array, response: Uint8Array): string {
  if (challenge.length !== 12 || response.length !== 12) {
    throw new ProtocolError("Challenge and response must both be exactly 12 bytes");
  }
  const key = new Uint8Array(6);
  const seen: boolean[] = new Array(6).fill(false);
  for (let i = 0; i < AUTH_PERMUTATION.length; i++) {
    const k = AUTH_PERMUTATION[i]!;
    const derived = (response[i]! - challenge[i]!) & 0xff;
    if (seen[k]) {
      if (key[k] !== derived) {
        throw new ProtocolError(`Inconsistent pair: key byte ${k} is both ${hex2(key[k]!)} and ${hex2(derived)}`);
      }
      continue;
    }
    seen[k] = true;
    key[k] = derived;
  }
  return toHex(key).toUpperCase() + "0000";
}

// ---------------------------------------------------------------------------
// Connection event payload (PROTOCOL.md §5)
// ---------------------------------------------------------------------------
export interface ConnectionData {
  readonly operationMode: number;
  readonly protocolType: number;
  readonly bridgeProvisioned: number;
  readonly linkSecurity: number;
  readonly connectionTime: number;
  readonly bdAddress: string;
  readonly lockAvailable: boolean | null;
  readonly regCount: number;
}

export function isRegistrationMode(cd: ConnectionData): boolean {
  return cd.operationMode !== 0;
}
export function isAllBadDisconnectRequest(cd: ConnectionData): boolean {
  return (
    cd.operationMode === 0 &&
    cd.protocolType === 0 &&
    cd.bridgeProvisioned === 0 &&
    cd.linkSecurity === 0xff &&
    cd.connectionTime === 0xff
  );
}
export function shouldDisconnect(cd: ConnectionData): boolean {
  return cd.connectionTime > SHORT_SESSION_LIMIT;
}

/** Every *sub* event travels inside a ``_74_IREVO_EVENT`` envelope; plain lock
 *  operations (0x10 / 0x11) are sent bare.  Wrapping is decided by the event,
 *  never by the payload length. */
export const SUB_EVENTS_WRAPPED: ReadonlySet<number> = new Set([
  0x70, 0x71, 0x72, 0x73, 0x76, 0x77, 0x78, 0x79,
  0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9,
  0xba, 0xbb, 0xbc, 0xbd, 0xbe,
  0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
  0xad, 0xae, 0xaf, 0xc1, 0xc2, 0xc3,
]);

/** Unwrap a ``_74_IREVO_EVENT`` frame.
 *
 * Layout: ``[74][src][count][len][innerEvent][innerData…][key]`` — there is
 * **no inner length byte**; the outer ``len`` already covers the inner event
 * byte plus its payload.  Returns the frame unchanged when it is not a 0x74 wrapper.
 */
export function unwrapIrevoFrame(frame: Frame): Frame {
  if (frame.event !== EVENT_IREVO || frame.data.length < 1) return frame;
  const innerEvent = frame.data[0]!;
  const innerData = frame.data.slice(1);
  return {
    event: innerEvent,
    source: frame.source,
    count: frame.count,
    data: innerData,
    checksumByte: checksum(concatBytes(new Uint8Array([innerEvent, frame.source, frame.count, innerData.length]), innerData)),
  };
}

/** Wrap a sub event for the wire.
 *
 * YMI70 ignores a bare ``_70`` / ``_72`` reply; the phone must echo the
 * ``_74`` envelope: ``[74][src][count][1+len(data)][event][data][XOR]``.
 */
export function wrapIrevoFrame(event: number, source: number, count: number, data: Uint8Array = new Uint8Array(0)): Uint8Array {
  return buildFrame(EVENT_IREVO, source, count, concatBytes(new Uint8Array([event]), data));
}

/** Parse a ``_70_SUB_CONNECTION_EVENT`` payload.
 *
 * Two layouts exist in the firmware:
 *   normal mode — 12 bytes: [opMode][protoType][bridgeProv][linkSec][connTime][bdaddr(6)][state]
 *   registration mode — 10 bytes:
 *     [bridgeProv][bdAddrSource][bdaddr(6)][regCount][connMode]
 * The registration layout is recognised by its length.
 */
export function parseConnectionData(data: Uint8Array): ConnectionData {
  if (data.length === 10) {
    return {
      operationMode: 0,
      protocolType: 0,
      bridgeProvisioned: data[0]!,
      linkSecurity: 0,
      connectionTime: 0,
      bdAddress: toHex(data.subarray(2, 8)).toUpperCase(),
      lockAvailable: null,
      regCount: data[8]!,
    };
  }
  if (data.length !== 12) throw new ProtocolError("Connection event payload must be 10 or 12 bytes");
  const last = data[11]!;
  let lockAvailable: boolean | null;
  if (last === LOCK_STATE_UNLOCKED) lockAvailable = false;
  else if (last === LOCK_STATE_LOCKED) lockAvailable = true;
  else lockAvailable = null;
  return {
    operationMode: data[0]!,
    protocolType: data[1]!,
    bridgeProvisioned: data[2]!,
    linkSecurity: data[3]!,
    connectionTime: data[4]!,
    bdAddress: toHex(data.subarray(5, 11)).toUpperCase(),
    lockAvailable,
    regCount: 0,
  };
}

/** Build the 0x70 ACK payload: MasterType(PHONE) + phone BD address. */
export function connectionAckPayload(controllerAddress: string): Uint8Array {
  return concatBytes(new Uint8Array([MASTER_TYPE_PHONE]), hexToBytes(compactAddress(controllerAddress)));
}

/** Parse the ``_BC_SUB_MODULE_SAVED_BDADDRESSES`` answer.
 *
 * The body starts after a 3-byte prefix (6 hex chars), so it is
 * ``<slot><bdaddr(6)>`` repeated — 7 bytes per stored phone.  Malformed
 * tails are skipped rather than raising, because a firmware revision may pad
 * the list.
 *
 * Returns ``[[slotHex, AABBCCDDEEFF], …]``.
 */
export function parseSavedBdAddresses(data: Uint8Array): Array<[string, string]> {
  const body = data.subarray(3);
  const entries: Array<[string, string]> = [];
  for (let off = 0; off < body.length - 6; off += 7) {
    const chunk = body.subarray(off, off + 7);
    if (chunk.length < 7) break;
    entries.push([toHex(chunk.subarray(0, 1)).toUpperCase(), toHex(chunk.subarray(1)).toUpperCase()]);
  }
  return entries;
}

/** ``_34_GET_TIME`` answer — ASCII "yyMMddHHmm" plus the sub-second mode byte. */
export function buildTimePayload(when: Date = new Date()): Uint8Array {
  const yy = String(when.getFullYear() % 100).padStart(2, "0");
  const MM = String(when.getMonth() + 1).padStart(2, "0");
  const dd = String(when.getDate()).padStart(2, "0");
  const HH = String(when.getHours()).padStart(2, "0");
  const mm = String(when.getMinutes()).padStart(2, "0");
  return concatBytes(new TextEncoder().encode(`${yy}${MM}${dd}${HH}${mm}`), new Uint8Array([0x02]));
}

/** ``_38_GET_TIME`` answer — epoch seconds (min 4 bytes) + ``09 00 00``. */
export function buildGmtTimePayload(when: Date = new Date()): Uint8Array {
  const epoch = Math.floor(when.getTime() / 1000);
  const byteLen = Math.max(4, Math.ceil(epoch.toString(16).length / 2));
  const out = new Uint8Array(byteLen + 3);
  // Big-endian; ``epoch`` is positive so this simple division loop is exact.
  let v = epoch;
  for (let i = byteLen - 1; i >= 0; i--) {
    out[i] = v % 256;
    v = Math.floor(v / 256);
  }
  out[byteLen] = 0x09;
  return out;
}

// ---------------------------------------------------------------------------
// Lock state / alarm decoding
// ---------------------------------------------------------------------------
/** True=locked / False=unlocked / null=unknown for a 0x11 ACK.
 *
 * ``12`` is accepted as UNLOCKED (``_12_MOTOR_UNLOCK_DOOR_CLOSE`` — bolt back,
 * door still closed) and ``21`` as LOCKED (``_21_MOTOR_LOCK_DOOR_OPEN``).
 */
export function lockStateFromPayload(data: Uint8Array): boolean | null {
  if (data.length !== 1) return null;
  const b = data[0]!;
  if (b === LOCK_STATE_LOCKED || b === LOCK_STATE_MOTOR_LOCK_DOOR_OPEN) return true;
  if (b === LOCK_STATE_UNLOCKED || b === LOCK_STATE_MOTOR_UNLOCK_DOOR_CLOSE) return false;
  return null;
}

/** ``_30_ALARM_REPORT`` codes.  Keys are the full hex string first, then the
 *  two-char group prefix (``AlarmEnums.getAlarmType``). */
export const ALARM_NAMES: Readonly<Record<string, string>> = {
  "1901": "RF_UNLOCK",
  "1904": "RF_UNLOCK_IN_PROGRESS",
  "1801": "RF_LOCK",
  "1B01": "AUTO_LOCK_LOCKED",
  "12": "KEYPAD_LOCK",
  "13": "KEYPAD_UNLOCK",
  "1501": "MANUAL_LOCK_CYLINDER_INTHUMBTURN_HANDLE",
  "1502": "MANUAL_LOCK_TOUCH_FUNCTION",
  "1503": "MANUAL_LOCK_INSIDE_BUTTON",
  "1601": "MANUAL_UNLOCK_CYLINDER_INTHUMBTURN_HANDLE",
  "1602": "MANUAL_UNLOCK_INSIDE_BUTTON",
  "9A00": "PERMANENT_UNLOCK",
  "9AFF": "PERMANENT_LOCK",
  "9C01": "LOCK_FAIL_INNER_FORCE_LOCK",
  "9C02": "UNLOCK_FAIL_INNER_FORCE_LOCK",
  "0900": "ALARM_DEADBOLD_JAM_LOCKING",
  "0901": "ALARM_DEADBOLD_JAM_UNLOCKING",
  "A701": "ALARM_LOW_BATTERY",
};

const ALARM_UNLOCKED = new Set(["1901", "1904", "13", "1601", "1602", "9A00"]);
const ALARM_LOCKED = new Set(["1801", "1B01", "12", "1501", "1502", "1503", "9AFF"]);

export function alarmName(hexstr: string): string | null {
  const code = normalizeHex(hexstr).toUpperCase();
  return ALARM_NAMES[code] ?? ALARM_NAMES[code.slice(0, 2)] ?? null;
}

export function alarmLockState(hexstr: string): boolean | null {
  const code = normalizeHex(hexstr).toUpperCase();
  if (ALARM_UNLOCKED.has(code) || ALARM_UNLOCKED.has(code.slice(0, 2))) return false;
  if (ALARM_LOCKED.has(code) || ALARM_LOCKED.has(code.slice(0, 2))) return true;
  return null;
}
