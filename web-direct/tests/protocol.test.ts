/** Known-answer tests for ``src/protocol.ts`` — the same vectors ``tests/test_protocol.py`` pins. */
import { describe, expect, it } from "vitest";
import * as p from "../src/protocol";

// Synthetic identifiers from tests/conftest.py — never a real lock.
const LOCK_BD = "C0FFEE123456";
const LOCAL_BD = "0BADCAFE1234";
const PHONE_BD = "BEEF00AABBCC";

const bytes = (hexstr: string): Uint8Array => p.hexToBytes(hexstr);
const hex = (b: Uint8Array): string => p.toHex(b).toUpperCase();

// --- Published known-answer from the CVE-2019-17627 write-up ---
// request  = FB 2B 30 5B 06 31 2B 5C 11 42 31 73
// response = EA 83 2C 29 71 2D C5 2A 0D 9A 20 0D
// key      = EF 58 FC CE 6B 9A
const CVE_REQUEST = bytes("FB2B305B06312B5C11423173");
const CVE_RESPONSE = bytes("EA832C29712DC52A0D9A200D");
const CVE_KEY = "EF58FCCE6B9A";

describe("frame", () => {
  it("buildFrame matches the protocol example (status query)", () => {
    const frame = p.buildFrame(p.EVENT_GET_LOCK_STATUS, p.SOURCE_SMARTPHONE_EVENT, 0x02);
    expect(hex(frame.subarray(0, 4))).toBe("11A00200");
    expect(frame.length).toBe(5);
    expect(frame[4]).toBe(p.checksum(frame.subarray(0, 4)));
  });

  it("buildFrame with data (unlock)", () => {
    const frame = p.buildFrame(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 0x03, new Uint8Array([0x00]));
    expect(hex(frame.subarray(0, 5))).toBe("10A0030100");
    expect(frame[5]).toBe(0x10 ^ 0xa0 ^ 0x03 ^ 0x01 ^ 0x00);
  });

  it("parse roundtrip", () => {
    const built = p.buildFrame(p.EVENT_CONNECTION, p.SOURCE_MODULE_EVENT, 7, new Uint8Array([1, 2, 3]));
    const parsed = p.parseFrame(built);
    expect(parsed.event).toBe(p.EVENT_CONNECTION);
    expect(parsed.source).toBe(p.SOURCE_MODULE_EVENT);
    expect(parsed.count).toBe(7);
    expect(hex(parsed.data)).toBe("010203");
    expect(hex(p.frameToBytes(parsed))).toBe(hex(built));
  });

  it("parse rejects bad checksum", () => {
    const frame = p.buildFrame(p.EVENT_GET_LOCK_STATUS, 0xa0, 1).slice();
    frame[frame.length - 1] = frame[frame.length - 1]! ^ 0x01;
    expect(() => p.parseFrame(frame)).toThrow(/Checksum/);
  });

  it("parse rejects bad length", () => {
    const frame = p.buildFrame(p.EVENT_GET_LOCK_STATUS, 0xa0, 1).slice();
    frame[3] = 0x05;
    expect(() => p.parseFrame(frame)).toThrow(/length/);
  });

  it("parses an example lock-status ACK", () => {
    // "11 B1 02 01 FF XX" -> locked
    const ck = 0x11 ^ 0xb1 ^ 0x02 ^ 0x01 ^ 0xff;
    const parsed = p.parseFrame(new Uint8Array([0x11, 0xb1, 0x02, 0x01, 0xff, ck]));
    expect(parsed.event).toBe(p.EVENT_GET_LOCK_STATUS);
    expect(parsed.source).toBe(p.SOURCE_MODULE_ACK);
    expect(p.lockStateFromPayload(parsed.data)).toBe(true);
  });
});

describe("lock state", () => {
  it.each([
    ["ff", true], // _FF_STATE_PERMANENT_LOCK
    ["21", true], // _21_MOTOR_LOCK_DOOR_OPEN — deadbolt out
    ["00", false], // _00_STATE_PERMANENT_UNLOCK
    ["12", false], // _12_MOTOR_UNLOCK_DOOR_CLOSE — bolt back, door shut
  ] as const)("state %s maps to %s", (raw, expected) => {
    expect(p.lockStateFromPayload(bytes(raw))).toBe(expected);
  });

  it("unknown state is not mistaken for locked", () => {
    expect(p.lockStateFromPayload(bytes("99"))).toBeNull();
    expect(p.lockStateFromPayload(bytes("ab"))).toBeNull();
    expect(p.lockStateFromPayload(new Uint8Array(0))).toBeNull();
    expect(p.lockStateFromPayload(bytes("0000"))).toBeNull();
  });
});

describe("alarm report", () => {
  it.each([
    ["1901", "RF_UNLOCK", false],
    ["1904", "RF_UNLOCK_IN_PROGRESS", false],
    ["13", "KEYPAD_UNLOCK", false],
    ["1801", "RF_LOCK", true],
    ["1B01", "AUTO_LOCK_LOCKED", true],
    ["12", "KEYPAD_LOCK", true],
    ["21", null, null], // motor-lock-door-open is a _11 state, not an alarm
  ] as const)("code %s", (code, name, state) => {
    expect(p.alarmName(code)).toBe(name);
    expect(p.alarmLockState(code)).toBe(state);
  });

  it("unknown alarm is reported, not guessed", () => {
    expect(p.alarmName("ABCD")).toBeNull();
    expect(p.alarmLockState("ABCD")).toBeNull();
  });
});

describe("authentication", () => {
  it("encode matches the CVE known-answer", () => {
    expect(hex(p.encodeAuthCounter(CVE_REQUEST, CVE_KEY))).toBe(hex(CVE_RESPONSE));
  });

  it("encode accepts a 16-char key with padding", () => {
    expect(hex(p.encodeAuthCounter(CVE_REQUEST, CVE_KEY + "0000"))).toBe(hex(CVE_RESPONSE));
  });

  it("recover key from a pair", () => {
    expect(p.recoverProductInfo(CVE_REQUEST, CVE_RESPONSE)).toBe(CVE_KEY + "0000");
  });

  it("recover roundtrip (random)", () => {
    for (let seed = 0; seed < 50; seed++) {
      const challenge = Uint8Array.from({ length: 12 }, (_, i) => (i * 7 + seed * 13) & 0xff);
      const key = Uint8Array.from({ length: 6 }, (_, i) => ((seed + 1) * (i + 3)) & 0xff);
      const keyHex = hex(key);
      const response = p.encodeAuthCounter(challenge, keyHex);
      expect(p.recoverProductInfo(challenge, response).startsWith(keyHex)).toBe(true);
    }
  });

  it("recover handles a zero key byte", () => {
    const key = "000102030405";
    const challenge = Uint8Array.from({ length: 12 }, (_, i) => i);
    const response = p.encodeAuthCounter(challenge, key);
    expect(p.recoverProductInfo(challenge, response)).toBe(key + "0000");
  });

  it("recover rejects an inconsistent pair", () => {
    // PERM[0] == 0 and PERM[11] == 0 both derive key[0]; corrupting one of
    // them must be detected rather than silently returning a wrong key.
    const challenge = Uint8Array.from({ length: 12 }, (_, i) => i);
    const response = p.encodeAuthCounter(challenge, CVE_KEY).slice();
    response[11] = response[11]! ^ 0x01;
    expect(() => p.recoverProductInfo(challenge, response)).toThrow(/Inconsistent pair/);
  });

  it("rejects wrong challenge length", () => {
    expect(() => p.encodeAuthCounter(new Uint8Array(11), CVE_KEY)).toThrow(p.ProtocolError);
  });
});

describe("connection data", () => {
  it("parses the documented normal-mode example", () => {
    const cd = p.parseConnectionData(bytes("0000000002112233445566FF"));
    expect(cd.operationMode).toBe(0);
    expect(cd.protocolType).toBe(0);
    expect(cd.bridgeProvisioned).toBe(0);
    expect(cd.linkSecurity).toBe(0);
    expect(cd.connectionTime).toBe(2);
    expect(cd.bdAddress).toBe("112233445566");
    expect(cd.lockAvailable).toBe(true);
    expect(p.isRegistrationMode(cd)).toBe(false);
    expect(p.isAllBadDisconnectRequest(cd)).toBe(false);
    expect(p.shouldDisconnect(cd)).toBe(false);
  });

  it("detects the all-bad payload (another client connected)", () => {
    // opMode=00 proto=00 bridge=00 linkSec=FF connTime=FF bd=000000000000 avail=FF
    const cd = p.parseConnectionData(bytes("000000" + "FFFF" + "000000000000" + "FF"));
    expect(p.isAllBadDisconnectRequest(cd)).toBe(true);
    expect(cd.linkSecurity).toBe(0xff);
    expect(cd.connectionTime).toBe(0xff);
  });

  it("detects registration mode", () => {
    expect(p.isRegistrationMode(p.parseConnectionData(bytes("FF000000" + "00".repeat(8))))).toBe(true);
  });

  it("should disconnect after the short-session limit", () => {
    expect(p.shouldDisconnect(p.parseConnectionData(bytes("0000000014" + "00".repeat(7))))).toBe(true);
  });

  it("builds the ACK payload", () => {
    expect(hex(p.connectionAckPayload("AA:BB:CC:DD:EE:FF"))).toBe("00AABBCCDDEEFF");
  });

  it("parses the registration-mode 10-byte layout", () => {
    const cd = p.parseConnectionData(bytes("0002" + LOCK_BD + "0300"));
    expect(cd.bdAddress).toBe(LOCK_BD);
    expect(cd.regCount).toBe(3);
    expect(cd.lockAvailable).toBeNull();
  });
});

describe("iRevo 0x74 wrapper", () => {
  it("unwraps a real 74 frame (no inner length byte)", () => {
    const reg70 = "0002" + LOCK_BD + "0300";
    const outer = p.parseFrame(bytes("74B0C80B70" + reg70 + "D7"));
    expect(outer.event).toBe(p.EVENT_IREVO);
    expect(p.frameLength(outer)).toBe(0x0b);
    const inner = p.unwrapIrevoFrame(outer);
    expect(inner.event).toBe(p.EVENT_CONNECTION);
    expect(inner.source).toBe(0xb0);
    expect(hex(inner.data)).toBe(reg70);
    expect(p.parseConnectionData(inner.data).bdAddress).toBe(LOCK_BD);
  });

  it("wrap 74 roundtrip", () => {
    const payload = p.connectionAckPayload(LOCAL_BD);
    const wire = p.wrapIrevoFrame(p.EVENT_CONNECTION, p.SOURCE_SMARTPHONE_ACK, 1, payload);
    expect(hex(wire)).toBe("74A101087000" + LOCAL_BD + "18");
    const back = p.unwrapIrevoFrame(p.parseFrame(wire));
    expect(back.event).toBe(p.EVENT_CONNECTION);
    expect(back.source).toBe(p.SOURCE_SMARTPHONE_ACK);
    expect(hex(back.data)).toBe(hex(payload));
  });

  it("unwrap is a no-op for plain frames", () => {
    const plain = p.parseFrame(p.buildFrame(p.EVENT_CONNECTION, 0xb0, 1, bytes("02" + LOCK_BD + "0300")));
    expect(p.unwrapIrevoFrame(plain).event).toBe(p.EVENT_CONNECTION);
  });
});

describe("time payloads", () => {
  it("_34 payload is ten ASCII digits plus the mode byte", () => {
    expect(hex(p.buildTimePayload(new Date(2026, 11, 2, 14, 59)))).toBe(hex(new TextEncoder().encode("2612021459")) + "02");
  });

  it("_34 answer is bare, not 74-wrapped", () => {
    const frame = p.buildFrame(p.EVENT_GET_TIME, p.SOURCE_SMARTPHONE_ACK, 1, p.buildTimePayload());
    const parsed = p.parseFrame(frame);
    expect(parsed.event).toBe(p.EVENT_GET_TIME);
    expect(parsed.source).toBe(p.SOURCE_SMARTPHONE_ACK);
    expect(p.frameLength(parsed)).toBe(11);
  });

  it("_38 payload", () => {
    const when = new Date(Date.UTC(2026, 11, 2, 14, 59, 0));
    const payload = p.buildGmtTimePayload(when);
    expect(hex(payload.subarray(payload.length - 3))).toBe("090000");
    expect(Number(BigInt("0x" + hex(payload.subarray(0, payload.length - 3))))).toBe(Math.floor(when.getTime() / 1000));
  });
});

describe("normalisation", () => {
  it("normalizeHex drops separators", () => {
    expect(p.normalizeHex("aa:bb-cc dd")).toBe("AABBCCDD");
    expect(p.normalizeHex("aa_bb\tcc\ndd ee")).toBe("AABBCCDDEE");
  });

  it("normalizeHex rejects non-hex characters", () => {
    expect(() => p.normalizeHex("EF58FCCE6B9G")).toThrow(/non-hex character 'G'/);
    expect(() => p.normalizeHex("FB2B305B06312B5C1142317X")).toThrow(/non-hex character 'X'/);
    expect(p.normalizeHex(" EF58:FCCE-6B9A ")).toBe("EF58FCCE6B9A");
  });

  it("normalizeHex rejects odd length", () => {
    expect(() => p.normalizeHex("ABC")).toThrow(/complete bytes/);
  });

  it("normalizeHex accepts empty", () => {
    expect(p.normalizeHex("")).toBe("");
  });

  it("normalises addresses and product info", () => {
    expect(p.normalizeAddress("aabbccddeeff")).toBe("AA:BB:CC:DD:EE:FF");
    expect(p.compactAddress("AA:BB:CC:DD:EE:FF")).toBe("AABBCCDDEEFF");
    expect(p.normalizeProductInfo("ef58fcce6b9a")).toBe("EF58FCCE6B9A");
    expect(p.normalizeProductInfo("ef58fcce6b9a0000")).toBe("EF58FCCE6B9A0000");
    expect(() => p.normalizeProductInfo("ef58fc")).toThrow(p.ProtocolError);
  });
});

describe("saved phone addresses", () => {
  it("parses <slot><bdaddr> pairs", () => {
    const payload = p.concatBytes(bytes("010000"), bytes("01" + PHONE_BD), bytes("02" + LOCAL_BD));
    expect(p.parseSavedBdAddresses(payload)).toEqual([
      ["01", PHONE_BD],
      ["02", LOCAL_BD],
    ]);
  });

  it("empty list", () => {
    expect(p.parseSavedBdAddresses(bytes("010000"))).toEqual([]);
  });

  it("ignores a padded tail", () => {
    const payload = p.concatBytes(bytes("010000"), bytes("01" + PHONE_BD), new Uint8Array([0, 0]));
    expect(p.parseSavedBdAddresses(payload)).toEqual([["01", PHONE_BD]]);
  });
});
