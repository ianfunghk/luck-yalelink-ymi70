/**
 * Known-answer tests for ``src/secure.ts``.
 *
 * Verification sources — the same ones ``tests/test_secure.py`` pins:
 *   * 29 real 20-byte frames (ciphertext only, no identifiers) — used to
 *     check checksum + structure.  See docs/interop-necessity.md.
 *   * The RFC 7748 §6.1 X25519 test vector.
 *   * The KDF behaviour (PBKDF2-HMAC-SHA1, 128 iters, 16 bytes) and the
 *     golden ``SKc -> EKc -> AES`` trace (synthetic session).
 */
import { describe, expect, it } from "vitest";
import * as s from "../src/secure";
import * as c from "../src/crypto";
import * as p from "../src/protocol";

// Synthetic identifiers from tests/conftest.py — never a real lock.
const LOCK_BD = "C0FFEE123456";

// --- 29 real frames (phone <-> lock, ciphertext only), hex, 20 bytes each ---
// Kept because they are the only known-answer check that the frame layout and
// XOR checksum are right; they contain no address, key or other identifier.
const CAPTURED = `
0101038BE2AA0C746F4D0EE3E9EB381A59F938CF
0101033F061DAAF2DCEB945D8EB48364E0F9ECA9
0103032EE4616C846176A5C2B6DEB2CABF13A52B
10010101060562B055234D084CD18FDC8CAF150B
10010101032641077144AC090B881327DB929488
0102031AC24BE0774065D5CE5901954D9ADDA954
020101DD0480AFC3FC825AACEE1A311373C376AF
0101030E4A86ADE0645B1A8A3C43C0F398234094
010203AD7F3A987CA477ECF27D53F4FAD0805EEF
0103038D09F1A4BF7FF5719F91728BCF9A9513B0
020101D3D26BE548350BBEDBD2360E9D36C8BFA8
0301013F908ACD2A9415449DD3F3C51F696D92F5
030101F18EF3E3B677846DBFD67D693B3C8E9727
05010233CC60EDF97710AF509E86B5467545C00E
0502029432679883AA8A1A730E35918BE8671921
050101DCD8FA026203C6295FF0883C1A84217AA9
050101F09E6F830000BE675E01A446BA7CCE09E2
10010101047A399D5E7F66D4024EF2DA778013D8
050101ABCD38EBD9E2B7BA0382D80078E21884D9
1001010104F71A960E148CBCA47812EBF2DCC28D
050101728F3941F1954FF4419769B9AFD30EEDC6
100101010487FB7AF7BB5F8349808DC64F49CBCC
1001010104AB8763247420D963F976849CB68130
100101010495434EED126F99F0E6C3093B866A8F
050101AC0FB373F0A0C32E39BDCDBC0966D00796
050101B532DBC8254907236A5B1D9719BFF19CA9
050101D53EC25E7C1F0AC1B72A7FEF7DBD584F00
05010124495BB4BB242B170421EED3C20B8C324B
050101977F5DAAC70AD0236541E517C411BC24BF
`.trim().split("\n");

// RFC 7748 §6.1 X25519 test vector.
const RFC_A_PRIV = p.hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const RFC_A_PUB = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const RFC_B_PUB = p.hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
const RFC_SHARED = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

// Golden vector for the whole chain SKc -> EKc -> AES-128-ECB (synthetic session,
// two fixed X25519 keys, no real hardware):
//   phone ephemeral priv : a1a1…a1
//   lock  ephemeral priv : b2b2…b2 (pubkey below)
//   lock's PT_05 blocks  : 7862AE35… (a 74-wrapped _70 connection event)
//                          A56C2DEC… (a 1-byte payload, so padding is checked too)
const PHONE_EPH_PRIV = p.hexToBytes("a1".repeat(32));
const LOCK_EPH_PUB = p.hexToBytes("db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31a");
const GOLDEN_SKC = p.hexToBytes("b93785d6f380f80a3161ff1ea04f8a292095d8c18c0d42e5d082d661a116c581");
const GOLDEN_EKC = "50537c23f27709366f4db3ec2a819a7a";
const GOLDEN_PT05: Array<[string, string]> = [
  ["7862AE35CB3666D4F3C717B039729F28", "74B0C80B70" + "0002" + LOCK_BD + "0300"],
  ["A56C2DECCD2CA93F6C8211E3316F3C31", "14"],
];

const hex = (b: Uint8Array): string => p.toHex(b).toUpperCase();
const concat = p.concatBytes;
const bytes = (hexstr: string): Uint8Array => p.hexToBytes(hexstr);

function frameWire(type: number, num: number, total: number, cipherHex: string): Uint8Array {
  const body = concat(new Uint8Array([type, num, total]), bytes(cipherHex));
  return concat(body, new Uint8Array([s.xorChecksum(body)]));
}

describe("primitives", () => {
  it("xor checksum folds to zero for 01 02 03", () => {
    expect(s.xorChecksum(bytes("010203"))).toBe(0x00);
  });

  it("crc32 is 8 lowercase chars", () => {
    expect(s.crc32Hex(new Uint8Array(0))).toBe("00000000");
    expect(s.crc32Hex(new TextEncoder().encode("123456789"))).toBe("cbf43926");
    expect(s.crc32Hex(c.randomBytes(32))).toHaveLength(8);
  });

  it("aes128-ecb roundtrip", () => {
    const key = c.randomBytes(16);
    const block = c.randomBytes(16);
    expect(hex(s.aes128EcbDecrypt(key, s.aes128EcbEncrypt(key, block)))).toBe(hex(block));
  });

  it("aes128-ecb known answer (FIPS-197)", () => {
    const key = bytes("000102030405060708090a0b0c0d0e0f");
    const pt = bytes("00112233445566778899aabbccddeeff");
    expect(hex(s.aes128EcbEncrypt(key, pt))).toBe("69C4E0D86A7B0430D8CDB78070B4C55A");
  });
});

describe("secure frame", () => {
  it.each(CAPTURED)("captured frame %s parses and checksums", (hexstr) => {
    const f = s.secureFrameParse(bytes(hexstr));
    expect(f.checksumError).toBe(false);
    expect(hex(s.secureFrameToBytes(f))).toBe(hexstr.toUpperCase());
  });

  it("rejects wrong length", () => {
    expect(() => s.secureFrameParse(new Uint8Array(19).fill(0x01))).toThrow(s.SecureError);
    expect(() => s.secureFrameParse(new Uint8Array(21).fill(0x01))).toThrow(s.SecureError);
  });

  it("plaintext frame roundtrip (registration pubkey: 32 bytes -> 3 frames)", () => {
    const frames = s.buildSecureFrames(new Uint8Array(32).fill(0x11), s.PT_PUBLIC_KEY_REGMODE, null);
    expect(frames.length).toBe(3);
    expect(frames.map((f) => f.currentPacketNumber)).toEqual([1, 2, 3]);
    expect(frames.every((f) => f.totalPacketCount === 3)).toBe(true);
    const got = concat(...frames.map((f) => s.decryptSecureFrame(f, null)));
    expect(hex(got)).toBe("11".repeat(32));
  });

  it("encrypted frame roundtrip", () => {
    const key = c.randomBytes(16);
    const payload = p.buildFrame(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 1, new Uint8Array([p.LOCK_COMMAND_UNLOCK]));
    const frames = s.buildSecureFrames(payload, s.PT_APPLICATION_EVENT, key);
    expect(frames.length).toBe(1);
    const wire = s.secureFrameToBytes(frames[0]!);
    expect(wire.length).toBe(20);
    expect(hex(s.decryptSecureFrame(s.secureFrameParse(wire), key))).toBe(hex(payload));
  });

  it("checksum error is detected", () => {
    const wire = s.secureFrameToBytes(s.buildSecureFrames(new TextEncoder().encode("hi"), s.PT_APPLICATION_EVENT, c.randomBytes(16))[0]!);
    const raw = wire.slice();
    raw[5] = raw[5]! ^ 0xff;
    const f = s.secureFrameParse(raw);
    expect(f.checksumError).toBe(true);
    expect(() => s.decryptSecureFrame(f, c.randomBytes(16))).toThrow(s.SecureError);
  });

  it("NACK frame is plaintext", () => {
    const wire = s.secureFrameToBytes(s.buildSecureFrames(new Uint8Array([s.NACK_TIMEOUT]), s.PT_NACK, null)[0]!);
    expect(wire[0]).toBe(s.PT_NACK);
    expect(s.decryptSecureFrame(s.secureFrameParse(wire), null)[0]).toBe(s.NACK_TIMEOUT);
  });
});

describe("key derivation", () => {
  it("deriveEk reproduces the golden EKc", () => {
    expect(hex(s.deriveEk(GOLDEN_SKC))).toBe(GOLDEN_EKC.toUpperCase());
  });

  it("sha256HexString hex-decodes before hashing", () => {
    const welcome = new TextEncoder().encode("welcome");
    expect(hex(s.sha256HexString("77656C636F6D65"))).toBe(hex(s.sha256(welcome)));
    expect(hex(s.sha256HexString("77656C636F6D65"))).not.toBe(hex(s.sha256(new TextEncoder().encode("77656C636F6D65"))));
  });

  it("derived EKc decrypts the golden PT_05 frames", () => {
    const ekk = bytes(GOLDEN_EKC);
    // The two blocks are one 2-fragment message (1/2, 2/2), exactly as test_secure.py numbers them.
    GOLDEN_PT05.forEach(([cipherHex, validHex], idx) => {
      const frame = s.secureFrameParse(frameWire(s.PT_APPLICATION_EVENT, idx + 1, GOLDEN_PT05.length, cipherHex));
      expect(hex(s.decryptSecureFrame(frame, ekk))).toBe(validHex);
    });
  });

  it("deriveEk is deterministic", () => {
    const skr = new Uint8Array(32);
    expect(hex(s.deriveEk(skr))).toBe(hex(s.deriveEk(skr)));
    expect(hex(s.deriveEk(skr))).not.toBe(hex(s.deriveEk(bytes("01" + "00".repeat(31)))));
  });
});

describe("ECDH", () => {
  it("x25519 matches the golden trace", () => {
    expect(hex(s.ecdhSharedSecret(PHONE_EPH_PRIV, LOCK_EPH_PUB))).toBe(hex(GOLDEN_SKC));
  });

  it("x25519 rfc7748 vector", () => {
    expect(hex(c.x25519PublicKey(RFC_A_PRIV))).toBe(RFC_A_PUB.toUpperCase());
    const shared = s.ecdhSharedSecret(RFC_A_PRIV, RFC_B_PUB);
    expect(hex(shared)).toBe(hex(s.sha256(bytes(RFC_SHARED))));
  });
});

describe("SecurityModel", () => {
  function modelWithSession(skr: Uint8Array): s.SecurityModel {
    const m = s.forNormalMode(skr);
    s.calculateSkcEkc(m, c.x25519PublicKey(c.randomX25519PrivateKey()));
    return m;
  }

  it("normal mode derives the same SKc on both sides", () => {
    const skr = c.randomBytes(32);
    const m = s.forNormalMode(skr);
    expect(m.ekr).not.toBeNull();
    expect(m.ekr!.length).toBe(16);
    const lockPriv = c.randomX25519PrivateKey();
    s.calculateSkcEkc(m, c.x25519PublicKey(lockPriv));
    expect(m.skc!.length).toBe(32);
    expect(m.ekc!.length).toBe(16);
    // Both sides derive the same SKc.
    const peerShared = c.x25519SharedSecretRaw(lockPriv, s.publicKey(m));
    expect(hex(c.sha256Bytes(peerShared))).toBe(hex(m.skc!));
  });

  it("auth proof is CRC32(Skc) as 8 lowercase hex chars", () => {
    const m = modelWithSession(c.randomBytes(32));
    const proof = s.authProof(m);
    expect(proof).toHaveLength(8);
    expect(proof).toBe(proof.toLowerCase());
    expect(proof).toBe(s.crc32Hex(m.skc!));
  });

  it("auth proof frame carries 4 bytes, not ASCII", () => {
    // Regression: PT_03 payload is a HEX STRING, so the wire block is
    // ``04 <crc32 bytes>`` — not ``08 <8 ASCII chars>``.  Sending the ASCII form
    // makes every authentication fail with ``0200`` (verified on hardware).
    const m = modelWithSession(c.randomBytes(32));
    const proof = s.authProof(m);
    const frames = s.buildSecureFrames(bytes(proof), s.PT_AUTHENTICATION, m.ekr);
    expect(frames.length).toBe(1);
    const block = s.aes128EcbDecrypt(m.ekr!, frames[0]!.cipher);
    expect(block[0]).toBe(4);
    expect(hex(block.subarray(1, 5))).toBe(proof.toUpperCase());
    // and the lock-side parse recovers the same bytes
    expect(hex(s.decryptSecureFrame(frames[0]!, m.ekr))).toBe(proof.toUpperCase());
  });

  it("registration mode has no SKr", () => {
    const m = s.forRegistrationMode();
    expect(m.skr).toBeNull();
    expect(m.ekr).toBeNull();
    expect(s.publicKey(m).length).toBe(32);
  });

  it("pubkey fragments into three plaintext frames", () => {
    const m = s.forRegistrationMode();
    const frames = s.buildSecureFrames(s.publicKey(m), s.PT_PUBLIC_KEY_REGMODE, null);
    expect(frames.length).toBe(3);
    const got = concat(...frames.map((f) => s.decryptSecureFrame(f, null)));
    expect(hex(got)).toBe(hex(s.publicKey(m)));
  });
});

// --------------------------------------------------------------------------
// Advertisement UUID decoding — the same real-world formats test_secure.py pins
// --------------------------------------------------------------------------
const lockUuid = (mode: number, version = 0x30): string => {
  // Same shape as tests/conftest.py ``lock_uuid``: a 32-char compact string.
  const compact = `FFE0${LOCK_BD}${mode.toString(16).padStart(2, "0").toUpperCase()}00` + "000000AA" + version.toString(16).padStart(2, "0").toUpperCase() + "0000";
  return `${compact.slice(0, 8)}-${compact.slice(8, 12)}-${compact.slice(12, 16)}-${compact.slice(16, 20)}-${compact.slice(20, 32)}`;
};

describe("advertisement UUID decoding", () => {
  it.each([
    ["macOS / bleak (hyphenated, upper-case), normal mode", lockUuid(0x10)],
    ["registration mode", lockUuid(0x12)],
    ["compact", lockUuid(0x10).replace(/-/g, "")],
    ["byte-reversed (Android)", "0030AA00-0000-0010-5634-12EEFFC0E0FF"],
  ])("accepts %s", (_label, uuid) => {
    expect(s.parseAdvertisingUuid(uuid)).not.toBeNull();
    expect(s.parseAdvertisingUuid(uuid)!.bdAddress).toBe(LOCK_BD);
  });

  it("decodes the advertised mode", () => {
    expect(s.parseAdvertisingUuid(lockUuid(0x10))!.mode).toBe(0x10);
    expect(s.parseAdvertisingUuid(lockUuid(0x12))!.mode).toBe(0x12);
  });

  it("advertised mode enum is not the beacon enum", () => {
    // NORMAL advertises 0x10 but beacons 0x11.  "Correcting" one to the other
    // would make every normal-mode scan refuse the lock.
    expect(s.ADVT_MODE_NORMAL).not.toBe(s.MODE_NORMAL);
    const normal = s.parseAdvertisingUuid(lockUuid(s.ADVT_MODE_NORMAL))!;
    expect(s.isNormalAdvt(normal)).toBe(true);
    expect(s.isRegistrationAdvt(normal)).toBe(false);
    const beaconVal = s.parseAdvertisingUuid(lockUuid(s.MODE_NORMAL))!;
    expect(s.isNormalAdvt(beaconVal)).toBe(false);
    const reg = s.parseAdvertisingUuid(lockUuid(s.ADVT_MODE_REGISTRATION))!;
    expect(s.isRegistrationAdvt(reg)).toBe(true);
    expect(s.isNormalAdvt(reg)).toBe(false);
  });

  it("rejects non-lock UUIDs", () => {
    expect(s.parseAdvertisingUuid("687AFFE0-EC41-482E-87D9-D05230C28F42")).toBeNull();
    expect(s.parseAdvertisingUuid("FFE0")).toBeNull();
  });
});
