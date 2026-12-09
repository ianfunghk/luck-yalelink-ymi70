# Interoperability necessity — `web-direct/`

This note records, item by item, **why each piece of protocol information in
`web-direct/` is necessary** for a compatible lock to interoperate with a browser, and
confirms what is **not** included. It exists so that the scope of the protocol
description can be checked against the principle of taking only what
interoperability requires.

Scope: this file covers the TypeScript implementation under `web-direct/` only. The
Python implementation has its own record at the repository root.

## What the lock's radio interface requires

| Item | Where | Why it is necessary |
|---|---|---|
| Service UUID `687affe0-…-d05230c28f42` and characteristic UUID `687affe1-…` | `src/ble.ts` | Web Bluetooth cannot connect or subscribe without them. There is no discovery path that avoids naming them. |
| Advertised service-UUID encoding (`FFE0 <bdaddr> <mode> <source> <alarm> <ver>`) | `src/secure.ts` `parseAdvertisingUuid` | The browser must tell a lock advertisement from every other BLE device and read its mode (normal / registration) before connecting. The lock exposes this only in the advertisement. |
| Pre-auth frame `000011<phone addr>31` and the plaintext beacon reply | `src/ble.ts` | The lock drops the link unless the phone speaks first with this exact frame. The address selects the credential slot. |
| 20-byte secure frame: `[type][num][tot][16-byte block][XOR]` | `src/secure.ts` `secureFrameParse` / `secureFrameToBytes` | The characteristic is fixed at 20 bytes; nothing can be parsed or sent without this layout and checksum. |
| Packet types `01`–`07`, `10`; NACK codes `01`–`06` | `src/secure.ts` constants | Each type is a different handshake step; without the enumeration the client cannot tell a public key from an ack, an auth proof, or an error. |
| Fragmentation: ≤15 valid bytes per frame, `[len][valid][random pad]` | `src/secure.ts` `buildSecureFrames` | A Curve25519 public key (32 bytes) cannot fit in one frame. The length byte is the only way the receiver knows where valid data ends. |
| Key schedule: `SKc = SHA256(X25519(priv, lock_pub))`, `EK(k) = PBKDF2-HMAC-SHA1(SHA256(hex(MD5(k)) ‖ counter), salt=hex(k), 128 iter, 16 bytes)` | `src/secure.ts` `deriveEk` / `calculateSkcEkc` | The lock derives its envelope keys this way. Any deviation produces a different AES key and every frame fails to decrypt (NACK 04). The hex-decode-before-hash and lowercase-salt details are part of the KDF, not incidental. |
| AES-128-ECB, NoPadding, one 16-byte block per frame | `src/crypto.ts` | The cipher, mode and padding are fixed by the lock. WebCrypto does not expose AES-ECB; `@noble/ciphers` with `disablePadding` is the only way to produce the identical block. |
| Authentication proof `CRC32(SKc)` as 4 raw bytes | `src/secure.ts` `authProof` | This is how the phone proves it derived the same session key. Sending 8 ASCII hex bytes instead changes the length byte and the lock rejects the session (`0200`). |
| Inner frame `[event][source][count][len][data][XOR]` and the `_74` envelope rule | `src/protocol.ts` | Commands (unlock, lock, status) and registration replies travel inside this frame. The rule that every sub-event is `_74`-wrapped regardless of payload length is enforced by the firmware. |
| Event codes `0x10`, `0x11`, `0x30`, `0x34`, `0x70`, `0x72`, `0x73`, `0x77`–`0x79`, `0xB4`, `0xBC` | `src/protocol.ts` constants | Each is one operation the client performs or must answer during registration. No operation can be issued without its code. |
| Lock-state values `00`, `FF`, `12`, `21` | `src/protocol.ts` | `12` and `21` are real intermediate motor states; treating them as errors makes a successful unlock look like a failure. |
| Registration sub-flow: `_70` ACK, `_34` time answer, `_77`–`_79` ACKs, `_73` + `<keyIndex>10` | `src/ble.ts` | The lock stalls at each step until the phone replies. Registration cannot complete without answering all of them in order. |

## Test fixtures

| Fixture | Where | Why it is necessary | What it contains |
|---|---|---|---|
| 29 real 20-byte frames | `tests/secure.test.ts` `CAPTURED` | The only known-answer check that the frame layout and XOR checksum are right on real traffic. A checksum bug would otherwise only surface on hardware. | Ciphertext only. No address, key, timestamp or other identifier. |
| RFC 7748 §6.1 X25519 vector | `tests/secure.test.ts` | Standard curve vector; verifies the X25519 primitive independently of the lock. | Public test vector. |
| Golden `SKc → EKc → AES` trace | `tests/secure.test.ts` | Pins the whole KDF chain end to end so a change in any step is caught. | Synthetic session (`a1a1…a1` / `b2b2…b2`), no real key. |
| Fake lock | `tests/fake-lock.ts` | Exercises the full handshake without hardware. | Synthetic identifiers only (`C0FFEE123456`, `0BADCAFE1234`). |

## What is not here

`web-direct/` contains **none** of the following, and contributions adding them will
not be accepted:

* vendor application binaries, decompiled or disassembled code, smali, dex;
* vendor icons, logos, UI strings, manuals or screenshots;
* any offline key, AES key, token, root certificate, vendor master key or
  third-party pairing file;
* code or documentation for cloud endpoints, remote unlock, push notifications
  or guest virtual keys;
* firmware images or bridge reflash tooling.

The TypeScript implementation was written from the interface description in
`BLE_MAIN_PROTOCOL.md` and `PROTOCOL_NOTES.md` and is verified against the
fixtures above. It shares test vectors with the Python implementation so the
two can be cross-checked; neither is a translation of vendor code.

## How to extend this record

When a change adds protocol information (a new event code, a field layout, a
KDF step), add a row above stating **what** it is and **why interoperability
fails without it**. If no such reason exists, the information does not belong
in this repository.
