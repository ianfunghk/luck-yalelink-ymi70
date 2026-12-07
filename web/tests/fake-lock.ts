/**
 * In-process fake lock — the TypeScript counterpart of ``FakeLock`` in
 * ``tests/test_secure_client_sim.py``.
 *
 * It implements the lock side of the secure protocol (the handshake, the ECDH,
 * the CRC32 check, and the legacy flow inside PT_05) so ``YaleBleClient`` is
 * exercised end to end without hardware.  Writes from the client arrive
 * through ``FakeTransport.write`` and replies are pushed back through the
 * client's notify callback — the same seam Web Bluetooth uses.
 *
 * Synthetic identifiers only (tests/conftest.py).  Never a real lock.
 */
import * as p from "../src/protocol";
import * as s from "../src/secure";
import { randomX25519PrivateKey, x25519PublicKey, x25519SharedSecretRaw } from "../src/crypto";
import type { BleTransport } from "../src/ble";

export const LOCK_BD = "C0FFEE123456";
export const LOCAL_BD = "0BADCAFE1234";

export interface FakeLockOptions {
  registration: boolean;
  skr?: Uint8Array | null;
  challenge?: Uint8Array;
  productInfo?: string;
}

export class FakeLock {
  readonly registration: boolean;
  readonly skr: Uint8Array | null;
  readonly ekr: Uint8Array | null;
  /** Lock's ephemeral Curve25519 private key. */
  eph: Uint8Array = randomX25519PrivateKey();
  phonePub: Uint8Array | null = null;
  readonly challenge: Uint8Array;
  readonly productInfo: string;

  /** Phone address seen in the pre-auth frame (normal mode ends with ``31``). */
  preauth: Uint8Array | null = null;
  /** Every raw frame the lock sent, in order. */
  readonly sent: Uint8Array[] = [];
  /** Every decrypted PT_05 payload the phone sent. */
  readonly receivedPlain: Uint8Array[] = [];
  locked = true;
  rejectedAuth = false;
  ecdhCount = 0;
  /** How many further status polls answer ``12`` (bolt back, door shut). */
  motorPolls = 0;
  statusPolls = 0;
  /** Simulates a jammed bolt: the ``_10`` is ACKed but the bolt never moves. */
  jam = false;
  /** Lock slots that ``_BC`` reports. */
  savedPhones: Array<[string, string]> = [];

  private rx = new Map<number, Map<number, Uint8Array>>();
  private count = 0;

  constructor(opts: FakeLockOptions) {
    this.registration = opts.registration;
    this.skr = opts.skr ?? null;
    this.ekr = this.skr ? s.deriveEk(this.skr) : null;
    this.challenge = opts.challenge ?? new Uint8Array(12).fill(0x01);
    this.productInfo = opts.productInfo ?? "AABBCCDDEEFF0000";
  }

  // ---- frames the lock sends -----------------------------------------
  private send(transport: FakeTransport, frames: s.SecureFrame[]): void {
    for (const f of frames) {
      const wire = s.secureFrameToBytes(f);
      this.sent.push(wire);
      transport.deliver(wire);
    }
  }

  /** Plaintext beacon, as the lock answers the pre-auth frame. */
  beacon(transport: FakeTransport): void {
    const mode = this.registration ? s.MODE_REGISTRATION : s.MODE_NORMAL;
    const wire = p.concatBytes(new Uint8Array([0x00, 0x00, mode]), p.hexToBytes(LOCK_BD + "00"));
    transport.deliver(wire);
  }

  // ---- phone -> lock frames arrive here -----------------------------
  onPhoneFrame(transport: FakeTransport, raw: Uint8Array): void {
    if (raw.length === 10 && raw[0] === 0x00 && raw[1] === 0x00 && raw[2] === 0x11) {
      this.preauth = raw;
      return;
    }
    if (raw.length === 9 && raw[0] === 0x00 && raw[1] === 0x00 && raw[2] === 0x12) {
      this.preauth = raw;
      return;
    }
    const f = s.secureFrameParse(raw);
    const pt = f.packetType;
    let key: Uint8Array | null;
    if (pt === s.PT_NACK) key = null;
    else if (!this.registration && (pt === s.PT_PUBLIC_KEY || pt === s.PT_PUBLIC_KEY_ACK || pt === s.PT_AUTHENTICATION)) key = this.ekr;
    else if (pt === s.PT_PUBLIC_KEY || pt === s.PT_PUBLIC_KEY_ACK || pt === s.PT_PUBLIC_KEY_ACK_REGMODE || pt === s.PT_PUBLIC_KEY_REGMODE) key = null;
    else key = this.ekc();
    let valid = s.decryptSecureFrame(f, key);

    if (pt === s.PT_PUBLIC_KEY || pt === s.PT_PUBLIC_KEY_REGMODE || pt === s.PT_APPLICATION_EVENT) {
      let parts = this.rx.get(pt);
      if (!parts) {
        parts = new Map();
        this.rx.set(pt, parts);
      }
      parts.set(f.currentPacketNumber, valid);
      if (parts.size !== f.totalPacketCount) return;
      const joined = p.concatBytes(...Array.from({ length: f.totalPacketCount }, (_, i) => parts!.get(i + 1)!));
      this.rx.delete(pt);
      valid = joined;
    }

    if (pt === s.PT_PUBLIC_KEY || pt === s.PT_PUBLIC_KEY_REGMODE) {
      this.phonePub = valid;
      const ackType = this.rotationAckType();
      const ackKey = this.registration ? null : this.ekr;
      this.send(transport, s.buildSecureFrames(new Uint8Array([0x01]), ackType, ackKey));
      this.send(
        transport,
        this.registration
          ? s.buildSecureFrames(x25519PublicKey(this.eph), s.PT_PUBLIC_KEY_REGMODE, null)
          : s.buildSecureFrames(x25519PublicKey(this.eph), s.PT_PUBLIC_KEY, ackKey),
      );
      this.ecdhCount += 1;
      if (this.ecdhCount > 1) {
        // A second full pubkey makes a real lock rotate its ephemeral key; the
        // phone's CRC32 proof from the first SKc then fails.
        this.eph = randomX25519PrivateKey();
      }
    } else if (pt === s.PT_PUBLIC_KEY_ACK || pt === s.PT_PUBLIC_KEY_ACK_REGMODE) {
      if (this.rotationAckType() === s.PT_PUBLIC_KEY_ACK_REGMODE) {
        this.legacy(transport, p.EVENT_AUTHENTICATION, this.challenge);
      } else {
        this.send(transport, s.buildSecureFrames(new Uint8Array([0x01]), s.PT_PUBLIC_KEY_ACK, this.ekr));
      }
    } else if (pt === s.PT_AUTHENTICATION) {
      if (p.toHex(valid).toLowerCase() === s.crc32Hex(this.skc())) {
        this.send(transport, s.buildSecureFrames(new Uint8Array([0x01, 0x01]), s.PT_AUTHENTICATION, this.ekr));
        this.legacy(transport, p.EVENT_CONNECTION, new Uint8Array(12));
      } else {
        this.rejectedAuth = true;
        this.send(transport, s.buildSecureFrames(new Uint8Array([0x02]), s.PT_AUTHENTICATION, this.ekr));
      }
    } else if (pt === s.PT_APPLICATION_EVENT) {
      this.legacyRx(transport, valid);
    }
  }

  private rotationAckType(): number {
    return this.registration ? s.PT_PUBLIC_KEY_ACK_REGMODE : s.PT_PUBLIC_KEY_ACK;
  }

  skc(): Uint8Array {
    if (this.phonePub === null) throw new Error("no phone pubkey yet");
    return s.sha256(x25519SharedSecretRaw(this.eph, this.phonePub));
  }
  ekc(): Uint8Array {
    return s.deriveEk(this.skc());
  }

  private legacy(transport: FakeTransport, event: number, data: Uint8Array, source = p.SOURCE_MODULE_EVENT): void {
    this.count += 1;
    const legacy = p.SUB_EVENTS_WRAPPED.has(event)
      ? p.wrapIrevoFrame(event, source, this.count, data)
      : p.buildFrame(event, source, this.count, data);
    this.send(transport, s.buildSecureFrames(legacy, s.PT_APPLICATION_EVENT, this.ekc()));
  }

  private legacyRx(transport: FakeTransport, legacy: Uint8Array): void {
    let fr = p.parseFrame(legacy);
    this.receivedPlain.push(legacy);
    fr = p.unwrapIrevoFrame(fr);
    if (fr.source !== p.SOURCE_SMARTPHONE_ACK) {
      this.count += 1;
      let replyData = new Uint8Array(0);
      if (fr.event === p.EVENT_GET_LOCK_STATUS) {
        this.statusPolls += 1;
        replyData = new Uint8Array([this.locked ? 0xff : 0x00]);
        if (this.motorPolls > 0) {
          this.motorPolls -= 1;
          replyData = new Uint8Array([p.LOCK_STATE_MOTOR_UNLOCK_DOOR_CLOSE]);
        }
      }
      if (fr.event === p.EVENT_LOCK_OPERATION) {
        if (!this.jam) this.locked = fr.data[0] === p.LOCK_COMMAND_LOCK;
        replyData = new Uint8Array(0);
      }
      if (fr.event === p.EVENT_SAVED_BD_ADDRESSES) {
        const joined = p.concatBytes(p.hexToBytes("010000"), ...this.savedPhones.map(([slot, addr]) => p.hexToBytes(slot + addr)));
        replyData = Uint8Array.from(joined);
      }
      this.legacy(transport, fr.event, replyData, p.SOURCE_MODULE_ACK);
      return;
    }
    if (this.registration && fr.event === p.EVENT_AUTHENTICATION) {
      this.legacy(transport, p.EVENT_CONNECTION, p.hexToBytes("0002" + LOCK_BD + "0100"));
    } else if (this.registration && fr.event === p.EVENT_CONNECTION) {
      this.legacy(transport, p.EVENT_GET_TIME, new Uint8Array(0));
    } else if (this.registration && fr.event === p.EVENT_GET_TIME) {
      this.legacy(transport, p.EVENT_ENCKEY, p.hexToBytes("00" + "11223344556677" + "000000"));
    }
  }
}

/** A ``BleTransport`` that hands every write straight to the fake lock. */
export class FakeTransport implements BleTransport {
  private notify: ((data: Uint8Array) => void) | null = null;
  readonly written: Uint8Array[] = [];
  isConnected = false;

  constructor(private readonly lock: FakeLock) {}

  connect(onNotify: (data: Uint8Array) => void): Promise<void> {
    this.notify = onNotify;
    this.isConnected = true;
    return Promise.resolve();
  }

  get connected(): boolean {
    return this.isConnected;
  }

  write(data: Uint8Array): Promise<void> {
    this.written.push(data);
    this.lock.onPhoneFrame(this, data);
    return Promise.resolve();
  }

  disconnect(): Promise<void> {
    this.isConnected = false;
    this.notify = null;
    return Promise.resolve();
  }

  /** Push a sendable lock frame into the client's notification handler. */
  deliver(wire: Uint8Array): void {
    this.notify?.(wire);
  }
}
