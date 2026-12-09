/**
 * BLE_Main secure client for YMI70-style locks with the built-in module,
 * written against the Web Bluetooth API.
 *
 * The session state machine (pre-auth → beacon → pubkey exchange → ECDH →
 * CRC32 proof → ready, plus the legacy-flow replies for registration) follows
 * the same interface as the Python client (``yalelink/secure_client.py``);
 * only the transport differs: ``BleTransport`` is the seam.
 * ``WebBluetoothTransport`` wraps ``navigator.bluetooth``; the tests plug in
 * a fake lock that implements the lock side of the protocol in-process.
 *
 * Two session flavours, as in the Python client:
 *
 * **Normal mode** (lock advertises mode ``10`` / beacon ``11``) — requires the
 * long-term ``SKr`` saved at registration.
 *
 * **Registration mode** (lock advertises mode ``12``) — no SKr; pubkey frames
 * are plaintext and the lock hands out a fresh SKr at ``_73``.
 *
 * Web Bluetooth specifics that shape this file:
 *   * ``requestDevice`` needs a user gesture, so ``connect`` must be called
 *     from a click handler; the result is remembered so later sessions can
 *     reconnect without another chooser.
 *   * One write per 20-byte frame, with response — which never trips the
 *     lock's NACK 06/03 resend path.
 *   * Notifications arrive on the event loop, so decryption happens inside
 *     the ``characteristicvaluechanged`` handler synchronously — which is why
 *     the crypto is synchronous (noble), not WebCrypto.
 */

import * as p from "./protocol";
import * as s from "./secure";
import { randomX25519PrivateKey, x25519PublicKey, x25519SharedSecretRaw } from "./crypto";

export const BLE_MAIN_SERVICE_UUID = "687affe0-ec41-482e-87d9-d05230c28f42";
export const BLE_MAIN_CHAR_UUID = "687affe1-ec41-482e-87d9-d05230c28f42";
export const PERIPHERAL_NAME = "iRe_PK";

const HANDSHAKE_TIMEOUT = 15_000;
const FRAME_TIMEOUT = 8_000;

export class SecureLockError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecureLockError";
  }
}
export class HandshakeRejected extends SecureLockError {
  constructor(message: string) {
    super(message);
    this.name = "HandshakeRejected";
  }
}
export class NotInRegistrationMode extends SecureLockError {
  constructor(message: string) {
    super(message);
    this.name = "NotInRegistrationMode";
  }
}

// ---------------------------------------------------------------------------
// Transport seam
// ---------------------------------------------------------------------------
/** A connected GATT link to the lock: one characteristic, notify + write. */
export interface BleTransport {
  /** Resolve once the lock's notifications are being delivered to ``onNotify``. */
  connect(onNotify: (data: Uint8Array) => void): Promise<void>;
  /** Write exactly one frame (<= 20 bytes) and wait for the att ack. */
  write(data: Uint8Array): Promise<void>;
  /** Close the link.  Must never throw. */
  disconnect(): Promise<void>;
  readonly connected: boolean;
}

export type TransportFactory = () => BleTransport;

export function isWebBluetoothAvailable(): boolean {
  return typeof navigator !== "undefined" && "bluetooth" in navigator && navigator.bluetooth !== undefined;
}

/**
 * Pick the lock with the browser's device chooser, then remember it.
 *
 * Filtered by name prefix rather than service UUID: the lock's *GATT* service
 * is the fixed ``687affe0…`` but it advertises a per-lock ``ffe0…`` state
 * UUID, so a service filter matches nothing.  ``namePrefix`` matches the
 * ``iRe_PK`` name the lock broadcasts.
 */
export async function requestLockDevice(): Promise<BluetoothDevice | null> {
  if (!isWebBluetoothAvailable()) {
    throw new SecureLockError("This browser does not support Web Bluetooth. Use Chrome or Edge on Android or desktop.");
  }
  try {
    const device = await navigator.bluetooth!.requestDevice({
      filters: [{ namePrefix: PERIPHERAL_NAME }],
      optionalServices: [BLE_MAIN_SERVICE_UUID],
    });
    return device;
  } catch (err) {
    // The chooser was cancelled: ``NotFoundError``.  Not an error for the UI.
    if (err instanceof DOMException && (err.name === "NotFoundError" || err.name === "SecurityError")) return null;
    throw err;
  }
}

/** Re-open a previously chosen device without the chooser (still needs a
 *  user gesture in Chrome). */
export function webBluetoothTransportFor(device: BluetoothDevice): WebBluetoothTransport {
  return new WebBluetoothTransport(device);
}

export class WebBluetoothTransport implements BleTransport {
  private char: BluetoothRemoteGATTCharacteristic | null = null;
  private onDisconnect: (() => void) | null = null;
  // Kept as fields so ``disconnect()`` can remove the very functions that were
  // registered: ``removeEventListener`` only works on the same reference.
  private onValueChanged: ((ev: Event) => void) | null = null;
  private onServerDisconnected: (() => void) | null = null;

  constructor(private readonly device: BluetoothDevice) {}

  get connected(): boolean {
    return this.device.gatt?.connected === true && this.char !== null;
  }

  async connect(onNotify: (data: Uint8Array) => void): Promise<void> {
    const gatt = this.device.gatt;
    if (!gatt) throw new SecureLockError("This browser does not support Web Bluetooth.");
    if (!gatt.connected) await gatt.connect();
    const server = gatt;
    const service = await server.getPrimaryService(BLE_MAIN_SERVICE_UUID);
    const char = await service.getCharacteristic(BLE_MAIN_CHAR_UUID);
    this.char = char;
    this.onServerDisconnected = () => this.onDisconnect?.();
    this.device.addEventListener("gattserverdisconnected", this.onServerDisconnected);
    await char.startNotifications();
    this.onValueChanged = (ev) => {
      const value = (ev.target as BluetoothRemoteGATTCharacteristic).value;
      if (value) onNotify(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
    };
    char.addEventListener("characteristicvaluechanged", this.onValueChanged);
  }

  async write(data: Uint8Array): Promise<void> {
    if (!this.char) throw new SecureLockError("Not connected");
    await this.char.writeValueWithResponse(toBufferSource(data));
  }

  async disconnect(): Promise<void> {
    try {
      if (this.char && this.onValueChanged) this.char.removeEventListener("characteristicvaluechanged", this.onValueChanged);
      if (this.onServerDisconnected) this.device.removeEventListener("gattserverdisconnected", this.onServerDisconnected);
      if (this.device.gatt?.connected) this.device.gatt.disconnect();
    } catch {
      /* closing must never throw */
    }
    this.onValueChanged = null;
    this.onServerDisconnected = null;
    this.char = null;
  }
}

// ---------------------------------------------------------------------------
// Collector — fragment reassembly
// ---------------------------------------------------------------------------
/** Accumulates fragmented secure frames until ``num == tot``.
 *
 * A fragment whose ``total`` disagrees with one already seen raises
 * (``SecureError``): the lock restarted the message with a different fragment
 * count and the partial buffer is no longer part of it.  A *duplicate*
 * fragment number is ignored rather than overwriting — the app resends a frame
 * verbatim, so the first copy is the right one.
 */
export class Collector {
  private parts = new Map<number, Uint8Array>();
  total = 0;

  add(number: number, total: number, valid: Uint8Array): Uint8Array | null {
    if (total <= 0) throw new s.SecureError(`invalid total packet count ${total}`);
    if (!(number >= 1 && number <= total)) {
      throw new s.SecureError(`fragment number ${number} outside 1..${total}`);
    }
    if (this.parts.size > 0 && total !== this.total) {
      throw new s.SecureError(`fragment ${number}/${total} disagrees with total ${this.total} already seen for this message`);
    }
    this.total = total;
    if (!this.parts.has(number)) this.parts.set(number, valid);
    if (this.parts.size === this.total) {
      return p.concatBytes(...Array.from({ length: total }, (_, i) => this.parts.get(i + 1)!));
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------
export interface YaleBleClientOptions {
  /** Long-term key (normal mode).  Omit for registration. */
  skr?: Uint8Array | null;
  /** The 12-hex address this device registered under — the lock keys its slot by it. */
  controllerAddress: string;
  /** Product key for the ``0x72`` challenge during registration. */
  productInfo?: string | null;
  /** Seconds to stay connected after a registration completes (the lock may
   *  need that time to persist the credential slot). */
  linger?: number;
  /** Frame log hook, e.g. for a diagnostics view.  Never log in production UI. */
  onFrame?: (direction: ">" | "<", hex: string) => void;
}

export class YaleBleClient {
  readonly controllerAddress: string;
  readonly linger: number;
  readonly productInfo: string | null;
  private readonly onFrame: (direction: ">" | "<", hex: string) => void;

  model!: s.SecurityModel;
  /** Lock's ephemeral Curve25519 public key (diagnostics). */
  lockPublicKey: Uint8Array | null = null;
  lockBdAddress: string | null = null;
  registrationCount = 0;
  provisionData: Uint8Array = new Uint8Array(0);
  registeredKeyIndex: number | null = null;
  /** Last lock state implied by a ``_30`` alarm report. */
  lastAlarmState: boolean | null = null;

  private transport: BleTransport | null = null;
  private beaconSeen = false;
  private pubkeyAckReceived = false;
  private ecdhDone = false;
  private authenticated = false;
  private counter = 0;
  private collectors = new Map<number, Collector>();
  private ready: Promise<void> | null = null;
  private reply: Promise<p.Frame> | null = null;
  private failReady: ((e: Error) => void) | null = null;
  private failReply: ((e: Error) => void) | null = null;
  private resolveReady: (() => void) | null = null;
  private resolveReply: ((f: p.Frame) => void) | null = null;
  private disconnectExpected = false;

  constructor(private readonly transportFactory: TransportFactory, opts: YaleBleClientOptions) {
    this.controllerAddress = p.compactAddress(opts.controllerAddress).toUpperCase();
    this.productInfo = opts.productInfo ? p.normalizeProductInfo(opts.productInfo) : null;
    this.linger = opts.linger ?? 0;
    this.onFrame = opts.onFrame ?? (() => {});
    this.skr = opts.skr ?? null;
  }
  private readonly skr: Uint8Array | null;

  get isConnected(): boolean {
    return this.transport !== null && this.transport.connected;
  }
  get isAuthenticated(): boolean {
    return this.authenticated;
  }

  /** SKr to persist after a successful registration (= session SKc). */
  get newSkr(): Uint8Array | null {
    return this.authenticated && this.skr === null ? this.model.skc : null;
  }

  get regCount(): number {
    return this.registrationCount;
  }

  /** ``counter_keys`` blob from ``_73``. */
  get counterKeys(): Uint8Array {
    return this.provisionData.length >= 4 ? this.provisionData.slice(0, -3) : new Uint8Array(0);
  }

  /** The lock reported an already-registered phone slot for this address. */
  get alreadyRegistered(): boolean {
    const tail = this.provisionData;
    return tail.length >= 3 && !(tail[tail.length - 1] === 0 && tail[tail.length - 2] === 0 && tail[tail.length - 3] === 0);
  }

  /** Scan, connect, handshake.  Must be called from a user gesture when the
   *  transport needs the chooser. */
  async connect(opts: { registration?: boolean; timeout?: number } = {}): Promise<void> {
    const registration = opts.registration ?? false;
    const timeout = opts.timeout ?? HANDSHAKE_TIMEOUT;
    this.transport = this.transportFactory();
    if (registration) {
      this.model = s.forRegistrationMode();
    } else {
      if (this.skr === null) throw new SecureLockError("SKr is required for normal mode; register first");
      this.model = s.forNormalMode(this.skr);
    }
    this.beaconSeen = false;
    this.pubkeyAckReceived = false;
    this.ecdhDone = false;
    this.authenticated = false;
    this.disconnectExpected = false;
    this.counter = 0;
    this.collectors.clear();
    this.lockPublicKey = null;
    this.lockBdAddress = null;
    this.registrationCount = 0;
    this.provisionData = new Uint8Array(0);
    this.registeredKeyIndex = null;
    this.lastAlarmState = null;
    this.ready = new Promise<void>((resolve, reject) => {
      this.resolveReady = resolve;
      this.failReady = reject;
    });
    // Attach the handler that turns failures into a rejected ``ready``.
    void this.ready.catch(() => {});
    await this.transport.connect((data) => this.handleNotify(data));
    try {
      // Who speaks first depends on the mode — see ``_writePreauth``.
      if (registration) {
        await this.writePreauth(true);
        await this.sendFrames(s.buildSecureFrames(s.publicKey(this.model), s.PT_PUBLIC_KEY_REGMODE, null));
      } else {
        await this.writePreauth(false);
      }
      await withTimeout(this.ready, timeout, "handshake");
    } catch (err) {
      // A failure *after* the link is up means the lock did not accept us; a
      // reconnect would not fix that, so wrap it as SecureLockError.
      if (err instanceof Error && !(err instanceof SecureLockError) && this.transport.connected) {
        if (this.transport.connected && !this.beaconSeen && !registration) {
          throw new SecureLockError(
            "The lock never answered our pre-auth frame. It closes the link when the phone address " +
              `(${this.controllerAddress}) does not match the one used at registration.`,
          );
        }
        throw new SecureLockError(`Bluetooth error during handshake: ${err.message}`);
      }
      throw err;
    }
    if (this.linger > 0 && registration) {
      await sleep(this.linger * 1000);
      if (!this.transport.connected) {
        // The lock closed the link early; registration itself already succeeded.
      }
    }
  }

  async disconnect(): Promise<void> {
    this.disconnectExpected = true;
    const t = this.transport;
    this.transport = null;
    if (t) await t.disconnect();
    this.collectors.clear();
  }

  // ---------------------------------------------------------------- session
  /** True = locked.  Sends legacy ``11`` inside PT_05 and waits for the ACK. */
  async getLockStatus(): Promise<boolean> {
    const reply = await this.sendLegacyAndWait(p.EVENT_GET_LOCK_STATUS, p.SOURCE_SMARTPHONE_EVENT, new Uint8Array(0));
    const state = p.lockStateFromPayload(reply.data);
    if (state === null) throw new SecureLockError(`Unexpected lock status payload ${p.toHex(reply.data).toUpperCase()}`);
    return state;
  }

  /** ``_10`` with ``00`` (PERMANENT_UNLOCK).  True = the lock ACKed it (received, not done). */
  async unlock(): Promise<boolean> {
    await this.sendLegacyAndWait(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, new Uint8Array([p.LOCK_COMMAND_UNLOCK]));
    return true;
  }

  /** ``_10`` with ``FF`` (PERMANENT_LOCK). */
  async lock(): Promise<boolean> {
    await this.sendLegacyAndWait(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, new Uint8Array([p.LOCK_COMMAND_LOCK]));
    return true;
  }

  /** Send ``_10`` and wait until ``_11`` reports the requested state.
   *
   * The ``_10`` ACK arrives in ~50 ms, long before the motor moves, so
   * reporting success straight after it is wrong in both directions.  Poll
   * ``_11`` after ``settle`` (the lock answers the *old* state during the
   * cycle), treating ``00``/``12`` as unlocked and ``FF``/``21`` as locked.
   * A matching ``_30`` alarm report short-circuits the wait.
   *
   * Returns false when the command was sent (and ACKed) but the bolt never
   * moved — a jam, an inner force-lock, or a dead battery.
   */
  async setLockState(
    locked: boolean,
    opts: { settle?: number; timeout?: number; pollInterval?: number } = {},
  ): Promise<boolean> {
    const settle = opts.settle ?? 2500;
    const timeout = opts.timeout ?? 12_000;
    const pollInterval = opts.pollInterval ?? 1000;
    const want = locked ? p.LOCK_COMMAND_LOCK : p.LOCK_COMMAND_UNLOCK;
    const op = locked ? "lock" : "unlock";
    // Only count alarms that arrive after this command.
    this.lastAlarmState = null;
    await this.sendLegacyAndWait(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, new Uint8Array([want]));
    await sleep(settle);
    const deadline = Date.now() + timeout;
    while (true) {
      if (this.lastAlarmState === locked) {
        // The lock told us before _11 caught up.  Still confirm so the reported
        // state is the one the caller will see.
        try {
          if ((await this.getLockStatus()) === locked) return true;
        } catch {
          return true;
        }
      }
      try {
        const state = await this.getLockStatus();
        if (state === locked) return true;
      } catch {
        /* poll failed; keep waiting until the deadline */
      }
      if (Date.now() >= deadline) return false;
      await sleep(pollInterval);
    }
  }

  /** ``_BC_SUB_MODULE_SAVED_BDADDRESSES`` — ask the lock which phones it knows.
   *  Returns ``[[slotHex, bdAddress], …]``.  An empty list means the lock has
   *  not stored any phone credentials — which is the only real proof a
   *  registration took. */  async getSavedPhoneAddresses(): Promise<Array<[string, string]>> {
    const reply = await this.sendLegacyAndWait(p.EVENT_SAVED_BD_ADDRESSES, p.SOURCE_SMARTPHONE_EVENT, new Uint8Array(0), FRAME_TIMEOUT);
    return p.parseSavedBdAddresses(reply.data);
  }

  /** Read-only check: does the lock hold a credential slot for ``bdAddress``? */
  async phoneAddressIsKnown(bdAddress: string): Promise<boolean> {
    const entries = await this.getSavedPhoneAddresses();
    const wanted = p.compactAddress(bdAddress).toUpperCase();
    return entries.some(([, addr]) => addr === wanted);
  }

  // ------------------------------------------------------------ internals
  private async writePreauth(registration: boolean): Promise<void> {
    const phoneBd = this.controllerAddress;
    if (phoneBd.length !== 12 || phoneBd.includes("000000")) {
      throw new SecureLockError(`Phone BD address is unusable: ${phoneBd}`);
    }
    const prefix = registration ? "000012" : "000011";
    const suffix = registration ? "" : "31";
    const wire = p.hexToBytes(`${prefix}${phoneBd}${suffix}`);
    this.onFrame(">", p.toHex(wire).toUpperCase());
    await this.requireTransport().write(wire);
  }

  private async sendFrames(frames: s.SecureFrame[]): Promise<void> {
    for (const f of frames) {
      const wire = s.secureFrameToBytes(f);
      this.onFrame(">", p.toHex(wire).toUpperCase());
      await this.requireTransport().write(wire);
    }
  }

  private nextCount(): number {
    this.counter = (this.counter + 1) & 0xff;
    return this.counter;
  }

  private async sendLegacyAndWait(event: number, source: number, data: Uint8Array, timeout = FRAME_TIMEOUT): Promise<p.Frame> {
    await this.awaitReady();
    // One request at a time: ``reply`` is a single slot, so a second concurrent
    // call would overwrite the first caller's future and both would hang.
    if (this.reply !== null) throw new SecureLockError("another request is already in flight on this session");
    const legacy = p.buildFrame(event, source, this.nextCount(), data);
    this.reply = new Promise<p.Frame>((resolve, reject) => {
      this.resolveReply = resolve;
      this.failReply = reject;
    });
    const reply = this.reply;
    void reply.catch(() => {});
    try {
      await this.sendFrames(s.buildSecureFrames(legacy, s.PT_APPLICATION_EVENT, this.model.ekc!));
      return await withTimeout(reply, timeout, "frame");
    } finally {
      this.reply = null;
    }
  }

  private async awaitReady(): Promise<void> {
    if (this.ready === null) throw new SecureLockError("Not connected");
    await this.ready;
  }

  private requireTransport(): BleTransport {
    if (this.transport === null) throw new SecureLockError("Not connected");
    return this.transport;
  }

  private markReady(): void {
    this.resolveReady?.();
    this.resolveReady = null;
  }

  private fail(exc: Error): void {
    this.failReady?.(exc);
    this.failReply?.(exc);
    this.failReady = null;
    this.failReply = null;
  }

  // -------------------------------------------------------------- incoming
  /** Deliver a raw notification from the transport into the state machine. */
  handleNotify(raw: Uint8Array): void {
    this.onFrame("<", p.toHex(raw).toUpperCase());
    // Plaintext pre-auth beacon: 00 00 <mode> <bdaddr(6)> <status(2)>
    if (raw.length >= 3 && raw[0] === 0x00 && raw[1] === 0x00) {
      this.handleBeacon(raw);
      return;
    }
    let frame: s.SecureFrame;
    try {
      frame = s.secureFrameParse(raw);
    } catch (err) {
      if (err instanceof s.SecureError) return; // non-secure frame: ignore
      throw err;
    }
    try {
      this.handleSecureFrame(frame);
    } catch (err) {
      if (err instanceof s.SecureError) {
        // Checksum / decrypt / fragmentation errors → tell the lock so it resends.
        void this.sendFrames(s.buildSecureFrames(new Uint8Array([s.NACK_CRC]), s.PT_NACK, null));
        return;
      }
      throw err;
    }
  }

  private handleBeacon(raw: Uint8Array): void {
    const mode = raw[2]!;
    this.lockBdAddress = p.toHex(raw.subarray(3, 9)).toUpperCase();
    this.beaconSeen = true;
    if (mode === s.MODE_NORMAL) {
      // Only now do we send our pubkey: sending it before the beacon makes the
      // lock ignore us and eventually drop the link.
      if (this.model.ekr === null) {
        this.fail(new SecureLockError("Normal-mode lock but no SKr configured"));
        return;
      }
      void this.sendFrames(s.buildSecureFrames(s.publicKey(this.model), s.PT_PUBLIC_KEY, this.model.ekr));
    } else if (mode === s.MODE_REGISTRATION) {
      // Registration mode: the lock expects PT_06 first (already sent in connect).
    } else if (mode === s.MODE_LOCKOUT_3MIN) {
      this.fail(
        new HandshakeRejected(
          `Lock is in 3-MINUTE LOCKOUT (beacon mode ${hex2(mode)}) after a rejected authentication. ` +
            "Wait 3 minutes without touching it, then retry; repeated attempts extend the lockout.",
        ),
      );
    } else {
      this.fail(new HandshakeRejected(`Lock beacon mode ${hex2(mode)} is not NORMAL (11); it may be finishing setup (15) — retry in 20 s`));
    }
  }

  private handleSecureFrame(frame: s.SecureFrame): void {
    const pt = frame.packetType;
    const regMode = this.model.ekr === null;
    let key: Uint8Array | null;
    if (pt === s.PT_NACK) key = null;
    else if (pt === s.PT_PUBLIC_KEY || pt === s.PT_PUBLIC_KEY_ACK || pt === s.PT_AUTHENTICATION || pt === s.PT_PUBLIC_KEY_REGMODE || pt === s.PT_PUBLIC_KEY_ACK_REGMODE) {
      key = regMode ? null : this.model.ekr;
    } else {
      key = this.model.ekc;
      if (key === null) return; // session key not derived yet
    }
    const valid = s.decryptSecureFrame(frame, key);

    if (pt === s.PT_NACK) {
      this.handleNack(valid);
      return;
    }
    let coll = this.collectors.get(pt);
    if (coll === undefined) {
      coll = new Collector();
      this.collectors.set(pt, coll);
    }
    let done: Uint8Array | null;
    try {
      done = coll.add(frame.currentPacketNumber, frame.totalPacketCount, valid);
    } catch (err) {
      // The lock restarted this message with a different fragment count: drop
      // the stale buffer and tell it so it resends from the top.
      this.collectors.delete(pt);
      void this.sendFrames(s.buildSecureFrames(new Uint8Array([s.NACK_FRAME_COUNT_ERROR]), s.PT_NACK, null));
      return;
    }
    if (done === null) return;
    this.collectors.delete(pt);
    void this.handleMessage(pt, done);
  }

  private async handleMessage(pt: number, payload: Uint8Array): Promise<void> {
    const regMode = this.model.ekr === null;
    // In registration mode the lock answers our PT_06 with PT_07 ("01") and then
    // sends ITS ephemeral public key ALSO as PT_06 (observed on a real YMI70),
    // not PT_01.
    if (pt === s.PT_PUBLIC_KEY || (regMode && pt === s.PT_PUBLIC_KEY_REGMODE)) {
      if (!regMode && !this.pubkeyAckReceived) return; // our PT_01 not ACKed yet
      if (this.ecdhDone) return;
      if (payload.length !== 32) {
        void this.sendFrames(s.buildSecureFrames(new Uint8Array([0x02]), s.PT_PUBLIC_KEY_ACK, this.hsKey()));
        return;
      }
      this.lockPublicKey = payload;
      s.calculateSkcEkc(this.model, payload);
      if (regMode) {
        await this.sendFrames(s.buildSecureFrames(new Uint8Array([0x01]), s.PT_PUBLIC_KEY_ACK_REGMODE, null));
      } else {
        await this.sendFrames(s.buildSecureFrames(new Uint8Array([0x01]), s.PT_PUBLIC_KEY_ACK, this.model.ekr!));
        await this.authenticate();
        this.ecdhDone = true;
      }
    } else if (pt === s.PT_PUBLIC_KEY_ACK) {
      if (payload[0] === 0x01) {
        // The lock sends this for our PT_01 pubkey and again for our PT_02 ACK;
        // re-sending the pubkey here makes it restart ECDH and reject the proof.
        this.pubkeyAckReceived = true;
      } else {
        this.fail(new HandshakeRejected("Lock rejected our public key (ACK != 01)"));
      }
    } else if (pt === s.PT_PUBLIC_KEY_ACK_REGMODE) {
      // Lock accepted the registration public key.
    } else if (pt === s.PT_AUTHENTICATION) {
      if (payload[0] === 0x01) {
        this.authenticated = true;
        this.markReady();
      } else {
        this.fail(new HandshakeRejected(`Lock rejected authentication: ${p.toHex(payload).toUpperCase()}`));
      }
    } else if (pt === s.PT_APPLICATION_EVENT) {
      await this.handleLegacy(payload);
    } else if (pt === s.PT_UPDATE_EVENT) {
      // Lock update event: nothing to do for v1.
    }
  }
  private hsKey(): Uint8Array | null {
    return this.model.ekr;
  }

  private async authenticate(): Promise<void> {
    // The proof is a HEX STRING on the wire: 4 raw bytes, not 8 ASCII chars
    // (the ASCII form always answers 0200).
    const proofHex = s.authProof(this.model);
    await this.sendFrames(s.buildSecureFrames(p.hexToBytes(proofHex), s.PT_AUTHENTICATION, this.model.ekr!));
  }

  private async ackSubEvent(event: number, data: Uint8Array = new Uint8Array(0)): Promise<void> {
    // Wrapping is decided by the event, never by the payload length.
    const legacy =
      p.SUB_EVENTS_WRAPPED.has(event)
        ? p.wrapIrevoFrame(event, p.SOURCE_SMARTPHONE_ACK, this.nextCount(), data)
        : p.buildFrame(event, p.SOURCE_SMARTPHONE_ACK, this.nextCount(), data);
    await this.sendFrames(s.buildSecureFrames(legacy, s.PT_APPLICATION_EVENT, this.model.ekc!));
  }

  private async handleLegacy(payload: Uint8Array): Promise<void> {
    let frame: p.Frame;
    try {
      frame = p.parseFrame(payload);
    } catch {
      return; // bad legacy frame
    }
    frame = p.unwrapIrevoFrame(frame);
    const ev = frame.event;
    const src = frame.source;
    const regMode = this.model.ekr === null;

    // A reply to a command we sent (11 / 10 / BC ACKs).
    if (this.resolveReply !== null && src === p.SOURCE_MODULE_ACK && (ev === p.EVENT_GET_LOCK_STATUS || ev === p.EVENT_LOCK_OPERATION || ev === p.EVENT_SAVED_BD_ADDRESSES)) {
      const r = this.resolveReply;
      this.resolveReply = null;
      this.failReply = null;
      r(frame);
      return;
    }
    if (src !== p.SOURCE_MODULE_EVENT) return;

    if (ev === p.EVENT_AUTHENTICATION) {
      if (this.productInfo === null) {
        this.fail(new SecureLockError("0x72 challenge received but no productInfo configured"));
        return;
      }
      const resp = p.encodeAuthCounter(frame.data, this.productInfo);
      const legacy = p.wrapIrevoFrame(p.EVENT_AUTHENTICATION, p.SOURCE_SMARTPHONE_ACK, this.nextCount(), resp);
      await this.sendFrames(s.buildSecureFrames(legacy, s.PT_APPLICATION_EVENT, this.model.ekc!));
    } else if (ev === p.EVENT_CONNECTION) {
      let cd: p.ConnectionData | null = null;
      try {
        cd = p.parseConnectionData(frame.data);
      } catch {
        cd = null; // unknown layout — still ACK so the lock keeps going
      }
      if (cd !== null && p.isAllBadDisconnectRequest(cd)) {
        this.fail(new SecureLockError("Lock is busy with another client (all-bad 0x70)"));
        return;
      }
      if (cd !== null) {
        this.lockBdAddress = cd.bdAddress || this.lockBdAddress;
        this.registrationCount = cd.regCount || this.registrationCount;
      }
      const ack = p.wrapIrevoFrame(p.EVENT_CONNECTION, p.SOURCE_SMARTPHONE_ACK, this.nextCount(), p.connectionAckPayload(this.controllerAddress));
      await this.sendFrames(s.buildSecureFrames(ack, s.PT_APPLICATION_EVENT, this.model.ekc!));
      if (!regMode) this.markReady();
    } else if (ev === p.EVENT_ENCKEY) {
      this.provisionData = frame.data;
      this.registeredKeyIndex = this.regCount + 1;
      this.authenticated = true; // registration succeeded: SKr := SKc
      // The ``_73`` reply must carry ``<keyIndex>10`` and be ``_74``-wrapped.
      await this.ackSubEvent(ev, new Uint8Array([this.registeredKeyIndex, 0x10]));
      this.markReady();
    } else if (ev === p.EVENT_MODULE_UNIQUE_KEY) {
      await this.ackSubEvent(ev);
    } else if (ev === p.EVENT_LOCK_PRODUCT_ID) {
      await this.ackSubEvent(ev);
    } else if (ev === p.EVENT_LOCK_PROTOCOL_VERSION) {
      await this.ackSubEvent(ev, p.hexToBytes(p.PROTOCOL_VERSION_REPORT));
    } else if (ev === p.EVENT_GET_TIME) {
      await this.ackSubEvent(ev, p.buildTimePayload());
    } else if (ev === p.EVENT_GET_TIME_GMT) {
      await this.ackSubEvent(ev, p.buildGmtTimePayload());
    } else if (ev === p.EVENT_ALARM_REPORT) {
      this.handleAlarm(frame.data);
    } else {
      if (!regMode) this.markReady();
    }
  }

  private handleNack(valid: Uint8Array): void {
    if (valid.length === 0) return;
    const code = valid[0]!;
    if (code === s.NACK_DECRYPTION_FAIL && !this.authenticated) {
      this.fail(new HandshakeRejected("Lock could not decrypt our frames — SKr mismatch (re-register?)"));
    }
  }

  private handleAlarm(data: Uint8Array): void {
    const hexs = p.toHex(data).toUpperCase();
    const state = p.alarmLockState(hexs);
    if (state !== null) this.lastAlarmState = state;
  }
}

function hex2(n: number): string {
  return n.toString(16).padStart(2, "0").toUpperCase();
}

/** Hand the browser an ``ArrayBuffer``-backed copy: ``Uint8Array``s from noble
 *  may be views on a shared or padded buffer, which ``BufferSource`` rejects. */
function toBufferSource(data: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(data.length);
  new Uint8Array(out).set(data);
  return out;
}

async function withTimeout<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new SecureLockError(`Timed out waiting for the lock (${what}) after ${ms} ms`)), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// Re-exported for the UI's diagnostics view and for the tests.
export { x25519SharedSecretRaw, x25519PublicKey, randomX25519PrivateKey };
