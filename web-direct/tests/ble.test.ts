/**
 * End-to-end handshake tests for ``YaleBleClient`` against the in-process fake
 * lock — the same scenarios ``tests/test_secure_client_sim.py`` exercises.
 */
import { describe, expect, it } from "vitest";
import { Collector, HandshakeRejected, SecureLockError, YaleBleClient, webBluetoothTransportFor } from "../src/ble";
import * as s from "../src/secure";
import { FakeLock, FakeTransport, LOCAL_BD } from "./fake-lock";

const SKR = Uint8Array.from({ length: 32 }, (_, i) => i);

/** Build a client wired to a fake lock, mirroring the Python sim's setup. */
function rig(registration: boolean, skr: Uint8Array | null = SKR, productInfo?: string) {
  const lock = new FakeLock({ registration, skr, productInfo });
  const transport = new FakeTransport(lock);
  const client = new YaleBleClient(
    () => transport,
    { skr, controllerAddress: LOCAL_BD, productInfo: productInfo ?? null },
  );
  return { lock, transport, client };
}

/** Run ``fn`` while the lock's beacon arrives a tick after the client starts waiting. */
async function withBeacon(lock: FakeLock, transport: FakeTransport, fn: () => Promise<void>): Promise<void> {
  const beacon = async () => {
    await new Promise((r) => setTimeout(r, 5));
    lock.beacon(transport);
  };
  await Promise.all([fn(), beacon()]);
}

describe("Collector", () => {
  it("joins fragments in packet order", () => {
    const c = new Collector();
    expect(c.add(2, 3, new Uint8Array([0xcd]))).toBeNull();
    expect(c.add(1, 3, new Uint8Array([0xab]))).toBeNull();
    expect(Array.from(c.add(3, 3, new Uint8Array([0xef]))!)).toEqual([0xab, 0xcd, 0xef]);
  });

  it("a duplicate fragment keeps the first copy", () => {
    const c = new Collector();
    c.add(1, 2, new Uint8Array([0xab]));
    c.add(1, 2, new Uint8Array([0x58, 0x59])); // verbatim resend must not overwrite
    expect(Array.from(c.add(2, 2, new Uint8Array([0xcd]))!)).toEqual([0xab, 0xcd]);
  });

  it("rejects a total that changes mid-message", () => {
    const c = new Collector();
    c.add(1, 3, new Uint8Array([0xab]));
    expect(() => c.add(1, 2, new Uint8Array([0xab]))).toThrow(/disagrees with total 3/);
  });

  it("rejects out-of-range and zero fragment numbers", () => {
    const c = new Collector();
    expect(() => c.add(3, 2, new Uint8Array([0xc]))).toThrow(/outside 1\.\.2/);
    expect(() => c.add(0, 2, new Uint8Array())).toThrow(/outside 1\.\.2/);
    expect(() => new Collector().add(1, 0, new Uint8Array())).toThrow(/invalid total/);
  });
});

describe("normal mode", () => {
  it("completes the handshake and unlock/lock", async () => {
    const { lock, transport, client } = rig(false);
    await withBeacon(lock, transport, async () => {
      await client.connect();
      expect(client.isAuthenticated).toBe(true);
      expect(await client.getLockStatus()).toBe(true);
      // settle=0: the fake bolt moves synchronously.
      expect(await client.setLockState(false, { settle: 0, pollInterval: 0 })).toBe(true);
      expect(lock.locked).toBe(false);
      expect(await client.setLockState(true, { settle: 0, pollInterval: 0 })).toBe(true);
      expect(lock.locked).toBe(true);
    });
    // Normal mode must open with the raw pre-auth frame.
    expect(lock.preauth).not.toBeNull();
    expect(lock.preauth!.at(-1)).toBe(0x31);
    expect(Array.from(lock.preauth!.subarray(0, 3))).toEqual([0, 0, 0x11]);
    // Exactly one ECDH: 3 pubkey fragments, once.
    const pubkeysSent = transport.written.filter((w) => w.length === 20 && w[0] === s.PT_PUBLIC_KEY).length;
    expect(pubkeysSent).toBe(3);
    expect(lock.rejectedAuth).toBe(false);
    await client.disconnect();
  });

  it("treats the ``12`` motor state as unlocked", async () => {
    const { lock, transport, client } = rig(false);
    await withBeacon(lock, transport, async () => {
      await client.connect();
      expect(await client.getLockStatus()).toBe(true);
      // The whole motor cycle answers 12; the first poll must already count.
      lock.statusPolls = 0;
      lock.motorPolls = 5;
      expect(await client.setLockState(false, { settle: 0, pollInterval: 0 })).toBe(true);
      expect(lock.statusPolls).toBe(1);
      expect(lock.locked).toBe(false);
    });
    await client.disconnect();
  });

  it("a stale alarm does not shortcut the wait", async () => {
    const { lock, transport, client } = rig(false);
    await withBeacon(lock, transport, async () => {
      await client.connect();
      client.lastAlarmState = false; // left over from the last run
      lock.jam = true;
      expect(await client.setLockState(false, { settle: 0, pollInterval: 0, timeout: 0 })).toBe(false);
    });
    await client.disconnect();
  });

  it("reports a bolt that never moves as a failure", async () => {
    const { lock, transport, client } = rig(false);
    await withBeacon(lock, transport, async () => {
      await client.connect();
      lock.jam = true;
      expect(await client.setLockState(false, { settle: 0, pollInterval: 0, timeout: 0 })).toBe(false);
    });
    await client.disconnect();
  });

  it("refuses a second concurrent request instead of orphaning the first", async () => {
    const { lock, transport, client } = rig(false);
    await withBeacon(lock, transport, async () => {
      await client.connect();
      const first = client.getLockStatus();
      await expect(client.getLockStatus()).rejects.toThrow(/already in flight/);
      expect(await first).toBe(true);
    });
    await client.disconnect();
  });
});

describe("registration mode", () => {
  it("completes the handshake and yields a new SKr", async () => {
    const { lock, transport, client } = rig(true, null, "AABBCCDDEEFF0000");
    await withBeacon(lock, transport, async () => {
      await client.connect({ registration: true });
      // The registration pre-auth must be written before the first PT_06.
      expect(lock.preauth).not.toBeNull();
      expect(pHex(lock.preauth!)).toBe("000012" + LOCAL_BD);
      expect(client.regCount).toBe(1);
      expect(client.registeredKeyIndex).toBe(2);
      expect(pHex(client.counterKeys)).toBe("0011223344556677");
      expect(client.alreadyRegistered).toBe(false);
      expect(client.newSkr).not.toBeNull();
      expect(client.newSkr!.length).toBe(32);
      expect(pHex(client.newSkr!)).toBe(pHex(lock.skc()));
    });
    await client.disconnect();
  });
});

describe("lock errors", () => {
  it("a 3-minute lockout is reported as HandshakeRejected", async () => {
    const { lock, transport, client } = rig(false);
    await withBeacon(lock, transport, async () => {
      // Override the beacon with the lockout mode.
      const original = lock.beacon.bind(lock);
      lock.beacon = (t: FakeTransport) => {
        void original;
        t.deliver(new Uint8Array([0x00, 0x00, s.MODE_LOCKOUT_3MIN, 0xc0, 0xff, 0xee, 0x12, 0x34, 0x56, 0x30, 0x00]));
      };
      await expect(client.connect()).rejects.toThrow(HandshakeRejected);
    });
    await client.disconnect();
  });

  it("a second connect fails fast when SKr is missing for normal mode", async () => {
    const { lock, transport } = rig(false, null);
    void lock;
    void transport;
    const client = new YaleBleClient(() => new FakeTransport(new FakeLock({ registration: false })), {
      controllerAddress: LOCAL_BD,
      skr: null,
    });
    await expect(client.connect()).rejects.toThrow(SecureLockError);
  });
});

function pHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase();
}

// ---------------------------------------------------------------------------
// WebBluetoothTransport — listener bookkeeping
// ---------------------------------------------------------------------------
class CountingEventTarget {
  listeners = new Map<string, Set<EventListenerOrEventListenerObject>>();

  addEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(listener);
  }

  removeEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    this.listeners.get(type)?.delete(listener);
  }

  count(): number {
    return [...this.listeners.values()].reduce((n, s) => n + s.size, 0);
  }
}

class FakeGattServer extends CountingEventTarget {
  connected = false;
  service = new FakeService();

  async connect(): Promise<void> {
    this.connected = true;
  }

  disconnect(): void {
    this.connected = false;
  }

  async getPrimaryService(): Promise<FakeService> {
    return this.service;
  }
}

class FakeService {
  char = new FakeCharacteristic();

  async getCharacteristic(): Promise<FakeCharacteristic> {
    return this.char;
  }
}

class FakeCharacteristic extends CountingEventTarget {
  async startNotifications(): Promise<void> {}
}

function fakeDevice(): { device: BluetoothDevice & CountingEventTarget; gatt: FakeGattServer; char: FakeCharacteristic } {
  const gatt = new FakeGattServer();
  // The real type marks ``gatt`` read-only; the fake needs to set it once.
  const device = new CountingEventTarget() as unknown as BluetoothDevice & CountingEventTarget;
  Object.defineProperty(device, "gatt", { value: gatt, enumerable: true });
  return { device, gatt, char: gatt.service.char };
}

describe("WebBluetoothTransport listeners", () => {
  it("leaves no listeners behind after disconnect", async () => {
    const { device, char } = fakeDevice();
    const transport = webBluetoothTransportFor(device);
    await transport.connect(() => {});
    expect(char.count()).toBe(1); // characteristicvaluechanged
    expect(device.count()).toBe(1); // gattserverdisconnected
    await transport.disconnect();
    expect(char.count()).toBe(0);
    expect(device.count()).toBe(0);
  });

  it("does not accumulate listeners across reconnects", async () => {
    const { device, char } = fakeDevice();
    const transport = webBluetoothTransportFor(device);
    for (let i = 0; i < 3; i++) {
      await transport.connect(() => {});
      await transport.disconnect();
    }
    expect(char.count()).toBe(0);
    expect(device.count()).toBe(0);
  });
});
