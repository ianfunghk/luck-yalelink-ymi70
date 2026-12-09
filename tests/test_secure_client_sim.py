"""End-to-end handshake simulation for YaleSecureClient against a fake lock.

The fake lock re-implements the Java logic (MainKeyListActivity.handleSecureModel
+ FrameModelSecure) so the client's state machine is exercised without hardware.
Uses a mocked BleakClient; the lock's replies are injected through the client's
notify callback.
"""

from __future__ import annotations

import asyncio

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from tests import conftest
from yalelink import protocol as p
from yalelink import secure as s
from yalelink import secure_client as sc


def _pub(k: X25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


# --------------------------------------------------------------------------
# _Collector: fragment reassembly must not splice two different messages
# --------------------------------------------------------------------------
class TestCollector:
    def test_joins_in_packet_order(self):
        c = sc._Collector()
        assert c.add(2, 3, b"cd") is None
        assert c.add(1, 3, b"ab") is None
        assert c.add(3, 3, b"ef") == b"abcdef"

    def test_duplicate_fragment_keeps_first_copy(self):
        """A verbatim resend must not overwrite the fragment already held.

        Before this, ``parts[number] = valid`` replaced the stored bytes.  With
        a stale buffer that silently produced a message built from two different
        transmissions.
        """
        c = sc._Collector()
        assert c.add(1, 2, b"ab") is None
        assert c.add(1, 2, b"XY") is None  # same slot, different bytes: ignored
        assert c.add(2, 2, b"cd") == b"abcd"

    def test_total_mismatch_raises(self):
        """A fragment count that changes mid-message is a fragmentation error."""
        c = sc._Collector()
        assert c.add(1, 3, b"ab") is None
        with pytest.raises(s.SecureError, match="disagrees with total 3"):
            c.add(1, 2, b"ab")

    def test_zero_total_rejected(self):
        with pytest.raises(s.SecureError, match="invalid total"):
            sc._Collector().add(1, 0, b"")

    def test_out_of_range_fragment_rejected(self):
        """num > tot would sit in the buffer forever and block the message slot."""
        c = sc._Collector()
        with pytest.raises(s.SecureError, match="outside 1..2"):
            c.add(3, 2, b"c")
        with pytest.raises(s.SecureError, match="outside 1..2"):
            c.add(0, 2, b"")


def test_collector_count_mismatch_answers_nack_frame_count():
    """A lock that restarts a message with a new fragment count gets NACK 06,
    and the stale partial buffer is dropped so the resend starts clean."""
    client = sc.YaleSecureClient("lock", skr=bytes(range(32)))
    client.model = s.SecurityModel(skc=bytes(32), ekc=bytes(16))
    sent: list[list[s.SecureFrame]] = []

    async def fake_send(frames):
        sent.append(frames)

    client._send_frames = fake_send  # type: ignore[assignment]

    async def run():
        # First message: 1/3.  Then the lock restarts it as 1/2.
        f1 = s.build_secure_frames(b"\x11" * 20, s.PT_APPLICATION_EVENT, client.model.ekc)[0]
        client._handle_secure_frame(s.SecureFrame(s.PT_APPLICATION_EVENT, 1, 3, f1.cipher, 0))
        assert s.PT_APPLICATION_EVENT in client._collectors
        f2 = s.build_secure_frames(b"\x22" * 10, s.PT_APPLICATION_EVENT, client.model.ekc)[0]
        client._handle_secure_frame(s.SecureFrame(s.PT_APPLICATION_EVENT, 1, 2, f2.cipher, 0))
        await asyncio.sleep(0)
        return sent

    nacks = asyncio.run(run())
    assert s.PT_APPLICATION_EVENT not in client._collectors
    assert len(nacks) == 1 and nacks[0][0].packet_type == s.PT_NACK
    assert s.decrypt_secure_frame(nacks[0][0], None) == bytes([s.NACK_FRAME_COUNT_ERROR])


class FakeLock:
    """Implements the lock side of the secure protocol."""

    def __init__(self, *, registration: bool, skr: bytes | None = None, challenge=b"\x01" * 12, product_info="AABBCCDDEEFF0000"):
        self.registration = registration
        self.skr = skr
        self.ekr = s.derive_ek(skr) if skr else None
        self.eph = X25519PrivateKey.generate()
        self.phone_pub: bytes | None = None
        self.public_key_acked = False
        self.ecdh_done = False
        self._rx: dict[int, dict[int, bytes]] = {}
        self.challenge = challenge
        self.product_info = product_info
        self.count = 0
        self.received_plain: list[bytes] = []  # decrypted PT_05 valid data from phone
        self.locked = True
        self.sent: list[bytes] = []
        self.preauth: bytes | None = None
        self.rejected_auth = False
        self.ecdh_count = 0  # how many distinct phone pubkeys we derived SKc from
        # Real-hardware quirk: after ``_10`` the lock ACKs in ~50 ms but the
        # motor needs 1–2 s, and ``_11`` keeps answering the OLD state until the
        # bolt has moved.  ``motor_polls`` makes the next N polls answer ``12``
        # (``_12_MOTOR_UNLOCK_DOOR_CLOSE``, bolt back but door shut) — that is
        # what a real YMI70 does for the whole unlock cycle.
        self.motor_polls = 0
        self.status_polls = 0
        # Simulates a jammed bolt / inner force-lock: the _10 is ACKed but the
        # bolt never moves, so every status poll keeps reporting the old state.
        self.jam = False

    # ---- frames the lock sends -----------------------------------------
    def _send(self, client: sc.YaleSecureClient, frames: list[s.SecureFrame]) -> None:
        for f in frames:
            wire = f.to_bytes()
            self.sent.append(wire)
            client._handle_notify(None, bytearray(wire))  # type: ignore[arg-type]

    def beacon(self, client: sc.YaleSecureClient) -> None:
        mode = s.MODE_REGISTRATION if self.registration else s.MODE_NORMAL
        client._handle_notify(None, bytearray(b"\x00\x00" + bytes([mode]) + bytes.fromhex(conftest.LOCK_BD + "00")))  # type: ignore[arg-type]

    # ---- phone -> lock frames arrive here -----------------------------
    def on_phone_frame(self, client: sc.YaleSecureClient, raw: bytes) -> None:
        # Raw pre-auth frames (handleZeroEvent): the lock answers both with its
        # beacon (verified on hardware / HCI capture handle 8):
        #   normal      0000 11 <phone bdaddr(6)> 31   → 0000 11 <lock bd> 3000
        #   registration 0000 12 <phone bdaddr(6)>    → 0000 12 <lock bd> 3000
        if len(raw) == 10 and raw[:3] == b"\x00\x00\x11":
            self.preauth = raw
            assert raw[-1] == 0x31
            return
        if len(raw) == 9 and raw[:3] == b"\x00\x00\x12":
            self.preauth = raw
            return
        f = s.SecureFrame.parse(raw)
        pt = f.packet_type
        if pt == s.PT_NACK:
            key = None
        elif not self.registration and pt in (s.PT_PUBLIC_KEY, s.PT_PUBLIC_KEY_ACK, s.PT_AUTHENTICATION):
            key = self.ekr
        elif pt in (s.PT_PUBLIC_KEY, s.PT_PUBLIC_KEY_ACK, s.PT_PUBLIC_KEY_ACK_REGMODE, s.PT_PUBLIC_KEY_REGMODE):
            key = None  # registration-mode handshake frames are plaintext
        else:
            key = self._ekc()  # PT_05 / PT_04: session key
        valid = s.decrypt_secure_frame(f, key)

        # Reassemble fragmented pubkey (01/06) and app-event (05) messages.
        if pt in (s.PT_PUBLIC_KEY, s.PT_PUBLIC_KEY_REGMODE, s.PT_APPLICATION_EVENT):
            parts = self._rx.setdefault(pt, {})
            parts[f.current_packet_number] = valid
            if len(parts) != f.total_packet_count:
                return
            valid = b"".join(parts[i] for i in sorted(parts))
            self._rx.pop(pt)

        if pt in (s.PT_PUBLIC_KEY, s.PT_PUBLIC_KEY_REGMODE):
            # `valid` is now the full 32-byte pubkey (reassembled above).
            self.phone_pub = valid
            ack_type = s.PT_PUBLIC_KEY_ACK_REGMODE if self.registration else s.PT_PUBLIC_KEY_ACK
            ack_key = None if self.registration else self.ekr
            # Real YMI70 (fw 48) normal-mode sequence, verified from a live
            # trace: on our PT_01 the lock replies PT_02 "01" (publicKeyAckReceived)
            # and then IMMEDIATELY sends its ephemeral key as PT_01.  The app does
            # not re-send its pubkey; it only guards on publicKeyAckReceived and
            # ecdhDone.  A second PT_02 from us (ACK of the lock's key) gets a
            # PT_02 "01" back and nothing more.
            self._send(client, s.build_secure_frames(b"\x01", ack_type, ack_key))
            if self.registration:
                self._send(client, s.build_secure_frames(_pub(self.eph), s.PT_PUBLIC_KEY_REGMODE, None))
            else:
                self._send(client, s.build_secure_frames(_pub(self.eph), s.PT_PUBLIC_KEY, ack_key))
            self.public_key_acked = True
            self.ecdh_done = True
            self.ecdh_count += 1
            if self.ecdh_count > 1:
                # A real lock that receives a *second* full pubkey rotates its
                # ephemeral key (observed on YMI70 fw 48); the phone's CRC32
                # proof, computed from the first SKc, then fails.
                self.eph = X25519PrivateKey.generate()
        elif pt in (s.PT_PUBLIC_KEY_ACK, s.PT_PUBLIC_KEY_ACK_REGMODE):
            # phone ACKed our key. Registration → start legacy flow; normal →
            # the lock just echoes PT_02 "01" (and nothing else).
            if self.registration:
                self._legacy(client, p.EVENT_AUTHENTICATION, self.challenge)
            else:
                self._send(client, s.build_secure_frames(b"\x01", s.PT_PUBLIC_KEY_ACK, self.ekr))
        elif pt == s.PT_AUTHENTICATION:
            # phone proves CRC32(Skc); the app's makeUserData treats its argument
            # as a hex string, so 4 wire bytes = the 8 hex chars of the CRC.
            if valid.hex().lower() == s.crc32_hex(self._skc()):
                self._send(client, s.build_secure_frames(b"\x01\x01", s.PT_AUTHENTICATION, self.ekr))
                self._legacy(client, p.EVENT_CONNECTION, bytes(12))
            else:
                self.rejected_auth = True
                self._send(client, s.build_secure_frames(b"\x02", s.PT_AUTHENTICATION, self.ekr))
        elif pt == s.PT_APPLICATION_EVENT:
            self._legacy_rx(client, valid)

    def _skc(self) -> bytes:
        assert self.phone_pub is not None and len(self.phone_pub) == 32
        return s.ecdh_shared_secret(self.eph, self.phone_pub)

    def _ekc(self) -> bytes:
        return s.derive_ek(self._skc())

    def _legacy(self, client: sc.YaleSecureClient, event: int, data: bytes, *, source: int = p.SOURCE_MODULE_EVENT) -> None:
        self.count += 1
        # Sub events (0x70/0x72/0x73/0x77…) travel inside a 0x74 envelope on the
        # real lock (FrameModel.makeSmartPhoneEventFrameWithEvent); plain lock
        # operations (0x10/0x11) do not.
        if event in p.SUB_EVENTS_WRAPPED:
            legacy = p.wrap_irevo_frame(event, source, self.count, data)
        else:
            legacy = p.build_frame(event, source, self.count, data)
        self._send(client, s.build_secure_frames(legacy, s.PT_APPLICATION_EVENT, self._ekc()))

    def _legacy_rx(self, client: sc.YaleSecureClient, legacy: bytes) -> None:
        fr = p.parse_frame(legacy)
        self.received_plain.append(legacy)
        # The lock unwraps a 0x74 envelope before dispatching (FrameModel.makeFrameModel).
        fr = p.unwrap_irevo_frame(fr)
        if fr.source != p.SOURCE_SMARTPHONE_ACK:
            # a command: reply with the module ACK
            self.count += 1
            reply_data = bytes([0xFF if self.locked else 0x00]) if fr.event == p.EVENT_GET_LOCK_STATUS else b""
            if fr.event == p.EVENT_GET_LOCK_STATUS:
                self.status_polls += 1
                if self.motor_polls > 0:
                    # Bolt is back but the door is still shut — a real lock
                    # answers 12 here, not 00 (and never 00 while moving).
                    self.motor_polls -= 1
                    reply_data = bytes([p.LOCK_STATE_MOTOR_UNLOCK_DOOR_CLOSE])
            if fr.event == p.EVENT_LOCK_OPERATION:
                if not self.jam:
                    self.locked = fr.data[0] == p.LOCK_COMMAND_LOCK
                reply_data = b""
            self._legacy(client, fr.event, reply_data, source=p.SOURCE_MODULE_ACK)
            return
        if self.registration and fr.event == p.EVENT_AUTHENTICATION:
            # verify challenge answer then proceed
            assert fr.data == p.encode_auth_counter(self.challenge, self.product_info)
            # Registration-mode _70 uses the 10-byte ConnectionDataModel layout:
            # [bridgeProv][bdAddrSource][bdaddr(6)][regCount][connMode]
            self._legacy(client, p.EVENT_CONNECTION, bytes.fromhex("0002" + conftest.LOCK_BD + "01" + "00"))
        elif self.registration and fr.event == p.EVENT_CONNECTION:
            # Real YMI70 asks for the clock right after the connection ACK.
            self._legacy(client, p.EVENT_GET_TIME, b"")
        elif self.registration and fr.event == p.EVENT_GET_TIME:
            # yyMMddHHmm + mode 02
            assert len(fr.data) == 11 and fr.data[-1] == 0x02
            assert fr.data[:10].decode("ascii").isdigit()
            # _73 carries no slot index: 00 <counter_keys 7B> 00 00 00
            self._legacy(client, p.EVENT_ENCKEY, bytes.fromhex("00" + "11223344556677" + "000000"))  # provision

    def key_index_next(self) -> int:
        return 2


class FakeBleak:
    """Stands in for bleak.BleakClient; routes writes to the lock."""

    def __init__(self, lock: FakeLock):
        self.lock = lock
        self.is_connected = True
        self.services = []
        self.written: list[bytes] = []
        self._client_ref: sc.YaleSecureClient | None = None
        self.notify_cb = None

    async def connect(self, *a, **kw):
        return True

    async def disconnect(self):
        self.is_connected = False

    async def start_notify(self, char, cb):
        self.notify_cb = cb

    async def write_gatt_char(self, char, value, response=True):
        self.written.append(bytes(value))
        # deliver synchronously to the lock
        self.lock.on_phone_frame(self._client_ref, bytes(value))  # type: ignore[arg-type]

    defCharacteristic = None


def _make_char():
    class C:
        uuid = sc.BLE_MAIN_CHAR_UUID

    class Svc:
        characteristics = [C()]

    return C(), Svc()


@pytest.mark.asyncio
async def test_normal_mode_handshake_and_unlock(monkeypatch):
    skr = bytes(range(32))
    lock = FakeLock(registration=False, skr=skr)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]

    client = sc.YaleSecureClient(
        "AA:BB:CC:DD:EE:FF",
        skr=skr,
        controller_address=conftest.LOCAL_BD,
        client_factory=lambda d: fake,  # type: ignore[arg-type]
    )
    fake._client_ref = client
    monkeypatch.setattr(sc.YaleSecureClient, "find_device", lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()))
    client._find_char = lambda c: char  # type: ignore[assignment]

    async def run():
        await client.connect_device(None, registration=False)  # type: ignore[arg-type]
        assert client.authenticated
        status = await client.get_lock_status()
        assert status is True
        # settle=0: the fake bolt moves synchronously, so no motor delay to wait
        # for (a real lock keeps answering the pre-cycle state for ~2 s).
        assert await client.set_lock_state(False, settle=0, poll_interval=0)
        assert lock.locked is False
        assert await client.set_lock_state(True, settle=0, poll_interval=0)
        assert lock.locked is True

    # The beacon must arrive after connect starts waiting on _ready.
    async def beacon_later():
        await asyncio.sleep(0.01)
        lock.beacon(client)

    await asyncio.gather(run(), beacon_later())
    # Normal mode must open with the raw pre-auth frame, like MainKeyListActivity.
    assert lock.preauth is not None
    assert lock.preauth[-1] == 0x31
    assert lock.preauth[:3] == b"\x00\x00\x11"

    # Handshake must be exactly one ECDH: our PT_01 once, the lock's PT_02
    # "01" + PT_01 pubkey, our PT_02 "01" + PT_03 proof, the lock's PT_02 "01"
    # (which must NOT trigger anything) and PT_03 "0101".  A regression that
    # re-sent the pubkey on the second PT_02 made the lock redo ECDH with a new
    # ephemeral key and reject our proof with "0200" → 3-minute lockout (1A).
    pubkeys_sent = sum(
        1 for w in fake.written if len(w) == 20 and w[0] == s.PT_PUBLIC_KEY
    )
    assert pubkeys_sent == 3, f"phone sent pubkey {pubkeys_sent} fragments, expected exactly 3 (one 32-byte key)"
    assert lock.rejected_auth is False


@pytest.mark.asyncio
async def test_set_lock_state_accepts_motor_unlock_state(monkeypatch):
    """A real YMI70 answers ``_11`` with ``12`` (``_12_MOTOR_UNLOCK_DOOR_CLOSE``)
    for the whole unlock cycle — bolt back, door still shut — and only reports
    ``00`` once the door is opened.  A live run really did open the
    door, but the client called ``12`` "unexpected", kept polling, and by then
    the auto-lock had fired: it reported "bolt did not move" for a success."""
    skr = bytes(range(32))
    lock = FakeLock(registration=False, skr=skr)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]

    client = sc.YaleSecureClient(
        "AA:BB:CC:DD:EE:FF",
        skr=skr,
        controller_address=conftest.LOCAL_BD,
        client_factory=lambda d: fake,  # type: ignore[arg-type]
    )
    fake._client_ref = client
    monkeypatch.setattr(sc.YaleSecureClient, "find_device", lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()))
    client._find_char = lambda c: char  # type: ignore[assignment]

    async def run():
        await client.connect_device(None, registration=False)  # type: ignore[arg-type]
        assert client.authenticated
        assert await client.get_lock_status() is True
        # The whole motor cycle answers 12; the first poll must already count.
        lock.status_polls = 0
        lock.motor_polls = 5
        assert await client.set_lock_state(False, settle=0, poll_interval=0)
        assert lock.status_polls == 1, "a single 12 must be enough — it means unlocked"
        assert lock.locked is False

    async def beacon_later():
        await asyncio.sleep(0.01)
        lock.beacon(client)

    await asyncio.gather(run(), beacon_later())


@pytest.mark.asyncio
async def test_set_lock_state_uses_alarm_report(monkeypatch):
    """The lock announces ``1904`` (unlock in progress) ~2 s before ``_11``
    starts answering ``12``; a matching alarm must end the wait without extra
    polling (this is what the Android app relies on instead of polling)."""
    skr = bytes(range(32))
    lock = FakeLock(registration=False, skr=skr)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]

    client = sc.YaleSecureClient(
        "AA:BB:CC:DD:EE:FF",
        skr=skr,
        controller_address=conftest.LOCAL_BD,
        client_factory=lambda d: fake,  # type: ignore[arg-type]
    )
    fake._client_ref = client
    monkeypatch.setattr(sc.YaleSecureClient, "find_device", lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()))
    client._find_char = lambda c: char  # type: ignore[assignment]

    async def run():
        await client.connect_device(None, registration=False)  # type: ignore[arg-type]
        # The alarm says "unlocking" and _11 agrees; no polling delay needed.
        lock.status_polls = 0
        lock.jam = False
        client.last_alarm_state = None
        assert await client.set_lock_state(False, settle=0, poll_interval=0)

    async def beacon_later():
        await asyncio.sleep(0.01)
        lock.beacon(client)

    await asyncio.gather(run(), beacon_later())


@pytest.mark.asyncio
async def test_stale_alarm_does_not_shortcut(monkeypatch):
    """An alarm left over from an earlier cycle must be cleared, otherwise a
    failed unlock would be reported as a success."""
    skr = bytes(range(32))
    lock = FakeLock(registration=False, skr=skr)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]

    client = sc.YaleSecureClient(
        "AA:BB:CC:DD:EE:FF",
        skr=skr,
        controller_address=conftest.LOCAL_BD,
        client_factory=lambda d: fake,  # type: ignore[arg-type]
    )
    fake._client_ref = client
    monkeypatch.setattr(sc.YaleSecureClient, "find_device", lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()))
    client._find_char = lambda c: char  # type: ignore[assignment]

    async def run():
        await client.connect_device(None, registration=False)  # type: ignore[arg-type]
        client.last_alarm_state = False  # "unlocked" left over from the last run
        lock.jam = True  # this command will not actually move the bolt
        assert await client.set_lock_state(False, settle=0, poll_interval=0, timeout=0) is False

    async def beacon_later():
        await asyncio.sleep(0.01)
        lock.beacon(client)

    await asyncio.gather(run(), beacon_later())


@pytest.mark.asyncio
async def test_set_lock_state_reports_a_bolt_that_never_moves(monkeypatch):
    """A jammed bolt / inner force-lock must not be reported as a success."""
    skr = bytes(range(32))
    lock = FakeLock(registration=False, skr=skr)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]

    client = sc.YaleSecureClient(
        "AA:BB:CC:DD:EE:FF",
        skr=skr,
        controller_address=conftest.LOCAL_BD,
        client_factory=lambda d: fake,  # type: ignore[arg-type]
    )
    fake._client_ref = client
    monkeypatch.setattr(sc.YaleSecureClient, "find_device", lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()))
    client._find_char = lambda c: char  # type: ignore[assignment]

    async def run():
        await client.connect_device(None, registration=False)  # type: ignore[arg-type]
        # Every poll keeps answering LOCKED: the command was ACKed but nothing moved.
        lock.jam = True
        assert await client.set_lock_state(False, settle=0, poll_interval=0, timeout=0) is False

    async def beacon_later():
        await asyncio.sleep(0.01)
        lock.beacon(client)

    await asyncio.gather(run(), beacon_later())


@pytest.mark.asyncio
async def test_registration_mode_handshake(monkeypatch):
    lock = FakeLock(registration=True)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]
    client = sc.YaleSecureClient("AA:BB:CC:DD:EE:FF", product_info="AABBCCDDEEFF0000", client_factory=lambda d: fake)  # type: ignore[arg-type]
    fake._client_ref = client
    client._find_char = lambda c: char

    await client.connect_device(None, registration=True)  # type: ignore[arg-type]
    # The registration pre-auth (000012<phone bdaddr>) must be written before the
    # first PT_06 — the lock keys the new slot by this address (HCI capture h=8).
    assert lock.preauth == bytes.fromhex("000012" + client.controller_address), lock.preauth
    # _73 reports no slot index; the app allocates it (regCount 1 -> index 2).
    assert client.reg_count == 1
    assert client.registered_key_index == 2
    assert client.counter_keys.hex().upper() == "0011223344556677"
    assert not client.already_registered
    assert client.new_skr is not None and len(client.new_skr) == 32
    assert client.new_skr == lock._skc()


# --------------------------------------------------------------------------
# One request at a time: a second concurrent command must fail fast, not
# orphan the first caller's future
# --------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_concurrent_request_is_refused_not_orphaned(monkeypatch):
    """``_reply`` is a single slot.  Two overlapping ``_send_legacy_and_wait``
    calls used to clobber each other: the second overwrote the first's future,
    and the first's ``finally`` then detached the second's — both hung until
    timeout with the lock's real answer lost.  The second must now raise at
    once and the first must still receive its reply."""
    skr = bytes(range(32))
    lock = FakeLock(registration=False, skr=skr)
    fake = FakeBleak(lock)
    char, svc = _make_char()
    fake.services = [svc]
    client = sc.YaleSecureClient(
        "AA:BB:CC:DD:EE:FF",
        skr=skr,
        controller_address=conftest.LOCAL_BD,
        client_factory=lambda d: fake,  # type: ignore[arg-type]
    )
    fake._client_ref = client
    monkeypatch.setattr(sc.YaleSecureClient, "find_device", lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()))
    client._find_char = lambda c: char  # type: ignore[assignment]

    # Hold every lock->phone ACK until the test releases it, so the first
    # request is definitely still waiting when the second one starts.
    gate = asyncio.Event()
    orig_send = lock._send

    def gated_send(c, frames):
        if any(f.packet_type == s.PT_APPLICATION_EVENT for f in frames):
            asyncio.get_running_loop().create_task(_release_later(c, frames))
            return
        orig_send(c, frames)

    async def _release_later(c, frames):
        await gate.wait()
        orig_send(c, frames)

    lock._send = gated_send  # type: ignore[assignment]

    async def beacon_later():
        await asyncio.sleep(0.01)
        lock.beacon(client)

    async def run():
        await client.connect_device(None, registration=False)  # type: ignore[arg-type]
        gate.set()  # let the handshake itself complete normally
        await asyncio.sleep(0.05)
        gate.clear()  # now hold the next _11 ACK
        first = asyncio.ensure_future(client.get_lock_status())
        await asyncio.sleep(0.01)  # first is parked on its future
        with pytest.raises(sc.SecureLockError, match="already in flight"):
            await client.get_lock_status()
        gate.set()
        assert await first is True
        # The slot is free again afterwards.
        gate.set()
        assert await client.get_lock_status() is True

    await asyncio.gather(run(), beacon_later())


# --------------------------------------------------------------------------
# find_device: refuse to register against a lock that is not in REGISTRATION mode
# --------------------------------------------------------------------------
class _FakeAdv:
    def __init__(self, uuid: str):
        self.service_uuids = [uuid]
        self.manufacturer_data: dict = {}
        self.rssi = -60


class _FakeDev:
    def __init__(self, address: str, name: str = "iRe_PK"):
        self.address = address
        self.name = name


@pytest.mark.asyncio
async def test_find_device_refuses_registration_in_normal_mode(fake_scanner):
    """The Yale Link app only connects for registration when the advert says mode 12.

    We do the same, with a clear error, instead of a 20 s timeout.  The scan
    must still wait the whole budget in case the advert flips to 12 while the
    user is holding the registration button, so give a tiny timeout here.
    """
    from tests.conftest import FakeAdv, lock_uuid

    dev = _FakeDev(conftest.LOCK_UUID)
    adv = FakeAdv(lock_uuid(0x10))  # mode=10 NORMAL (real capture)
    fake_scanner((dev, adv))
    client = sc.YaleSecureClient(conftest.LOCK_UUID)
    with pytest.raises(sc.SecureLockError, match="mode=10, not REGISTRATION mode=12"):
        await client.find_device(timeout=0.05, registration=True)
    assert fake_scanner.instances[-1].stopped is True
    # Normal-mode lookups succeed immediately against the same advert.
    assert await client.find_device(registration=False) is dev


@pytest.mark.asyncio
async def test_find_device_accepts_registration_mode(fake_scanner):
    from tests.conftest import FakeAdv, lock_uuid

    dev = _FakeDev(conftest.LOCK_UUID)
    adv = FakeAdv(lock_uuid(0x12))  # mode=12 REGISTRATION
    fake_scanner((dev, adv))
    client = sc.YaleSecureClient(conftest.LOCK_UUID)
    assert await client.find_device(registration=True) is dev
    # Early exit: the scanner is stopped as soon as the matching advert lands,
    # not after the full scan timeout (FragementReg8 does scanLeDevice(false)).
    assert fake_scanner.instances[-1].stopped is True


@pytest.mark.asyncio
async def test_find_device_early_exits_before_timeout(fake_scanner):
    """Connecting must not wait for the scan budget: a stale peripheral object
    makes CoreBluetooth's connectPeripheral hang until bleak times out."""
    import time

    from tests.conftest import FakeAdv, lock_uuid

    dev = _FakeDev(conftest.LOCK_UUID)
    fake_scanner((dev, FakeAdv(lock_uuid(0x12), rssi=-88)))
    client = sc.YaleSecureClient(conftest.LOCK_UUID)
    t0 = time.monotonic()
    await client.find_device(timeout=30.0, registration=True)
    assert time.monotonic() - t0 < 5.0


# --------------------------------------------------------------------------
# find_device: the configured address decides, not "some lock in the right mode"
# --------------------------------------------------------------------------
# Synthetic, like every other fixture here (see tests/conftest.py).
OTHER_LOCK_UUID = "1FACADE0000-0000-0000-0000-000000BB0001"


@pytest.mark.asyncio
async def test_find_device_ignores_another_lock_in_the_right_mode(fake_scanner):
    """A neighbour's lock in NORMAL mode must never be returned for our address.

    Before this, ``addr_match`` only decided whether an advert was worth a
    second look; any iRevo advert in the right mode then resolved the scan, so
    ``unlock`` could connect to the wrong door — and burn one of that lock's
    three handshake attempts before its 3-minute lockout.
    """
    from tests.conftest import FakeAdv, lock_uuid

    other = _FakeDev(OTHER_LOCK_UUID, name="iRe_PK_OTHER")
    fake_scanner((other, FakeAdv(lock_uuid(0x10))))
    client = sc.YaleSecureClient(conftest.LOCK_UUID)
    with pytest.raises(sc.SecureLockError) as exc:
        await client.find_device(timeout=0.05, registration=False)
    # It names the lock it saw instead, so the user can tell a wrong
    # YALELINK_ADDRESS from a lock that is simply not advertising.
    assert OTHER_LOCK_UUID in str(exc.value)
    assert conftest.LOCK_UUID in str(exc.value)
    assert "Check YALELINK_ADDRESS" in str(exc.value)


@pytest.mark.asyncio
async def test_find_device_prefers_the_configured_address_over_another_lock(fake_scanner):
    """Both locks in range: the one matching the address wins, whatever the order."""
    from tests.conftest import FakeAdv, lock_uuid

    ours = _FakeDev(conftest.LOCK_UUID)
    other = _FakeDev(OTHER_LOCK_UUID, name="iRe_PK_OTHER")
    fake_scanner((other, FakeAdv(lock_uuid(0x10))), (ours, FakeAdv(lock_uuid(0x10))))
    client = sc.YaleSecureClient(conftest.LOCK_UUID)
    assert await client.find_device(registration=False) is ours


@pytest.mark.asyncio
async def test_find_device_without_an_address_keeps_the_first_matching_mode(fake_scanner):
    """``scan`` and an address-less ``register-secure`` rely on the mode alone."""
    from tests.conftest import FakeAdv, lock_uuid

    dev = _FakeDev(OTHER_LOCK_UUID)
    fake_scanner((dev, FakeAdv(lock_uuid(0x12))))
    client = sc.YaleSecureClient(None)
    assert await client.find_device(registration=True) is dev


@pytest.mark.asyncio
async def test_find_device_reports_a_right_mode_lock_at_the_wrong_address(fake_scanner):
    """Our address never showed up, but another lock did: say which one."""
    from tests.conftest import FakeAdv, lock_uuid

    other = _FakeDev(OTHER_LOCK_UUID, name="iRe_PK_OTHER")
    fake_scanner((other, FakeAdv(lock_uuid(0x12))))
    client = sc.YaleSecureClient(conftest.LOCK_UUID)
    with pytest.raises(sc.SecureLockError) as exc:
        await client.find_device(timeout=0.05, registration=True)
    assert OTHER_LOCK_UUID in str(exc.value)
    assert conftest.LOCK_UUID in str(exc.value)


# --------------------------------------------------------------------------
# disconnect(): cancellation-safe, so an abandoned request still drops the link
# --------------------------------------------------------------------------
class _SlowFakeClient:
    """Stands in for a BleakClient: records whether ``disconnect`` ran to the end."""

    def __init__(self) -> None:
        self.disconnect_calls = 0

    async def disconnect(self) -> None:
        self.disconnect_calls += 1
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_disconnect_survives_cancellation():
    """A cancelled request must still close the radio link.

    ``_run`` cancels a BLE request that exceeds its timeout (M1).  Without the
    shield that cancellation would land inside ``disconnect`` and leave the
    link open, keeping the lock busy for the next attempt.
    """
    client = sc.YaleSecureClient(conftest.LOCK_UUID, skr=bytes(32))
    fake = _SlowFakeClient()
    client._client = fake  # type: ignore[assignment]
    task = asyncio.ensure_future(client.disconnect())
    await asyncio.sleep(0)  # let it start and reach the awaited disconnect
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # The shielded call still ran to completion on its own.
    await asyncio.sleep(0.05)
    assert fake.disconnect_calls == 1
    assert client._client is None
