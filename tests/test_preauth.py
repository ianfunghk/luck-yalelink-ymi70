"""Normal-mode pre-auth: the phone must speak first.

Observed frame order on the wire (synthetic addresses, see ``conftest``):

    P->L  000011 <phone bd> 31
    L->P  000011 <lock bd> 3000
    P->L  010103 …              ← only now does the ECDH start

so waiting for the lock's beacon instead of writing the pre-auth makes it drop
the link without exchanging a single frame.  Android source:
``MainKeyListActivity`` → ``notifyPreAuthEvent("000011" + sm.getBDAddress() + "31")``
on ``ACTION_WRITE_DESCRIPTOR`` (i.e. right after notifications are enabled).
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

import pytest

from tests import conftest
from yalelink import localaddr
from yalelink import protocol as p
from yalelink import secure as s
from yalelink import secure_client as sc

PHONE = conftest.PHONE_BD
LOCK_BD = conftest.LOCK_BD
LOCK_UUID = conftest.LOCK_UUID


class FakePeripheral:
    """Minimal BleakClient stand-in that records writes and replays frames."""

    def __init__(self, device):
        self.device = device
        self.services = [type("_Svc", (), {"characteristics": [type("_Ch", (), {"uuid": sc.BLE_MAIN_CHAR_UUID})()]})()]
        self.writes: list[bytes] = []
        self.notify_cb = None
        self.connected = False

    async def connect(self, *a, **kw):
        self.connected = True

    async def disconnect(self):
        self.connected = False

    async def start_notify(self, char, cb):
        self.notify_cb = cb

    async def write_gatt_char(self, char, data, response=True):
        self.writes.append(bytes(data))

    def feed(self, raw: bytes) -> None:
        """Deliver a lock→phone frame on a fresh task (as CoreBluetooth would)."""
        assert self.notify_cb is not None
        self.notify_cb(None, bytearray(raw))


def _client():
    return sc.YaleSecureClient(
        LOCK_UUID,
        skr=bytes(range(32)),
        controller_address=PHONE,
        client_factory=FakePeripheral,
    )


def test_preauth_frame_layout():
    """0000 11 <addr(6)> 31 — ten bytes, plaintext, straight onto FFE1."""
    client = _client()
    assert client.controller_address == PHONE

    expected = bytes.fromhex("000011" + PHONE + "31")
    assert len(expected) == 10

    async def run():
        fake = FakePeripheral(object())
        client._client = fake
        client._char = object()
        await client._send_preauth()
        return fake.writes

    writes = asyncio.run(run())
    assert writes == [expected]


def test_preauth_rejects_placeholder_address():
    client = sc.YaleSecureClient("lock", skr=bytes(32), controller_address="00:00:00:00:00:00")

    async def run():
        client._client = FakePeripheral(object())
        client._char = object()
        await client._send_preauth()

    with pytest.raises(sc.SecureLockError, match="000000"):
        asyncio.run(run())

def test_normal_mode_writes_preauth_before_beacon(monkeypatch):
    """connect() must send pre-auth itself, without waiting for the beacon."""
    client = _client()
    fake_holder: dict[str, FakePeripheral] = {}

    def factory(device):
        fake = FakePeripheral(device)
        fake_holder["fake"] = fake
        return fake

    client._client_factory = factory
    lock = s.SecurityModel.for_registration_mode()
    assert lock is not None  # a fresh key pair exists for the fake lock side

    async def run():
        task = asyncio.create_task(client.connect_device(object()))
        await asyncio.sleep(0.02)
        fake = fake_holder["fake"]
        assert fake.writes == [bytes.fromhex("000011" + PHONE + "31")]
        # Now the lock answers with its normal-mode beacon.
        fake.feed(bytes.fromhex("0000" "11" + LOCK_BD + "3000"))
        await asyncio.sleep(0.02)
        # Only after the beacon does the pubkey go out (PT_01, EKr-encrypted).
        assert len(fake.writes) >= 4
        assert fake.writes[1][:2] == bytes([0x01, 0x01])
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())


# --------------------------------------------------------------------- local address
def test_localaddr_is_stable_and_persisted(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("YALELINK_CONTROLLER_ADDRESS", raising=False)
    monkeypatch.setenv("YALELINK_PHONE_ADDR_FILE", str(tmp_path / "phone_address"))
    monkeypatch.setattr(localaddr, "_from_system_profiler", lambda: None)

    first = localaddr.controller_address()
    assert len(first) == 12 and "000000" not in first
    assert (tmp_path / "phone_address").read_text().strip() == first
    # A second process/call must reuse the same slot key.
    assert localaddr.controller_address() == first


def test_localaddr_env_wins(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("YALELINK_CONTROLLER_ADDRESS", "AA:BB:CC:DD:EE:FF")
    monkeypatch.setenv("YALELINK_PHONE_ADDR_FILE", str(tmp_path / "phone_address"))
    assert localaddr.controller_address() == "AABBCCDDEEFF"


def test_localaddr_regenerates_zero_placeholder(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("YALELINK_CONTROLLER_ADDRESS", raising=False)
    addr_file = tmp_path / "phone_address"
    addr_file.write_text("000000000000\n")
    monkeypatch.setenv("YALELINK_PHONE_ADDR_FILE", str(addr_file))
    monkeypatch.setattr(localaddr, "_from_system_profiler", lambda: None)

    addr = localaddr.controller_address()
    assert "000000" not in addr
    assert addr_file.read_text().strip() == addr


def test_localaddr_format_address():
    assert localaddr.format_address(PHONE) == ":".join(
        PHONE[i : i + 2] for i in range(0, 12, 2)
    )


def test_remember_freezes_the_registered_address(tmp_path: Path, monkeypatch):
    """A flaky system_profiler must not change the slot after registration."""
    monkeypatch.delenv("YALELINK_CONTROLLER_ADDRESS", raising=False)
    monkeypatch.setenv("YALELINK_PHONE_ADDR_FILE", str(tmp_path / "phone_address"))

    registered = conftest.LOCAL_BD
    localaddr.remember(registered)
    # After this point macOS reports nothing at all, like the failing run.
    monkeypatch.setattr(localaddr, "_from_system_profiler", lambda: None)
    assert localaddr.controller_address() == registered


def test_remember_rejects_placeholder(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("YALELINK_PHONE_ADDR_FILE", str(tmp_path / "phone_address"))
    with pytest.raises(p.ProtocolError):
        localaddr.remember("000000000000")


def test_system_profiler_is_only_used_on_macos(tmp_path: Path, monkeypatch):
    """Windows and Linux have no ``system_profiler``: never spawn it there.

    Before the platform guard, every ``controller_address()`` call without a
    persisted address shelled out to a binary that only exists on macOS — a
    missing executable on Windows, a 5 s timeout on Linux.
    """
    monkeypatch.delenv("YALELINK_CONTROLLER_ADDRESS", raising=False)
    monkeypatch.setenv("YALELINK_PHONE_ADDR_FILE", str(tmp_path / "phone_address"))
    monkeypatch.setattr(localaddr.platform, "system", lambda: "Windows")

    def no_spawn(*args, **kwargs):
        pytest.fail("system_profiler must not be spawned off macOS")

    monkeypatch.setattr(localaddr.subprocess, "check_output", no_spawn)
    assert localaddr._from_system_profiler() is None

    # The fallback is the generated, persisted address — never a placeholder.
    addr = localaddr.controller_address()
    assert len(addr) == 12 and "000000" not in addr
    assert (tmp_path / "phone_address").read_text().strip() == addr


def test_protect_describes_what_the_os_really_did(tmp_path: Path):
    """``0600`` exists only on POSIX; elsewhere the tool must not claim it."""
    key = tmp_path / "key"
    key.write_text("EF58FCCE6B9A0000\n")
    note = localaddr.protect(key)
    if os.name == "posix":
        assert note == "mode 0600"
        assert key.stat().st_mode & 0o777 == 0o600
    else:
        assert "0600" not in note
        assert key.read_text() == "EF58FCCE6B9A0000\n"  # untouched: never made read-only


def test_session_keys_are_not_logged_without_opt_in(monkeypatch, caplog):
    """A casual ``-v`` run must not print SKc / our_priv / raw_shared.

    Those values let anyone decrypt the session and, once the lock rekeys SKr,
    impersonate this machine — and `-v` output routinely ends up in issues.
    """
    client = _client()
    client.model = s.SecurityModel.for_registration_mode()

    def dump() -> str:
        client.model.calculate_skc_ekc(b"\x02" * 32)
        with caplog.at_level(logging.DEBUG, logger="yalelink.secure_client"):
            client._log_session_keys(b"\x02" * 32)
        return caplog.text

    monkeypatch.delenv("YALELINK_DIAG_SECRETS", raising=False)
    text = dump()
    assert "DIAG our_priv" not in text
    assert "DIAG SKc" not in text
    assert "DIAG raw_shared" not in text
    # Public values stay available for troubleshooting.
    assert "DIAG lock_pub" in text and "DIAG EKc" in text

    monkeypatch.setenv("YALELINK_DIAG_SECRETS", "1")
    caplog.clear()
    text = dump()
    assert "DIAG our_priv" in text and "DIAG SKc" in text and "DIAG raw_shared" in text


def test_failed_decrypt_does_not_spray_candidate_keys(monkeypatch, caplog):
    """Without the opt-in, the KDF-variant probe must stay silent."""
    client = _client()
    client.model = s.SecurityModel.for_registration_mode()
    frame = s.SecureFrame(s.PT_APPLICATION_EVENT, 1, 1, b"\x00" * 16, 0)

    monkeypatch.delenv("YALELINK_DIAG_SECRETS", raising=False)
    with caplog.at_level(logging.DEBUG, logger="yalelink.secure_client"):
        client._diag_pt05_keys(frame, ValueError("nope"))
    assert "DECRYPTS ALL" not in caplog.text


def test_beacon_address_is_six_bytes():
    """Beacon is 0000 <mode> <bdaddr(6)> <status(2)> — 11 bytes, not 12."""
    client = _client()
    client.model = s.SecurityModel.for_normal_mode(bytes(range(32)))

    async def run():
        client._handle_beacon(bytes.fromhex("0000" "11" + LOCK_BD + "3000"))
        await asyncio.sleep(0)
        return client.lock_bd_address

    assert asyncio.run(run()) == LOCK_BD


def test_registration_preauth_layout():
    """FragementReg8 writes "000012" + addr (no 31 suffix) in registration mode."""
    client = _client()

    async def run():
        fake = FakePeripheral(object())
        client._client = fake
        client._char = object()
        await client._write_preauth(registration=True, phone_bd=PHONE)
        return fake.writes

    assert asyncio.run(run()) == [bytes.fromhex("000012" + PHONE)]


def test_sub_event_ack_is_wrapped_even_with_payload():
    """The `_73` ACK carries "0410" and is STILL wrapped in 0x74.

    FrameModel.makeSmartPhoneEventFrameWithEvent switches on the event, never on
    the data length, so gating the envelope on `if not data` sends a bare frame
    the lock ignores — and the provisioning never completes.
    """
    client = _client()
    client.model = s.SecurityModel(skc=bytes(32), ekc=bytes(16))

    async def run():
        fake = FakePeripheral(object())
        client._client = fake
        client._char = object()
        await client._ack_sub_event(p.EVENT_ENCKEY, bytes([4]) + b"\x10")
        return fake.writes

    writes = asyncio.run(run())
    valid = b"".join(
        s.decrypt_secure_frame(s.SecureFrame.parse(w), bytes(16)) for w in writes
    )
    assert valid[0] == p.EVENT_IREVO, "sub-event ACK must use the 0x74 envelope"
    inner = p.unwrap_irevo_frame(p.parse_frame(valid))
    assert inner.event == p.EVENT_ENCKEY
    assert inner.data == bytes([4]) + b"\x10"


def test_plain_operation_stays_bare():
    """`_34`/`_38` are not sub events, so they must NOT gain a 0x74 envelope."""
    client = _client()
    client.model = s.SecurityModel(skc=bytes(32), ekc=bytes(16))

    async def run():
        fake = FakePeripheral(object())
        client._client = fake
        client._char = object()
        await client._ack_sub_event(p.EVENT_GET_TIME, b"2612021459\x02")
        return fake.writes

    writes = asyncio.run(run())
    valid = b"".join(
        s.decrypt_secure_frame(s.SecureFrame.parse(w), bytes(16)) for w in writes
    )
    assert valid[0] == p.EVENT_GET_TIME, "plain operation must NOT be wrapped in 0x74"
    assert p.parse_frame(valid).data == b"2612021459\x02"


# --------------------------------------------------------------------- link retry
def test_connect_retries_link_failure(monkeypatch):
    """A link that times out is re-scanned and retried, like FragementReg8.

    CoreBluetooth often reports "Connection timed out" on the first attempt
    because the lock sleeps between advertisements; the app re-scans a second
    later and connects again.  `connect()` must do the same instead of giving
    up after one 10 s attempt.
    """
    client = _client()
    attempts = {"n": 0}

    class FlakyFake(FakePeripheral):
        async def connect(self, *a, **kw):
            attempts["n"] += 1
            if attempts["n"] <= 2:
                raise asyncio.TimeoutError()

    client._client_factory = lambda d: FlakyFake(d)
    monkeypatch.setattr(client, "find_device", _async_value(object()))
    monkeypatch.setattr(sc.asyncio, "sleep", _async_value(None, fixture=False))

    async def run():
        # Let the third attempt reach the handshake, then stop it there: this
        # test is about the retry loop, not the handshake.
        async def stop_at_handshake(*a, **kw):
            raise sc.SecureLockError("stop")
        monkeypatch.setattr(client, "_send_frames", stop_at_handshake)
        with pytest.raises(sc.SecureLockError):
            await client.connect(registration=True, attempts=3)
        return attempts["n"]

    assert asyncio.run(run()) == 3
    # A handshake rejection is NOT a link failure: it must not be retried.
    attempts["n"] = 0

    class RejectingFake(FakePeripheral):
        async def connect(self, *a, **kw):
            attempts["n"] += 1

    client._client_factory = lambda d: RejectingFake(d)
    async def run2():
        with pytest.raises(sc.SecureLockError):
            await client.connect(registration=True, attempts=3)
        return attempts["n"]

    # RejectingFake.connect succeeds, so only the handshake stops it -> 1 attempt.
    assert asyncio.run(run2()) == 1


def _async_value(value, fixture=True):
    async def _fn(*a, **kw):
        return value
    return _fn


def test_find_device_matches_address_without_dashes(fake_scanner):
    """`--address <UUID>` must match the CoreBluetooth UUID that has dashes.

    Regression: the address filter used `c.isalnum` (missing parens), which is
    always truthy, so the dashes were never stripped and the comparison could
    never match — `--address` was silently ignored in `find_device`.
    """
    from tests.conftest import FakeAdv, FakeDev, lock_uuid

    lock = FakeDev(LOCK_UUID, "iRe_PK")
    other = FakeDev("AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF0000", "Eve Energy")
    fake_scanner((other, FakeAdv(None)), (lock, FakeAdv(lock_uuid(0x10))))
    client = _client()
    assert asyncio.run(client.find_device()) is lock


def test_find_device_logs_mode_and_rssi_when_found_in_wrong_mode(fake_scanner, caplog):
    """User must be able to see *why* a found lock is rejected (mode) in -v.

    Before this, the only line was an INFO inside `connect()`; with bleak DEBUG
    on, it was scrolled away.  `find_device` now logs bd/mode/rssi itself.
    """
    import logging

    from tests.conftest import FakeAdv, FakeDev, lock_uuid

    lock = FakeDev(LOCK_UUID, "iRe_PK")
    fake_scanner((lock, FakeAdv(lock_uuid(0x10), rssi=-55)))
    client = _client()
    with caplog.at_level(logging.INFO, logger="yalelink"):
        with pytest.raises(sc.SecureLockError, match="mode=10"):
            asyncio.run(client.find_device(timeout=0.05, registration=True))
    assert "mode=10" in caplog.text and "rssi=-55" in caplog.text and "NORMAL" in caplog.text


def test_find_device_reports_scan_count_when_nothing_matches(fake_scanner):
    from tests.conftest import FakeAdv, FakeDev

    a = FakeDev("AAAAAAAA-0000-0000-0000-000000000001", "Eve Energy")
    b = FakeDev("AAAAAAAA-0000-0000-0000-000000000002", None)
    fake_scanner((a, FakeAdv(None)), (b, FakeAdv(None)))
    client = _client()
    with pytest.raises(sc.SecureLockError, match="2 advertisements but none was the lock"):
        asyncio.run(client.find_device(timeout=0.05))
