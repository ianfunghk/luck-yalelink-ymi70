"""BLE_Main secure client for YMI70-style Yale locks with the built-in module.

Implements the Curve25519/PBKDF2/AES envelope used by the Yale Link app 2.8.0.
See ``BLE_MAIN_PROTOCOL.md``.

Two session flavours:

**Normal mode** (lock advertises mode ``10`` / beacon ``11``) — requires the
long-term ``SKr`` saved at registration::

    P→L 01 pubkey×3   L→P 02 "01"
    P→L 01 pubkey×3   L→P 02 "01"
                       L→P 01 lock-pubkey×3
    P→L 02 "01"       (derive SKc/EKc)
    P→L 03 CRC32(Skc) L→P 03 "01 01"
                       L→P 05 status
    P→L 05 <legacy frame>   L→P 05 <legacy frame>

**Registration mode** (lock advertises mode ``12``, entered by holding the
lock's registration button) — no SKr; pubkey frames are plaintext::

    P→L 06 pubkey×3   L→P 07 "01"
                       L→P 01 lock-pubkey×3   (plaintext in reg mode)
    P→L 07 "01"       (derive SKc/EKc)
                       L→P 05 _72 challenge  → P→L 05 answer (encodeCounterData)
                       L→P 05 _70 connection → P→L 05 _70 ack (our BD addr)
                       L→P 05 _77/_78/_79     → P→L 05 acks
                       L→P 05 _73 provision(keyIndex)  → SKr := SKc  ✔
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Callable, Optional

from bleak import BleakClient, BleakScanner
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.device import BLEDevice
from bleak.exc import BleakError
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import protocol as p
from . import secure as s

log = logging.getLogger("yalelink.secure_client")

# NProtocol
BLE_MAIN_SERVICE_UUID = "687affe0-ec41-482e-87d9-d05230c28f42"
BLE_MAIN_CHAR_UUID = "687affe1-ec41-482e-87d9-d05230c28f42"
PERIPHERAL_NAME = "iRe_PK"

HANDSHAKE_TIMEOUT = 15.0
FRAME_TIMEOUT = 8.0


def secrets_logging_enabled() -> bool:
    """True only when the operator explicitly opted in to key logging.

    ``DIAG our_priv/SKc/raw_shared`` lines are enough to decrypt a session and,
    once the lock has rekeyed ``SKr`` to that session's ``SKc``, to authenticate
    as this machine.  A casual ``-v`` run must never write them, because that
    output routinely ends up in bug reports.
    """
    return os.environ.get("YALELINK_DIAG_SECRETS", "0") == "1"


class SecureLockError(RuntimeError):
    """The lock rejected the handshake or misbehaved."""


class HandshakeRejected(SecureLockError):
    """The lock answered our authentication with a failure code."""


class NotInRegistrationMode(SecureLockError):
    """The lock is not advertising registration mode."""


class _Collector:
    """Accumulates fragmented secure frames until ``num == tot``.

    Stores the decrypted ``valid_data`` of each fragment and joins them in
    packet order once every fragment has arrived (``handleSecureModel``).

    A fragment whose ``total`` disagrees with one already seen for this message
    raises ``SecureError`` (the caller answers NACK 06 FRAME_COUNT_ERROR):
    the lock restarted the message with a different fragment count and the
    partial buffer is no longer part of it.  A *duplicate* fragment number is
    ignored rather than overwriting — the app resends a frame verbatim, so the
    first copy is the right one and replacing it under a stale buffer would
    silently splice two different messages together.
    """

    def __init__(self) -> None:
        self.parts: dict[int, bytes] = {}
        self.total = 0

    def add(self, number: int, total: int, valid: bytes) -> Optional[bytes]:
        if total <= 0:
            raise s.SecureError(f"invalid total packet count {total}")
        if not (1 <= number <= total):
            # Otherwise a stray 3/2 occupies the buffer forever and the message
            # can never reach ``len(parts) == total``.
            raise s.SecureError(f"fragment number {number} outside 1..{total}")
        if self.parts and total != self.total:
            raise s.SecureError(
                f"fragment {number}/{total} disagrees with total {self.total} already seen for this message"
            )
        self.total = total
        if number not in self.parts:
            self.parts[number] = valid
        if len(self.parts) == self.total:
            return b"".join(self.parts[i] for i in sorted(self.parts))
        return None


class YaleSecureClient:
    """Short-lived BLE session for the BLE_Main (secure) dialect."""

    def __init__(
        self,
        address: Optional[str],
        *,
        skr: Optional[bytes] = None,
        controller_address: str = "00:00:00:00:00:00",
        product_info: Optional[str] = None,
        key_index: Optional[int] = None,
        on_frame: Optional[Callable[[str, str], None]] = None,  # (direction, hex)
        client_factory: Optional[Callable[[BLEDevice], BleakClient]] = None,
        proof_override: Optional[str] = None,
        ephemeral_priv: Optional[bytes] = None,
        linger: float = 0.0,
    ) -> None:
        self.address = address
        self.skr = skr
        self.proof_override = proof_override
        self.ephemeral_priv = ephemeral_priv
        # Seconds to stay connected after the handshake completes (registration:
        # the Android app keeps the link open ~10 s after `_73` while it shows
        # its "complete" animation — the lock may need that time to persist the
        # credential slot).
        self.linger = linger
        # ``FragementReg8.keyIndex`` = app-local DB max(key_index)+1 (1 on a fresh
        # install).  Only echoed in the ``_73`` ACK; ``None`` keeps our default
        # (regCount+1) so existing behaviour is unchanged.
        self.key_index = key_index
        # Stored compact (AABB…), because the pre-auth frame and the 0x70 ACK
        # both need it without separators.
        self.controller_address = p.compact_address(controller_address).upper()
        self.product_info = p.normalize_product_info(product_info) if product_info else None
        self._on_frame = on_frame or (lambda _d, _h: None)
        self._client_factory = client_factory or (lambda d: BleakClient(d, disconnected_callback=self._on_disconnect))

        self._client: Optional[BleakClient] = None
        self._char: Optional[BleakGATTCharacteristic] = None
        self.model: s.SecurityModel
        self.lock_public_key: Optional[bytes] = None
        self.lock_bd_address: Optional[str] = None
        self._beacon_seen = False
        self._pubkey_ack_received = False
        self._ecdh_done = False
        self.registration_count: int = 0
        self.provision_data: bytes = b""
        self.advertisement: Optional[s.AdvertisingData] = None
        self.registered_key_index: Optional[int] = None
        self._authenticated = False
        self._counter = 0
        # incoming secure-frame reassembly, keyed by packet type
        self._collectors: dict[int, _Collector] = {}
        self._ready: Optional[asyncio.Future] = None
        self._reply: Optional[asyncio.Future] = None
        self._disconnected: Optional[asyncio.Future] = None
        self._expect_disconnect = False
        # Last lock state implied by a ``_30`` alarm report (the lock announces
        # every unlock/lock cycle itself; see BLE_MAIN_PROTOCOL.md §4).
        self.last_alarm_state: Optional[bool] = None

    # ------------------------------------------------------------------ props
    @property
    def connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    @property
    def authenticated(self) -> bool:
        return self._authenticated

    @property
    def new_skr(self) -> Optional[bytes]:
        """SKr to persist after a successful registration (= session SKc)."""
        return self.model.skc if self._authenticated and self.skr is None else None

    @property
    def reg_count(self) -> int:
        """Number of phone slots the lock reported in ``_70``."""
        return self.registration_count

    @property
    def counter_keys(self) -> bytes:
        """``counter_keys`` blob from ``_73`` (``insertToDB(substring2)``).

        Layout ``00 <7 bytes> 00 00 00``; the trailing six hex are zero on a
        fresh pairing — a non-zero value means this phone was already paired.
        """
        data = self.provision_data
        return data[0:-3] if len(data) >= 4 else b""

    @property
    def already_registered(self) -> bool:
        """``!_73[last 6 hex].equalsIgnoreCase("000000")`` — app shows a warning."""
        return len(self.provision_data) >= 3 and self.provision_data[-3:] != b"\x00\x00\x00"

    # ------------------------------------------------------------ connection
    async def connect(
        self,
        timeout: float = 20.0,
        *,
        registration: bool = False,
        attempts: int = 3,
        search_budget: float = 60.0,
        _now: Optional[Callable[[], float]] = None,
    ) -> None:
        """Scan, connect, handshake — retrying the *link* like the app does.

        The YMI70 advertises intermittently in registration mode and CoreBluetooth
        often reports "Connection timed out" on the first try (the lock drops the
        link while it sleeps between advertisements).  ``FragementReg8`` reacts
        to ``ACTION_GATT_CONNECTION_FAIL`` by disconnecting and re-scanning a
        second later; we do the same, re-scanning each attempt so we pick up a
        fresh ``BLEDevice`` instead of a stale CoreBluetooth peripheral object.

        A handshake that *starts* and is rejected (wrong mode, lock busy, auth
        failure) is not retried — repeating it would not change the answer.

        Not finding the lock at all *is* retried, for up to ``search_budget``
        seconds in total: the app scans continuously for ``REG_TIMEOUT`` (60 s)
        so the user has time to walk to the lock and hold the registration
        button *after* starting the command.
        """
        last: Exception | None = None
        now = _now or asyncio.get_running_loop().time
        deadline = now() + search_budget
        attempt = 0
        while True:
            attempt += 1
            try:
                device = await self.find_device(timeout=timeout, registration=registration)
            except SecureLockError as exc:
                # Not found / wrong mode.  Keep scanning until the budget runs
                # out — the lock may be asleep, or the user is still walking to
                # it to press the registration button.
                if now() >= deadline:
                    raise
                log.info("Lock not found yet (%s); still scanning", exc)
                continue
            try:
                await self.connect_device(device, timeout=timeout, registration=registration)
                return
            except (asyncio.TimeoutError, BleakError) as exc:
                # Link-level failure only: connect_device raises before any frame
                # is exchanged, or the lock hung up mid-handshake.  Both are worth
                # one more scan+connect.
                last = exc
                reason = str(exc) or f"{type(exc).__name__} after {timeout:.0f}s (CoreBluetooth never called back)"
                if attempt < attempts:
                    log.info("Connect attempt %d/%d failed: %s; re-scanning", attempt, attempts, reason)
                    await asyncio.sleep(1.0)
                    continue
                raise
        raise last if last else SecureLockError("connect failed")  # pragma: no cover

    async def connect_device(self, device: BLEDevice, timeout: float = 20.0, *, registration: bool = False) -> None:
        self._expect_disconnect = False
        client = self._client_factory(device)
        # ``timeout`` must be handed to bleak itself: BleakClientCoreBluetooth.connect()
        # otherwise falls back to CentralManagerDelegate.connect(timeout=10.0), so
        # the outer wait_for(20) never gets a chance and every link attempt dies
        # at 10 s with "Connection timed out" — before a single frame is sent.
        await asyncio.wait_for(client.connect(timeout=timeout), timeout + 5)
        self._client = client
        try:
            self._char = self._find_char(client)
            if registration:
                self.model = s.SecurityModel.for_registration_mode()
            else:
                self.model = s.SecurityModel.for_normal_mode(self.skr)  # type: ignore[arg-type]
                if self.ephemeral_priv is not None:
                    self.model.key_pair = X25519PrivateKey.from_private_bytes(self.ephemeral_priv)
                    log.warning("DIAG: forcing ephemeral private key (pinned-pubkey test)")
            self.model.proof_override = self.proof_override
            if not registration and self.skr is None:
                raise SecureLockError("SKr is required for normal mode; run `register` first")
            self._counter = 0
            self._authenticated = False
            self._beacon_seen = False
            self._pubkey_ack_received = False
            self._ecdh_done = False
            self._collectors.clear()
            self._ready = asyncio.get_running_loop().create_future()
            await client.start_notify(self._char, self._handle_notify)
        except Exception:
            self._client = None
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass
            raise
        # Who speaks first depends on the mode.
        #
        # Normal mode: MainKeyListActivity writes the PRE-AUTH frame
        # ``000011<phone_bdaddr>31`` as raw bytes on FFE1 as soon as the char's
        # notification descriptor is written (ACTION_WRITE_DESCRIPTOR).  The lock
        # answers with its beacon ``0000 11 <bdaddr> 3000`` and only then does the
        # ECDH start.  Waiting passively makes the lock hang up without sending
        # anything at all.
        #
        # Registration mode: the Android app (FragementReg8 → ACTION_WRITE_DESCRIPTOR)
        # writes ``000012<phone_bdaddr>`` *first* — confirmed in the HCI capture
        # (handle 8: ``000012`` + phone address precedes the first PT_06) and the
        # lock answers with a mode-12 beacon.  We mirror that.  (The lock also
        # accepts PT_06 straight away; whether the pre-auth is sent or not does
        # not change the normal-mode ``0200`` — tested on hardware.)
        if registration:
            log.info("Presenting phone address %s to the lock (registration)", self.controller_address)
            await self._write_preauth(registration=True, phone_bd=self.controller_address.replace(":", ""))
            await self._send_frames(s.build_secure_frames(self.model.public_key, s.PT_PUBLIC_KEY_REGMODE, None))
        else:
            log.info("Presenting phone address %s to the lock", self.controller_address)
            await self._send_preauth()
        # From here on the link is up: a failure means the *lock* did not accept
        # us (or hung up), which a re-connect will not fix.  Wrap it as a
        # SecureLockError so `connect()` does not treat it as a flaky link.
        try:
            await asyncio.wait_for(asyncio.shield(self._ready), HANDSHAKE_TIMEOUT)  # type: ignore[arg-type]
        except asyncio.TimeoutError:
            if not registration and not self._beacon_seen:
                raise SecureLockError(
                    "The lock never answered our pre-auth frame. It closes the link when the "
                    f"phone address ({self.controller_address}) does not match the one used at "
                    "registration — check `yale_unlock.py phone-address`."
                ) from None
            raise SecureLockError(
                f"The lock connected but the handshake stalled for {HANDSHAKE_TIMEOUT:.0f}s. "
                "It may be busy with another client, or it did not accept our key."
            ) from None
        except BleakError as exc:
            raise SecureLockError(f"Bluetooth error during handshake: {exc}") from exc
        if self.linger > 0:
            log.info("LINGER: staying connected %.0f s after the handshake (listening)", self.linger)
            await asyncio.sleep(self.linger)
            if not self.connected:
                log.warning("LINGER: the lock closed the link before the linger window ended")

    async def _send_preauth(self) -> None:
        """``notifyPreAuthEvent("000011" + sm.getBDAddress() + "31")``.

        Written as raw bytes (not a secure frame), so it must NOT go through
        ``_send_frames`` — that would append a secure-frame header.
        """
        if self._client is None or self._char is None:
            raise SecureLockError("Not connected")
        phone_bd = self.controller_address.replace(":", "")
        if len(phone_bd) != 12 or "000000" in phone_bd:
            # Android regenerates while the value contains 000000 (LauncherActivity);
            # a placeholder would collide with every other client's slot.
            raise SecureLockError(f"Phone BD address is unusable: {self.controller_address!r}")
        await self._write_preauth(registration=False, phone_bd=phone_bd)

    async def _write_preauth(self, *, registration: bool, phone_bd: str) -> None:
        """Normal mode: ``000011<addr>31``.  Registration: ``000012<addr>``.

        Both are raw 9/10-byte writes that the lock answers with its beacon
        (``0000 <mode> <lock bd> 3000``); the address is what the lock keys the
        phone's SKr slot by, so it must be identical at registration and on
        every later normal-mode connection.
        """
        prefix, suffix = ("000012", "") if registration else ("000011", "31")
        wire = bytes.fromhex(f"{prefix}{phone_bd.upper()}{suffix}")
        self._on_frame("->", wire.hex().upper())
        log.debug("Pre-auth: %s", wire.hex().upper())
        assert self._client is not None
        await self._client.write_gatt_char(self._char, wire, response=True)

    async def disconnect(self) -> None:
        self._expect_disconnect = True
        try:
            if self._client is not None:
                try:
                    # ``shield``: when this task is cancelled, the underlying
                    # disconnect still runs to completion on its own, so the
                    # radio link is closed even as the request is abandoned.
                    await asyncio.shield(self._client.disconnect())
                except Exception:  # noqa: BLE001
                    pass
        finally:
            # Also on cancellation: ``CancelledError`` is not an ``Exception``.
            self._client = None
            self._char = None

    @staticmethod
    def _find_char(client: BleakClient) -> BleakGATTCharacteristic:
        want = BLE_MAIN_CHAR_UUID.replace("-", "").lower()
        for svc in client.services:
            for ch in svc.characteristics:
                if ch.uuid.replace("-", "").lower() == want:
                    return ch
        raise SecureLockError(f"Characteristic {BLE_MAIN_CHAR_UUID} not found — is this a BLE_Main lock?")

    async def find_device(self, timeout: float = 10.0, *, registration: bool = False) -> BLEDevice:
        """Scan for the lock and return **as soon as** a suitable advert arrives.

        ``FragementReg8`` runs a continuous scan and the moment it sees an
        ``iRe_PK`` advert with mode ``12`` it calls ``scanLeDevice(false)`` and
        connects — a few milliseconds after the advertisement.  Collecting
        adverts for the whole ``timeout`` and connecting *afterwards* hands
        CoreBluetooth a peripheral object that may be tens of seconds stale; if
        the lock has stopped advertising meanwhile (registration window closed,
        or it dozed off), ``connectPeripheral`` never calls back and bleak times
        out.  So we mirror the app: stop scanning on the first matching frame.
        """
        target = "".join(c for c in self.address.lower() if c.isalnum()) if self.address else None
        loop = asyncio.get_running_loop()
        hit: asyncio.Future = loop.create_future()
        seen_lock: dict[str, object] = {}
        seen_count = {"n": 0}
        # A lock that is in the *right* mode but at another address.  With an
        # address configured it is never connected to (the SKr would not fit,
        # and the rejected handshake counts toward that lock's 3-minute
        # lockout); it is kept only so the timeout error can name it.
        other_locks: dict[str, tuple[s.AdvertisingData, object]] = {}

        def _on_adv(d: BLEDevice, adv) -> None:
            seen_count["n"] += 1
            advt = self._advt_from_adv(adv)
            name_ire = (d.name or "").upper().startswith("IRE_PK")
            addr_match = bool(target) and "".join(c for c in d.address.lower() if c.isalnum()) == target
            if target and not addr_match:
                # Not the configured lock.  Nothing here may resolve ``hit``.
                if advt is not None and (advt.is_normal_mode or advt.is_registration_mode):
                    other_locks.setdefault(d.address, (advt, adv.rssi))
                return
            if not (advt is not None or name_ire):
                return
            if advt is None:
                log.info("Scan saw %s (%s) rssi=%s but no iRevo UUID in its advert", d.name or "?", d.address, adv.rssi)
                seen_lock.setdefault("plain", (d, adv.rssi))
                return
            mode_name = "REGISTRATION" if advt.is_registration_mode else ("NORMAL" if advt.is_normal_mode else "other")
            if mode_name == "other" and advt.mode == s.ADVT_MODE_MASTER_CONFIG:
                mode_name = "MASTER-CONFIG (lock finishing setup; wait, it returns to NORMAL by itself)"
            # The lock advertises several times a second; log only when the
            # mode (or a +-10 dB RSSI band) changes so `-v` stays readable.
            band = (advt.mode, adv.rssi // 10)
            if seen_lock.get("band") != band:
                seen_lock["band"] = band
                log.info("Scan found lock bd=%s mode=%02X rssi=%d (%s)", advt.bd_address, advt.mode, adv.rssi, mode_name)
            seen_lock["decoded"] = (advt, adv.rssi)
            if hit.done():
                return
            if registration and advt.is_registration_mode:
                hit.set_result(d)
            elif not registration and advt.is_normal_mode:
                hit.set_result(d)

        scanner = BleakScanner(_on_adv)
        await scanner.start()
        try:
            # Wait for a mode-matching advert, but only until the scan budget
            # runs out.  A lock seen in the wrong mode is NOT accepted early:
            # the user may still be holding the registration button and the
            # advert flips to 12 within a second or two.
            return await asyncio.wait_for(hit, timeout)
        except asyncio.TimeoutError:
            if other_locks:
                # The configured lock never advertised, but a neighbour's did.
                # Name it: this is what a wrong YALELINK_ADDRESS looks like.
                addr, (advt, rssi) = next(iter(other_locks.items()))
                want = "REGISTRATION mode=12" if registration else "NORMAL mode=10"
                raise SecureLockError(
                    f"No lock with address {self.address} ({want}) was seen, but another iRevo lock is "
                    f"advertising mode={advt.mode:02X} (address={addr} bd={advt.bd_address} rssi={rssi}). "
                    "Check YALELINK_ADDRESS / --address: it must be exactly what `yale_unlock.py scan` "
                    "prints on this machine (a CoreBluetooth UUID on macOS, a MAC address elsewhere)."
                ) from None
            if "decoded" in seen_lock:
                advt, rssi = seen_lock["decoded"]  # type: ignore[misc]
                if registration:
                    raise SecureLockError(
                        f"Lock is advertising mode={advt.mode:02X}, not REGISTRATION mode=12 "
                        f"(bd={advt.bd_address} rssi={rssi}). Hold the registration button "
                        "on the lock until it beeps, then retry."
                    ) from None
                raise SecureLockError(
                    f"Lock is advertising mode={advt.mode:02X}, not NORMAL mode=10 "
                    f"(bd={advt.bd_address} rssi={rssi})."
                ) from None
            if "plain" in seen_lock:
                raise SecureLockError(
                    "An iRe_PK device was seen but its advertisement carried no iRevo service UUID; "
                    "the lock may be mid-transition. Try again in a few seconds."
                ) from None
            raise SecureLockError(
                f"Scan saw {seen_count['n']} advertisements but none was the lock. "
                "Is the lock awake (touch the keypad) and in range?"
            ) from None
        finally:
            await scanner.stop()

    @staticmethod
    def _advt_from_adv(adv) -> Optional[s.AdvertisingData]:
        for u in adv.service_uuids or []:
            a = s.parse_advertising_uuid(u)
            if a is not None:
                return a
        return None

    # ---------------------------------------------------------------- session
    async def _wait_ready(self) -> None:
        if self._ready is None:
            raise SecureLockError("Not connected")
        if self._ready.done():
            await self._ready
            return
        await asyncio.wait_for(asyncio.shield(self._ready), HANDSHAKE_TIMEOUT)

    async def get_lock_status(self) -> bool:
        """True = locked. Sends legacy ``11`` inside PT_05 and waits for the ACK."""
        reply = await self._send_legacy_and_wait(p.EVENT_GET_LOCK_STATUS, p.SOURCE_SMARTPHONE_EVENT, b"")
        state = p.lock_state_from_payload(reply.data)
        if state is None:
            raise SecureLockError(f"Unexpected lock status payload {reply.data.hex().upper()}")
        return state

    async def unlock(self) -> bool:
        """``_10`` with ``00`` (PERMANENT_UNLOCK).  True = the lock ACKed it.

        The ACK means *received*, not *done*: the motor needs ~1–2 s to turn the
        deadbolt, and a ``_11`` sent in between still answers the old state.
        Use :meth:`set_lock_state` to wait for the observed state to change.
        """
        await self._send_legacy_and_wait(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, bytes([p.LOCK_COMMAND_UNLOCK]))
        return True

    async def lock(self) -> bool:
        """``_10`` with ``FF`` (PERMANENT_LOCK).  See :meth:`unlock`."""
        await self._send_legacy_and_wait(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, bytes([p.LOCK_COMMAND_LOCK]))
        return True

    async def set_lock_state(
        self,
        locked: bool,
        *,
        settle: float = 2.5,
        timeout: float = 12.0,
        poll_interval: float = 1.0,
    ) -> bool:
        """Send ``_10`` and wait until ``_11`` reports the requested state.

        The ``_10`` ACK arrives in ~50 ms, long before the motor moves, so
        reporting success straight after it is wrong in both directions: a real
        unlock looks like a failure, and a jammed bolt looks like a success.
        The Android app instead waits for the lock's own ``_30`` alarm report
        (``_1901_RF_UNLOCK`` / ``_1801_RF_LOCK``) or for ``_11`` to change.

        ``settle`` is how long to keep polling before the first status read is
        believed — the lock accepts ``_11`` during the motor cycle and keeps
        answering the pre-cycle state, so an immediate poll is always stale.

        An unlocking lock answers **``12``** (``_12_MOTOR_UNLOCK_DOOR_CLOSE``,
        bolt back but door still shut) for the whole cycle; that already counts
        as unlocked.  Verified on hardware: the door really opened
        and ``_11`` stayed ``12`` for ~8 s before the auto-lock fired.

        The lock also announces the cycle itself with ``_30`` — ``1904``
        (unlock in progress) arrives ~2 s *before* the first ``_11`` answers
        ``12`` — so a matching alarm short-circuits the wait, exactly as the
        Android app relies on it instead of polling.

        Returns True when the lock reported the new state.  False means the
        command was sent (and ACKed) but the bolt never moved — a jam, an
        inner force-lock, or a dead battery — which the caller must surface.
        """
        want = p.LOCK_COMMAND_LOCK if locked else p.LOCK_COMMAND_UNLOCK
        op = "lock" if locked else "unlock"
        # Only count alarms that arrive after this command: the lock sends
        # 1904/1B01 on its own schedule and a stale one proves nothing.
        self.last_alarm_state = None
        await self._send_legacy_and_wait(
            p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, bytes([want])
        )
        await asyncio.sleep(settle)
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            if self.last_alarm_state is locked:
                # 1904 = unlocking, 1B01 = auto-lock fired: the lock told us
                # before _11 caught up.  Still confirm so the reported state is
                # the one the caller will see.
                log.debug("Lock alarm already reported %s; confirming with _11", op)
                try:
                    if await self.get_lock_status() is locked:
                        return True
                except (asyncio.TimeoutError, SecureLockError):
                    return True
            try:
                state = await self.get_lock_status()
            except (asyncio.TimeoutError, SecureLockError) as exc:
                log.debug("Status poll after %s failed: %s", op, exc)
            else:
                if state == locked:
                    return True
                log.debug(
                    "Bolt has not moved yet — _11 still %s, waiting for %s",
                    "FF" if state else "00/12",
                    "FF" if locked else "00/12",
                )
            if asyncio.get_running_loop().time() >= deadline:
                return False
            await asyncio.sleep(poll_interval)

    async def get_saved_phone_addresses(self, timeout: float = FRAME_TIMEOUT) -> list[tuple[str, str]]:
        """``_BC_SUB_MODULE_SAVED_BDADDRESSES`` — ask the lock who it knows.

        Returns ``[(slot_hex, bd_address), …]``.  Empty list means the lock has
        not stored any phone credentials — which is what tells us whether a
        registration actually took (the SKr alone proves nothing).

        ``CredentialsActivity`` reads the answer as ``data[6:]`` and slices
        ``<slot><bdaddr(6)>`` pairs; ``data[:6]`` is a header we do not need.
        """
        reply = await self._send_legacy_and_wait(
            p.EVENT_SAVED_BD_ADDRESSES, p.SOURCE_SMARTPHONE_EVENT, b"", timeout=timeout
        )
        return p.parse_saved_bd_addresses(reply.data)

    async def phone_address_is_known(self, bd_address: str) -> bool:
        """Ask the lock whether it holds a credential slot for ``bd_address``.

        Read-only.  The Yale Link app resolves the slot with ``_BC`` and then
        deletes the credential (``_B4`` delete flow); this implements only the
        lookup half, so it *reports* what the lock knows and never removes
        anything.  Use it to confirm a registration took before trusting an SKr.
        """
        entries = await self.get_saved_phone_addresses()
        wanted = p.compact_address(bd_address).upper()
        return any(addr == wanted for _slot, addr in entries)


    async def _send_legacy_and_wait(self, event: int, source: int, data: bytes, *, timeout: float = FRAME_TIMEOUT) -> p.Frame:
        await self._wait_ready()
        # One request at a time: ``_reply`` is a single slot, so a second
        # concurrent call would overwrite the first caller's future, whose
        # ``finally`` would then detach the second's — both would hang until
        # timeout with the lock's answer lost.  Fail fast instead.
        if self._reply is not None and not self._reply.done():
            raise SecureLockError("another request is already in flight on this session")
        count = self._next_count()
        legacy = p.build_frame(event, source, count, data)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._reply = fut
        try:
            await self._send_frames(s.build_secure_frames(legacy, s.PT_APPLICATION_EVENT, self.model.ekc))
            return await asyncio.wait_for(asyncio.shield(fut), timeout)
        finally:
            self._reply = None

    async def _send_frames(self, frames: list[s.SecureFrame]) -> None:
        if self._client is None or self._char is None:
            raise SecureLockError("Not connected")
        for f in frames:
            wire = f.to_bytes()
            self._on_frame("->", wire.hex().upper())
            try:
                await self._client.write_gatt_char(self._char, wire, response=True)
            except asyncio.CancelledError:
                raise
            except (BleakError, KeyError, RuntimeError) as exc:
                # A GATT write racing the lock's own disconnect surfaces as a
                # bare ``KeyError(handle)`` out of bleak's CoreBluetooth
                # delegate rather than a BleakError.  Translate it so callers
                # (and the -v frame log) see the real cause instead of an
                # unhandled exception during asyncio.run() shutdown.
                raise SecureLockError(f"Bluetooth write failed ({exc!r}) — the lock closed the link") from exc

    def _next_count(self) -> int:
        self._counter = (self._counter + 1) & 0xFF
        return self._counter

    # -------------------------------------------------------------- incoming
    def _handle_notify(self, _ch: BleakGATTCharacteristic, data: bytearray) -> None:
        raw = bytes(data)
        self._on_frame("<-", raw.hex().upper())
        loop = asyncio.get_running_loop()
        loop.call_soon_threadsafe(self._handle_raw, raw)

    def _handle_raw(self, raw: bytes) -> None:
        # Plaintext pre-auth beacon: 00 00 <mode> <bdaddr…> (handleZeroEvent)
        if len(raw) >= 3 and raw[0] == 0x00 and raw[1] == 0x00:
            self._handle_beacon(raw)
            return
        try:
            frame = s.SecureFrame.parse(raw)
        except s.SecureError as exc:
            log.debug("Ignoring non-secure frame %s: %s", raw.hex().upper(), exc)
            return
        try:
            self._handle_secure_frame(frame)
        except s.SecureError as exc:
            if frame.packet_type == s.PT_APPLICATION_EVENT and self.model.skc is not None:
                # Diagnostic: the derived EKc did not decrypt this PT_05.  Before
                # giving up, try the other plausible keys the lock firmware might
                # be using, so the -v log tells us which one it actually is.
                self._diag_pt05_keys(frame, exc)
            log.warning("Secure frame error: %s", exc)
            asyncio.ensure_future(self._send_frames(s.build_secure_frames(bytes([s.NACK_CRC]), s.PT_NACK, None)))

    def _diag_pt05_keys(self, frame: s.SecureFrame, exc: Exception) -> None:
        """Last-resort diagnostic for an undecryptable PT_05.

        The real lock EKc is now derived correctly (see ``secure.derive_ek``),
        so a failure here means the handshake genuinely diverged.  Try the few
        nearby KDF variants so a ``-v`` log still pinpoints the cause.

        Opt-in only: this prints candidate AES keys, so it runs only with
        ``YALELINK_DIAG_SECRETS=1``.
        """
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: PLC0415

        if not secrets_logging_enabled():
            # Without the opt-in, a failed decrypt must not spray candidate
            # keys into a log that the user may paste into an issue.
            return

        LEGACY_EVENTS = {0x74, 0x72, 0x70, 0x77, 0x78, 0x79, 0x71, 0x73, 0x11, 0x10}

        def _valid(block: bytes) -> bool:
            n = block[0]
            return 3 <= n <= 15 and block[1] in LEGACY_EVENTS

        if not hasattr(self, "_diag_blocks"):
            self._diag_blocks: list[bytes] = []
        if frame.cipher not in self._diag_blocks:
            self._diag_blocks.append(frame.cipher)

        skc = self.model.skc
        if skc is None:
            return
        candidates: list[tuple[str, bytes]] = [
            ("EKc (derived)", self.model.ekc or b""),
            ("SKc[0:16]", skc[:16]),
            ("SKc[16:32]", skc[16:]),
        ]
        for ctr in ("0000000000000000", "0000000000000001", ""):
            try:
                candidates.append((f"derive_ek counter={ctr!r}", s.derive_ek(skc, ctr)))
            except s.SecureError:
                pass

        log.warning("DIAG PT_05 decrypt failed with EKc (%s). Testing %d variant(s)…", exc, len(candidates))
        for name, key in candidates:
            if len(key) != 16:
                continue
            try:
                # One fresh ECB decryptor per block. (``zip(strict=True)`` is
                # py3.10+ only and raised TypeError on a 3.9 venv; pairing the
                # decryptor with its block inside the comprehension needs no
                # strictness check at all.)
                plain = []
                for block in self._diag_blocks:
                    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
                    plain.append(d.update(block) + d.finalize())
            except Exception:  # noqa: BLE001
                continue
            if all(_valid(plain_block) for plain_block in plain):
                log.warning("DIAG  *** %s DECRYPTS ALL ***  key=%s", name, key.hex())
                for plain_block in plain:
                    log.warning("DIAG      -> %s", plain_block.hex().upper())

    def _log_session_keys(self, lock_pub: bytes) -> None:
        """Emit the post-ECDH DIAG line.

        Public values (both public keys, EKc, EKr) are DEBUG and safe to share.
        The ephemeral private key, ``SKc`` and the raw X25519 secret are written
        only with ``YALELINK_DIAG_SECRETS=1`` (or ``--diag-secrets``): they are
        enough to decrypt the session and, once the lock has rekeyed ``SKr``,
        to impersonate this machine.
        """
        if not log.isEnabledFor(logging.DEBUG):
            return
        log.debug("DIAG lock_pub=%s", lock_pub.hex())
        log.debug("DIAG our_pub =%s", self.model.public_key.hex())
        log.debug("DIAG EKc=%s", self.model.ekc.hex())
        log.debug("DIAG EKr=%s", (self.model.ekr or b"").hex())
        if not secrets_logging_enabled():
            return
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption  # noqa: PLC0415

        log.warning(
            "DIAG our_priv=%s",
            self.model.key_pair.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
        )
        log.warning("DIAG SKc=%s", self.model.skc.hex())
        log.warning("DIAG raw_shared=%s", (self.model._raw_shared or b"").hex())

    def _handle_beacon(self, raw: bytes) -> None:
        # Layout (handleZeroEvent): 00 00 <mode> <bdaddr(6)> <status(2)>
        # A real beacon is 11 bytes: 0000 11 <bdaddr6> 3000
        mode = raw[2]
        bd = raw[3:9].hex().upper()
        self.lock_bd_address = bd
        self._beacon_seen = True
        log.info("Lock beacon mode=%02X bdaddr=%s", mode, bd)
        if mode == s.MODE_NORMAL:
            # Normal mode: the beacon is the lock's reply to our pre-auth, and
            # only now do we send our pubkey (MainKeyListActivity.handleSecureData:
            # firstEvent → PT_01).  Sending it before the beacon makes the lock
            # ignore us and eventually drop the link.
            if self.model.ekr is None:
                self._fail(SecureLockError("Normal-mode lock but no SKr configured"))
                return
            asyncio.ensure_future(self._send_frames(s.build_secure_frames(self.model.public_key, s.PT_PUBLIC_KEY, self.model.ekr)))
        elif mode == s.MODE_REGISTRATION:
            # Registration mode: the lock expects PT_06 first (sent in connect_device).
            pass
        elif mode == s.MODE_LOCKOUT_3MIN:
            # NProtocol.ZERO_MODE_3MINLOCKOUT_NEW: the lock refused too many
            # handshakes from this phone (a rejected CRC32 proof counts) and
            # will ignore us for three minutes.  Nothing to do but wait.
            self._fail(
                HandshakeRejected(
                    f"Lock is in 3-MINUTE LOCKOUT (beacon mode {mode:02X}) after a rejected authentication. "
                    "Wait 3 minutes without touching it, then retry; repeated attempts extend the lockout."
                )
            )
        else:
            log.warning("Lock in unsupported mode %02X (needs master config / lockout reset)", mode)
            self._fail(HandshakeRejected(f"Lock beacon mode {mode:02X} is not NORMAL (11); it may be finishing setup (15) — retry in 20 s"))

    def _handle_secure_frame(self, frame: s.SecureFrame) -> None:
        pt = frame.packet_type
        reg_mode = self.model.ekr is None

        # Which key decrypts this type?  (FrameModelSecure.parseMessageData)
        #   NACK                       → plaintext
        #   registration mode, 01/02/03/06/07 → plaintext (no EKr exists)
        #   normal mode, 01/02/03      → EKr
        #   everything else (04/05)    → EKc (or EKr during registration before EKc)
        if pt == s.PT_NACK:
            key = None
        elif pt in (s.PT_PUBLIC_KEY, s.PT_PUBLIC_KEY_ACK, s.PT_AUTHENTICATION, s.PT_PUBLIC_KEY_REGMODE, s.PT_PUBLIC_KEY_ACK_REGMODE):
            key = None if reg_mode else self.model.ekr
        else:
            key = self.model.ekc
            if key is None:
                log.debug("Dropping %02X frame: session key not derived yet", pt)
                return
        valid = s.decrypt_secure_frame(frame, key)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("RX %02X %d/%d key=%s valid=%s", pt, frame.current_packet_number, frame.total_packet_count,
                      "none" if key is None else ("EKr" if key == self.model.ekr else "EKc"), valid.hex().upper())

        # NACK frames are single, everything else may be fragmented.
        if pt == s.PT_NACK:
            self._handle_nack(valid)
            return
        coll = self._collectors.setdefault(pt, _Collector())
        try:
            done = coll.add(frame.current_packet_number, frame.total_packet_count, valid)
        except s.SecureError as exc:
            # The lock restarted this message with a different fragment count
            # (or sent a nonsensical one).  Drop the stale buffer and tell it
            # so it resends from the top, exactly as the app's NACK path does.
            self._collectors.pop(pt, None)
            log.warning("Fragmentation error on PT_%02X: %s", pt, exc)
            asyncio.ensure_future(self._send_frames(s.build_secure_frames(bytes([s.NACK_FRAME_COUNT_ERROR]), s.PT_NACK, None)))
            return
        if done is None:
            return
        self._collectors.pop(pt, None)
        asyncio.ensure_future(self._handle_message(pt, done))

    async def _handle_message(self, pt: int, payload: bytes) -> None:
        reg_mode = self.model.ekr is None
        # In registration mode the lock answers our PT_06 with PT_07 ("01") and
        # then sends ITS ephemeral public key ALSO as PT_06 (observed on a real
        # YMI70, fw 48) — not PT_01 as the Java code's switch suggests.  Treat
        # an inbound PT_06 with a 32-byte payload as the lock's public key.
        if pt == s.PT_PUBLIC_KEY or (reg_mode and pt == s.PT_PUBLIC_KEY_REGMODE):
            if not reg_mode and not self._pubkey_ack_received:
                # MainKeyListActivity case 1: "Phone public key ACK not yet
                # received" → drop the frame.  Accepting it would derive SKc
                # from a key the lock has not yet confirmed.
                log.debug("Dropping lock pubkey: our PT_01 has not been ACKed yet")
                return
            if self._ecdh_done:
                # MainKeyListActivity case 1: "Already finished ECDH" → drop.
                log.debug("Dropping lock pubkey: ECDH already done for this session")
                return
            # Lock's ephemeral Curve25519 public key (32 bytes).
            if len(payload) != 32:
                log.error("Lock pubkey has %d bytes, expected 32", len(payload))
                await self._send_frames(s.build_secure_frames(b"\x02", s.PT_PUBLIC_KEY_ACK, self._hs_key()))
                return
            self.lock_public_key = payload
            self.model.calculate_skc_ekc(payload)
            log.info("ECDH complete; EKc derived")
            self._log_session_keys(payload)
            # ACK the lock's key ("01"), then — once publicKeySuccess — prove
            # knowledge with CRC32(Skc) (MainKeyListActivity: "020101" → notifyAuthData).
            if reg_mode:
                await self._send_frames(s.build_secure_frames(b"\x01", s.PT_PUBLIC_KEY_ACK_REGMODE, None))
            else:
                await self._send_frames(s.build_secure_frames(b"\x01", s.PT_PUBLIC_KEY_ACK, self.model.ekr))
                await self._authenticate()
                self._ecdh_done = True
        elif pt == s.PT_PUBLIC_KEY_ACK:
            if payload[:1] == b"\x01":
                # MainKeyListActivity case 2: ``publicKeyAckReceived = true`` and
                # *nothing else*.  The lock sends this both for our PT_01 pubkey
                # and again for our PT_02 ACK of its key; re-sending the pubkey
                # here (as an earlier version did) makes the lock restart ECDH
                # with a fresh ephemeral key, and the CRC32 proof computed from
                # the *second* SKc is then rejected with "0200" — followed by a
                # 3-minute lockout (advert mode 1A).
                if self._ecdh_done:
                    log.debug("Lock ACKed our PT_02; handshake already complete")
                else:
                    log.info("Lock accepted our public key")
                self._pubkey_ack_received = True
            else:
                self._fail(HandshakeRejected("Lock rejected our public key (ACK != 01)"))
        elif pt == s.PT_PUBLIC_KEY_ACK_REGMODE:
            log.info("Lock accepted registration public key")
        elif pt == s.PT_AUTHENTICATION:
            if payload[:1] == b"\x01":
                self._authenticated = True
                log.info("Authenticated (lock replied 01%s)", payload[1:2].hex())
                self._mark_ready()
            else:
                self._fail(HandshakeRejected(f"Lock rejected authentication: {payload.hex().upper()}"))
        elif pt == s.PT_APPLICATION_EVENT:
            await self._handle_legacy(payload)
        elif pt == s.PT_UPDATE_EVENT:
            log.info("Lock update event: %s", payload.hex().upper())

    def _hs_key(self) -> Optional[bytes]:
        return self.model.ekr

    async def _authenticate(self) -> None:
        # `makeUserData(str, PT_03)` treats its argument as a HEX STRING:
        # `validDataLenght = str.length() / 2`, and the wire carries those
        # bytes.  So `"d0102ce3"` goes out as `04 d0 10 2c e3` — NOT as eight
        # ASCII bytes.  Sending the ASCII form makes the lock's parseUserData
        # read `08` and compare 8 unrelated bytes, so it always answers 0200.
        proof_hex = self.model.auth_proof()
        if self.model.proof_override is not None:
            log.warning(
                "DIAG: sending OVERRIDE proof %s (not CRC32(SKc)=%s)",
                proof_hex,
                s.crc32_hex(self.model.skc or b""),
            )
        await self._send_frames(
            s.build_secure_frames(bytes.fromhex(proof_hex), s.PT_AUTHENTICATION, self.model.ekr)
        )

    async def _ack_sub_event(self, event: int, data: bytes = b"") -> None:
        """Reply to a lock event the way ``notifyLevel2Event`` does.

        YMI70 wraps an *empty* ACK for a sub event in a ``_74`` envelope
        (``makeSmartPhoneEventFrameWithEvent`` returns ``_74_IREVO_EVENT`` for
        every sub event when the data is empty).  Plain lock operations
        (``_10`` / ``_11`` / ``_34`` / ``_38``) are answered bare.
        """
        # Which events the app wraps is a fixed list, and it does so regardless
        # of whether the payload is empty: FrameModel.makeSmartPhoneEventFrameWithEvent
        # switches on the *event*, never on the data length.  `_73` in particular
        # carries "0410" and is still wrapped, so wrapping must follow
        # SUB_EVENTS_WRAPPED rather than `if not data`.
        if event in p.SUB_EVENTS_WRAPPED:
            legacy = p.wrap_irevo_frame(event, p.SOURCE_SMARTPHONE_ACK, self._next_count(), data)
        else:
            legacy = p.build_frame(event, p.SOURCE_SMARTPHONE_ACK, self._next_count(), data)
        log.debug("TX %02X legacy=%s", event, legacy.hex().upper())
        await self._send_frames(s.build_secure_frames(legacy, s.PT_APPLICATION_EVENT, self.model.ekc))

    async def _handle_legacy(self, payload: bytes) -> None:
        """Handle a legacy iRevo FrameModel delivered inside PT_05."""
        try:
            frame = p.parse_frame(payload)
        except p.ProtocolError as exc:
            log.warning("Bad legacy frame %s: %s", payload.hex().upper(), exc)
            return
        # ``FrameModel.makeFrameModel``: a _74_IREVO_EVENT frame wraps another
        # event; unwrap it so the inner 0x70/0x72/0x73 flows hit the branches below.
        frame = p.unwrap_irevo_frame(frame)
        ev, src = frame.event, frame.source
        reg_mode = self.model.ekr is None

        # A reply to a command we sent (11 / 10 ACKs).  Resolve with the full
        # legacy Frame so callers can inspect event/source/data.
        fut = self._reply
        if fut is not None and not fut.done() and src == p.SOURCE_MODULE_ACK and ev in (
            p.EVENT_GET_LOCK_STATUS,
            p.EVENT_LOCK_OPERATION,
            p.EVENT_SAVED_BD_ADDRESSES,
        ):
            fut.set_result(frame)
            return

        if src != p.SOURCE_MODULE_EVENT:
            return

        if ev == p.EVENT_AUTHENTICATION:  # 0x72 challenge (registration)
            if self.product_info is None:
                self._fail(SecureLockError("0x72 challenge received but no product_info configured"))
                return
            resp = p.encode_auth_counter(frame.data, self.product_info)
            legacy = p.wrap_irevo_frame(
                p.EVENT_AUTHENTICATION, p.SOURCE_SMARTPHONE_ACK, self._next_count(), resp
            )
            await self._send_frames(s.build_secure_frames(legacy, s.PT_APPLICATION_EVENT, self.model.ekc))
            log.info("Answered 0x72 challenge")

        elif ev == p.EVENT_CONNECTION:  # 0x70
            try:
                cd = p.parse_connection_data(frame.data)
            except p.ProtocolError:
                cd = None  # unknown layout — still ACK so the lock keeps going
            if cd is not None and cd.is_all_bad_disconnect_request:
                self._fail(SecureLockError("Lock is busy with another client (all-bad 0x70)"))
                return
            if cd is not None:
                self.lock_bd_address = cd.bd_address or self.lock_bd_address
                self.registration_count = cd.reg_count or self.registration_count
            log.info(
                "Connection event: bdaddr=%s regCount=%s", cd.bd_address if cd else "?",
                cd.reg_count if cd else "?",
            )
            ack = p.wrap_irevo_frame(
                p.EVENT_CONNECTION,
                p.SOURCE_SMARTPHONE_ACK,
                self._next_count(),
                p.connection_ack_payload(self.controller_address),
            )
            await self._send_frames(s.build_secure_frames(ack, s.PT_APPLICATION_EVENT, self.model.ekc))
            if not reg_mode:
                # Normal mode: the first 0x70 means the secure handshake is done.
                self._mark_ready()

        elif ev == p.EVENT_ENCKEY:  # 0x73 provision — registration complete
            # The lock does NOT report our slot index here.  ``_73`` carries an
            # 11-byte blob: ``00 <counter_keys(7)> 00 00 00``; the trailing six
            # hex are all zero for a fresh pairing and FragementReg8 only uses
            # them to warn "already registered phone".  The key index is the
            # slot the *app* allocated: max(existing indices) + 1, or 1.
            self.provision_data = frame.data
            self.registered_key_index = (
                self.key_index if self.key_index is not None else (self.reg_count + 1 if self.reg_count else 1)
            )
            self._authenticated = True  # registration succeeded: SKr := SKc
            log.info(
                "Provisioned: key index %s (regCount=%s, counter_keys=%s)",
                self.registered_key_index,
                self.reg_count or "?",
                self.counter_keys.hex().upper() or "-",
            )
            # FragementReg8 answers `_73` with String.format("%s10", HexInt(keyIndex).hexVal).
            await self._ack_sub_event(ev, bytes([self.registered_key_index]) + b"\x10")
            self._mark_ready()

        elif ev == p.EVENT_MODULE_UNIQUE_KEY:  # 0x77
            log.debug("Lock module unique key: %s", frame.data.hex().upper())
            await self._ack_sub_event(ev)

        elif ev == p.EVENT_LOCK_PRODUCT_ID:  # 0x78
            log.debug("Lock product id: %s", frame.data.hex().upper())
            await self._ack_sub_event(ev)

        elif ev == p.EVENT_LOCK_PROTOCOL_VERSION:  # 0x79
            log.debug("Lock protocol version: %s", frame.data.hex().upper())
            await self._ack_sub_event(ev, bytes.fromhex(p.PROTOCOL_VERSION_REPORT))

        elif ev == p.EVENT_GET_TIME:  # 0x34 — "yyMMddHHmm" + sub-second mode
            log.info("Lock asked for the time (0x34); answering")
            await self._ack_sub_event(ev, p.build_time_payload())

        elif ev == p.EVENT_GET_TIME_GMT:  # 0x38 — epoch seconds + "09" + "00" + "00"
            log.info("Lock asked for GMT epoch time (0x38); answering")
            await self._ack_sub_event(ev, p.build_gmt_time_payload())

        elif ev == p.EVENT_ALARM_REPORT:
            self._handle_alarm(frame.data)

        else:
            log.debug("Lock event %02X: %s", ev, frame.data.hex().upper())
            if not reg_mode:
                self._mark_ready()

    def _handle_alarm(self, data: bytes) -> None:
        """``_30_ALARM_REPORT`` — the lock's own account of what just happened.

        The payload is an ``AlarmEnums`` code: ``AlarmEnums.getAlarmType`` tries
        the whole hex string first and then falls back to its first two chars.
        ``1901`` (RF unlock) and ``1B01`` (auto-lock) bracket an unlock cycle,
        which is how the Android app follows the door without polling — see
        ``BLE_MAIN_PROTOCOL.md`` §4.
        """
        hexs = data.hex().upper()
        name = p.alarm_name(hexs)
        if name is None:
            log.warning("Lock alarm: %s", hexs)
        else:
            log.info("Lock alarm: %s (%s)", hexs, name)
        state = p.alarm_lock_state(hexs)
        if state is not None:
            self.last_alarm_state = state

    def _handle_nack(self, valid: bytes) -> None:
        if not valid:
            return
        code = valid[0]
        names = {0x01: "CRC", 0x02: "TIMEOUT", 0x03: "MISSING_FRAME", 0x04: "DECRYPT_FAIL", 0x05: "LEN", 0x06: "COUNT"}
        log.warning("Lock NACK %s", names.get(code, f"{code:02X}"))
        if code == s.NACK_DECRYPTION_FAIL and not self._authenticated:
            self._fail(HandshakeRejected("Lock could not decrypt our frames — SKr mismatch (re-register?)"))

    def _mark_ready(self) -> None:
        if self._ready is not None and not self._ready.done():
            self._ready.set_result(None)

    def _fail(self, exc: Exception) -> None:
        for fut in (self._ready, self._reply):
            if fut is not None and not fut.done():
                fut.set_exception(exc)

    def _on_disconnect(self, _c: BleakClient) -> None:
        if not self._expect_disconnect:
            self._fail(SecureLockError("Bluetooth connection closed by the lock"))
            self._expect_disconnect = True
        if self._disconnected is not None and not self._disconnected.done():
            self._disconnected.set_result(None)
