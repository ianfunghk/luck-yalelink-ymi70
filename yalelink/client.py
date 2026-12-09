"""BLE session client for Yale iRevo / BLEPack locks (CoreBluetooth via bleak).

Session flow (PROTOCOL.md §10):

    connect -> discover -> subscribe FFE1 notify
    lock  -> 70 CONNECTION_EVENT  (first one; phone ACKs via FFE2)
    lock  -> 72 AUTHENTICATION    (phone answers via FFE3 with productInfo)
    lock  -> 70 CONNECTION_EVENT  (periodic keep-alive, ~500 ms)
    phone -> 11 GET_LOCK_STATUS   (FFE3)  ... lock -> 11 B1 ACK (FFE1)
    phone -> 10 LOCK_OPERATION    (FFE3)  ... lock -> 10 B1 ACK (FFE1)
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Callable, Optional

from bleak import BleakClient, BleakScanner
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.device import BLEDevice

from . import protocol as p

log = logging.getLogger("yalelink.client")

FRAME_TIMEOUT = 10.0
CONNECT_TIMEOUT = 20.0

# Factory so tests can patch the client class.
ClientFactory = Callable[..., BleakClient]


class LockError(RuntimeError):
    """The lock reported an error or did not behave as expected."""


class LockBusyError(LockError):
    """Another client is connected / the lock reported all-bad."""


class AuthFailedError(LockError):
    """The lock did not accept the authentication response."""


@dataclass
class LockCharacteristics:
    notify: BleakGATTCharacteristic  # FFE1
    ack: BleakGATTCharacteristic     # FFE2
    event: BleakGATTCharacteristic   # FFE3


def _uuid_candidates(uuid: str) -> set[str]:
    """Return a UUID plus the byte-swapped forms Apple may present it in.

    macOS advertises 128-bit service UUIDs in little-endian inside the Apple
    manufacturer overflow blob, so the lock's ``0000AA00-...-00177A00FFE0``
    can appear as ``FFE07A17-...``.  We compare on the compact hex in both
    orders so the matching works on every backend.
    """
    compact = uuid.replace("-", "").lower()
    return {compact, compact[::-1]}


_NOTIFY_UUIDS = set().union(*(_uuid_candidates(u) for u in p.NOTIFY_CHARACTERISTIC_UUIDS))
_ACK_UUIDS = set().union(*(_uuid_candidates(u) for u in p.ACK_CHARACTERISTIC_UUIDS))
_EVENT_UUIDS = set().union(*(_uuid_candidates(u) for u in p.EVENT_CHARACTERISTIC_UUIDS))
_SERVICE_UUIDS = set().union(
    *(_uuid_candidates(u) for u in (p.SMART_KEY_SERVICE_UUID,))
)


def find_characteristics(services) -> LockCharacteristics:
    notify = ack = event = None  # type: ignore[assignment]
    for service in services:
        # UUID matching is on the compact hex of every characteristic below;
        # the service itself is not filtered, because macOS presents the
        # 128-bit service UUID byte-swapped and the characteristics are a
        # reliable enough signature on their own.
        for ch in service.characteristics:
            cu = ch.uuid.replace("-", "").lower()
            if cu in _NOTIFY_UUIDS or cu.endswith("00177a00ffe1") or cu.endswith("0effa7711000"):
                notify = ch
            elif cu in _ACK_UUIDS or cu.endswith("00177a00ffe2") or cu.endswith("0effa7712000"):
                ack = ch
            elif cu in _EVENT_UUIDS or cu.endswith("00177a00ffe3") or cu.endswith("0effa7713000"):
                event = ch
    if notify is None or ack is None or event is None:
        raise LockError("Could not locate Yale iRevo service characteristics (FFE1/FFE2/FFE3)")
    return LockCharacteristics(notify=notify, ack=ack, event=event)


class YaleLockClient:
    """Short-lived BLE session implementing the iRevo handshake."""

    def __init__(
        self,
        address: str,
        product_info: str,
        *,
        controller_address: Optional[str] = None,
        client_factory: Optional[ClientFactory] = None,
        on_frame: Optional[Callable[[p.Frame, str], None]] = None,
    ) -> None:
        self.address = address
        self.product_info = p.normalize_product_info(product_info)
        self.controller_address = controller_address or "00:00:00:00:00:00"
        self._client_factory = client_factory or (
            lambda device: BleakClient(device, disconnected_callback=self._on_disconnect)
        )
        self._on_frame = on_frame

        self._client: Optional[BleakClient] = None
        self._chars: Optional[LockCharacteristics] = None
        self._counter = 0
        self._connection_acked = False
        self._authenticated = False
        self._ready: Optional[asyncio.Future] = None
        self._response: Optional[asyncio.Future] = None
        self._response_event: Optional[int] = None
        self._disconnected: Optional[asyncio.Future] = None
        self._disconnect_expected = False
        self._last_connection: Optional[p.ConnectionData] = None
        self._lock_state: Optional[bool] = None

    # ------------------------------------------------------------------ props
    @property
    def connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    @property
    def authenticated(self) -> bool:
        return self._authenticated

    @property
    def lock_state(self) -> Optional[bool]:
        return self._lock_state

    @property
    def connection_data(self) -> Optional[p.ConnectionData]:
        return self._last_connection

    # ------------------------------------------------------------ connection
    async def connect(self, timeout: float = CONNECT_TIMEOUT) -> None:
        device = await self.find_device(timeout=timeout)
        await self.connect_device(device, timeout=timeout)

    async def connect_device(self, device: BLEDevice, timeout: float = CONNECT_TIMEOUT) -> None:
        self._disconnect_expected = False
        client = self._client_factory(device)
        # Pass the timeout through to bleak — its CoreBluetooth backend defaults
        # to 10 s internally and would otherwise ignore ours.
        await asyncio.wait_for(client.connect(timeout=timeout), timeout + 5)
        self._client = client
        try:
            self._chars = find_characteristics(client.services)
            self._ready = asyncio.get_running_loop().create_future()
            self._counter = 0
            self._connection_acked = False
            self._authenticated = False
            await client.start_notify(self._chars.notify, self._handle_notify)
        except Exception:
            self._client = None
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass
            raise
        # Wait for the lock to drive the handshake (70 / 72 frames).
        await asyncio.wait_for(asyncio.shield(self._ready), timeout)  # type: ignore[arg-type]

    async def disconnect(self) -> None:
        self._disconnect_expected = True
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
            self._chars = None

    async def find_device(self, timeout: float = 10.0, service_uuid: Optional[str] = None) -> BLEDevice:
        """Scan for the lock by address, falling back to the iRevo service UUID.

        ``address`` may be a MAC (``AA:BB:CC:DD:EE:FF``, Linux/Windows) or a
        CoreBluetooth UUID (macOS) — matching is a case-insensitive compare on
        whatever the scanner reports.
        """
        target = self._norm(self.address) if self.address else None
        seen: dict[str, BLEDevice] = {}

        def _want(d: BLEDevice, adv) -> bool:
            if target and self._norm(d.address) == target:
                return True
            uuids = [u.lower() for u in (adv.service_uuids or [])]
            for u in uuids:
                compact = u.replace("-", "")
                if compact in _SERVICE_UUIDS or "00177a00ffe0" in compact or "0effa7710000" in compact:
                    return True
            return (d.name or "").startswith("iRe")

        devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
        for _addr, (d, adv) in devices.items():
            if _want(d, adv):
                seen[d.address] = d
        if target:
            for k, v in seen.items():
                if self._norm(k) == target:
                    return v
        if seen:
            # Prefer an exact name match, then the strongest RSSI.
            ranked = sorted(seen.values(), key=lambda d: (not (d.name or "").startswith("iRe"), d.name or ""))
            return ranked[0]
        raise LockError(f"No iRevo lock found near {self.controller_address}; is the lock in range and awake?")

    @staticmethod
    def _norm(address: str) -> str:
        """Lower-case with separators removed, for tolerant address matching."""
        return "".join(c for c in address.lower() if c.isalnum)

    # --------------------------------------------------------------- session
    async def _wait_ready(self) -> None:
        if self._ready is None:
            raise LockError("Not connected")
        if self._ready.done():
            return
        await asyncio.wait_for(asyncio.shield(self._ready), FRAME_TIMEOUT)

    async def get_lock_status(self) -> bool:
        """Return True if locked, False if unlocked."""
        frame = await self._send_and_wait(p.EVENT_GET_LOCK_STATUS, p.SOURCE_SMARTPHONE_EVENT, timeout=5.0)
        state = p.lock_state_from_payload(frame.data)
        if state is None:
            raise LockError(f"Unexpected GET_LOCK_STATUS payload: {frame.data.hex().upper()}")
        self._lock_state = state
        return state

    async def unlock(self) -> bool:
        """Unlock the door. Returns True on ACK from the lock."""
        return await self._lock_operation(p.LOCK_COMMAND_UNLOCK)

    async def lock(self) -> bool:
        """Lock the door. Returns True on ACK from the lock."""
        return await self._lock_operation(p.LOCK_COMMAND_LOCK)

    async def _lock_operation(self, command: int) -> bool:
        target_locked = command == p.LOCK_COMMAND_LOCK
        # PROTOCOL.md §10: confirm the current state first; the lock does not
        # ACK a 0x10 command that is a no-op, which we would misread as a
        # timeout.
        try:
            current = await self.get_lock_status()
        except (LockError, asyncio.TimeoutError):
            current = None
        if current is not None and current == target_locked:
            log.info("Lock already %s; skipping 0x10", "locked" if target_locked else "unlocked")
            return True
        await self._send_and_wait(
            p.EVENT_LOCK_OPERATION,
            p.SOURCE_SMARTPHONE_EVENT,
            data=bytes([command]),
            timeout=8.0,
        )
        self._lock_state = target_locked
        return True

    async def _send_and_wait(
        self,
        event: int,
        source: int,
        *,
        data: bytes = b"",
        timeout: float = FRAME_TIMEOUT,
        channel: str = "event",
    ) -> p.Frame:
        if self._client is None or self._chars is None:
            raise LockError("Not connected")
        await self._wait_ready()
        # ``_response`` is a single slot (see the secure client's ``_reply``):
        # refuse a second concurrent request rather than orphaning a future.
        if self._response is not None and not self._response.done():
            raise LockError("another request is already in flight on this session")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._response = fut
        self._response_event = event
        count = self._next_count()
        try:
            await self._write(event, source, count, data, channel=channel)
            return await asyncio.wait_for(asyncio.shield(fut), timeout)
        finally:
            self._response = None
            self._response_event = None

    async def _write(
        self, event: int, source: int, count: int, data: bytes, *, channel: str
    ) -> None:
        assert self._chars is not None and self._client is not None
        payload = p.build_frame(event, source, count, data)
        target = self._chars.ack if channel == "ack" else self._chars.event
        if self._on_frame:
            self._on_frame(p.parse_frame(payload), "->")
        await self._client.write_gatt_char(target, payload, response=True)

    def _next_count(self) -> int:
        self._counter = (self._counter + 1) & 0xFF
        if self._counter == 0xFF:
            self._counter = 0x00
        return self._counter

    # -------------------------------------------------------------- incoming
    def _handle_notify(self, _ch: BleakGATTCharacteristic, data: bytearray) -> None:
        try:
            frame = p.parse_frame(bytes(data))
        except p.ProtocolError as exc:
            log.debug("Ignoring malformed frame %s: %s", bytes(data).hex().upper(), exc)
            return
        if self._on_frame:
            self._on_frame(frame, "<-")
        loop = asyncio.get_running_loop()
        loop.call_soon_threadsafe(self._handle_frame, frame)

    def _handle_frame(self, frame: p.Frame) -> None:
        self._counter = frame.count & 0xFF

        if frame.event == p.EVENT_AUTHENTICATION and frame.source == p.SOURCE_MODULE_EVENT:
            asyncio.ensure_future(self._answer_auth(frame))
            return

        if frame.event == p.EVENT_CONNECTION and frame.source == p.SOURCE_MODULE_EVENT:
            self._handle_connection(frame)
            return

        if frame.source == p.SOURCE_MODULE_EVENT:
            self._mark_ready()

        if frame.event == p.EVENT_ALARM_REPORT:
            log.warning("Lock alarm report: %s", frame.data.hex().upper())
            return

        if frame.source == p.SOURCE_MODULE_ACK:
            if frame.event == p.EVENT_GET_LOCK_STATUS:
                state = p.lock_state_from_payload(frame.data)
                if state is not None:
                    self._lock_state = state
            fut = self._response
            if fut is not None and not fut.done() and (
                self._response_event is None or frame.event == self._response_event
            ):
                fut.set_result(frame)

    def _handle_connection(self, frame: p.Frame) -> None:
        try:
            cd = p.parse_connection_data(frame.data)
        except p.ProtocolError as exc:
            self._fail(LockError(f"Bad 0x70 payload: {exc}"))
            return
        self._last_connection = cd

        if cd.is_all_bad_disconnect_request:
            self._fail(
                LockBusyError(
                    "Lock reports it is already in use by another Bluetooth client "
                    "(all-bad 0x70). Close the Yale Link app / other phones and retry."
                )
            )
            asyncio.ensure_future(self.disconnect())
            return

        if cd.should_disconnect:
            log.info("Lock connection time %d > %d; disconnecting", cd.connection_time, p.SHORT_SESSION_LIMIT)
            asyncio.ensure_future(self.disconnect())
            return

        self._mark_ready()

        if not self._connection_acked:
            self._connection_acked = True
            asyncio.ensure_future(self._ack_connection(frame))

    async def _answer_auth(self, frame: p.Frame) -> None:
        try:
            response = p.encode_auth_counter(frame.data, self.product_info)
            # Auth response is written to FFE3 with the challenge's own count.
            await self._write(
                p.EVENT_AUTHENTICATION, p.SOURCE_SMARTPHONE_ACK, frame.count, response, channel="event"
            )
            self._authenticated = True
            log.info("Answered 0x72 authentication challenge")
        except Exception as exc:  # noqa: BLE001
            self._fail(AuthFailedError(f"0x72 authentication failed: {exc}"))

    async def _ack_connection(self, frame: p.Frame) -> None:
        try:
            payload = p.connection_ack_payload(self.controller_address)
            await self._write(
                p.EVENT_CONNECTION, p.SOURCE_SMARTPHONE_ACK, frame.count, payload, channel="ack"
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("Failed to ACK 0x70: %s", exc)

    def _mark_ready(self) -> None:
        if self._ready is not None and not self._ready.done():
            self._ready.set_result(None)

    def _fail(self, exc: Exception) -> None:
        for fut in (self._ready, self._response):
            if fut is not None and not fut.done():
                fut.set_exception(exc)

    def _on_disconnect(self, _client: BleakClient) -> None:
        if not self._disconnect_expected:
            self._fail(LockError("Bluetooth connection closed by the lock"))
            self._disconnect_expected = True
        fut = self._disconnected
        if fut is not None and not fut.done():
            fut.set_result(None)


async def scan_locks(timeout: float = 8.0) -> list[tuple[BLEDevice, object]]:
    """Return every nearby device that looks like an iRevo lock (old or BLE_Main)."""

    def _pred(d: BLEDevice, adv) -> bool:
        uuids = [u.replace("-", "").lower() for u in (adv.service_uuids or [])]
        for u in uuids:
            if "00177a00ffe0" in u or "0effa7710000" in u:
                return True  # legacy plug-in module (FFE0…)
            if u.startswith("687affe0") or u.endswith("0effa786"):
                return True  # BLE_Main built-in module
            if u.startswith("ffe0") or u.endswith("0eff"):
                # iRevo state-in-UUID advertisement: FFE0 <bd> <mode> …
                from . import secure as s  # noqa: PLC0415

                if s.parse_advertising_uuid(u) is not None:
                    return True
        return (d.name or "").upper().startswith("IRE_")

    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    return [(d, adv) for _a, (d, adv) in devices.items() if _pred(d, adv)]
