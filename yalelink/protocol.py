"""Yale iRevo / BLEPack BLE lock protocol (pure functions, no BLE dependency).

Frame layout (PROTOCOL.md §2):

    +--------+--------+--------+--------+--------------------+----------+
    | Event  | Source | Count  | Length | Data (Length bytes)| Checksum |
    | 1 byte | 1 byte | 1 byte | 1 byte | 0..N byte          | 1 byte   |
    +--------+--------+--------+--------+--------------------+----------+

    Checksum = XOR of every byte in Event|Source|Count|Length|Data.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Optional

# --------------------------------------------------------------------------
# GATT UUIDs (PROTOCOL.md §1).  Both the old (AA00) and new (FFE0) families
# are accepted; the lock advertises one of them.
# --------------------------------------------------------------------------
SMART_KEY_SERVICE_UUID = "00009800-0000-1000-8000-00177a00ffe0"
SMART_KEY_SERVICE_SCAN_UUID = "e0ff007a-1700-0080-0010-000000980000"

NOTIFY_CHARACTERISTIC_UUIDS = (  # FFE1: lock -> phone (notify)
    "0000aa00-0000-1000-8000-00177a00ffe1",
    "0000ffe1-0000-1000-8000-00177a00ffe0",
)
ACK_CHARACTERISTIC_UUIDS = (  # FFE2: phone -> lock (write ACK/NACK)
    "0000aa00-0000-1000-8000-00177a00ffe2",
    "0000ffe2-0000-1000-8000-00177a00ffe0",
)
EVENT_CHARACTERISTIC_UUIDS = (  # FFE3: phone -> lock (write commands)
    "0000aa00-0000-1000-8000-00177a00ffe3",
    "0000ffe3-0000-1000-8000-00177a00ffe0",
)

DEVICE_INFO_SERVICE_UUID = "0000180a-0000-1000-8000-00805f9b34fb"
MODEL_NUMBER_CHARACTERISTIC_UUID = "00002a24-0000-1000-8000-00805f9b34fb"

# --------------------------------------------------------------------------
# Event / Source enums (PROTOCOL.md §3, §4)
# --------------------------------------------------------------------------
EVENT_LOCK_OPERATION = 0x10
EVENT_GET_LOCK_STATUS = 0x11
EVENT_ALARM_REPORT = 0x30
EVENT_GET_TIME = 0x34  # _34_GET_TIME — "yyMMddHHmm" + sub-second mode
EVENT_GET_TIME_GMT = 0x38  # _38_GET_TIME — epoch seconds + "09" + "00" + "00"
EVENT_REGISTER_COMPLETE = 0x61
EVENT_CONNECTION = 0x70
EVENT_AUTHENTICATION = 0x72
EVENT_ENCKEY = 0x73
EVENT_MODULE_UNIQUE_KEY = 0x77
EVENT_LOCK_PRODUCT_ID = 0x78
EVENT_LOCK_PROTOCOL_VERSION = 0x79
# _BC_SUB_MODULE_SAVED_BDADDRESSES — the lock lists the phone addresses it has
# stored credentials for.  CredentialsActivity parses the answer as
# ``data[6:]`` = "<slot><bdaddr(6)>" repeated; this is the only way to ask the
# lock "do you actually know my Mac?".
EVENT_SAVED_BD_ADDRESSES = 0xBC
# _B4_SUB_CHANGE_TO_REG_MODE — asks the lock to enter registration mode without
# physically holding its button (only honoured while already authenticated).
EVENT_CHANGE_TO_REG_MODE = 0xB4
# ``Events._74_IREVO_EVENT`` wraps another event: [74][src][count][len][ev][len][data][key]
EVENT_IREVO = 0x74

SOURCE_SMARTPHONE_EVENT = 0xA0
SOURCE_SMARTPHONE_ACK = 0xA1
SOURCE_MODULE_EVENT = 0xB0
SOURCE_MODULE_ACK = 0xB1

MASTER_TYPE_PHONE = 0x00
MASTER_TYPE_BRIDGE = 0x01

LOCK_STATE_UNLOCKED = 0x00
LOCK_STATE_LOCKED = 0xFF
# ``_12_MOTOR_UNLOCK_DOOR_CLOSE`` — the motor has pulled the bolt back but the
# door is still shut.  Seen on a YMI70 while an unlock is in progress: ``_11``
# answers 0x12 for the whole cycle (~8 s here) and turns into 0x00 only once the
# door is opened.  It is an UNLOCKED state, not a failure — ``LockState.
# getLockStateType`` in the app folds both "00" and ZERO_MODE_REG_NEW ("12")
# into ``_00_STATE_PERMANENT_UNLOCK``.
LOCK_STATE_MOTOR_UNLOCK_DOOR_CLOSE = 0x12
# ``_21_MOTOR_LOCK_DOOR_OPEN`` — deadbolt out, door still standing open.
LOCK_STATE_MOTOR_LOCK_DOOR_OPEN = 0x21
LOCK_COMMAND_UNLOCK = 0x00
LOCK_COMMAND_LOCK = 0xFF

# ``FragementReg8`` answers _79_SUB_LOCK_PROTOCOL_VERSION with the app version
# padded to 28 hex chars; any valid value satisfies the lock.
PROTOCOL_VERSION_REPORT = "0000000000000000000000000000"

# Connection time after which the phone should disconnect (PROTOCOL.md §5).
SHORT_SESSION_LIMIT = 19

_HEX_RE = re.compile(r"^[0-9A-F]+$")


class ProtocolError(ValueError):
    """Raised when a frame or protocol field is invalid."""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
# Separators that may appear in a pasted address / key and are dropped.
# Anything else that is not a hex digit is an error: silently deleting a
# stray character can turn a typo into a *different* valid-length value.
_HEX_SEPARATORS_RE = re.compile(r"[\s:\-_]")


def normalize_hex(value: str) -> str:
    """Uppercase hex string with separators (``: - _`` and whitespace) removed.

    Raises :class:`ProtocolError` if any other non-hex character is present.
    The old behaviour stripped every non-hex character, so a single typo in a
    ``--challenge`` argument could silently yield a different, still
    even-length value instead of failing.
    """
    cleaned = _HEX_SEPARATORS_RE.sub("", value).upper()
    if cleaned and _HEX_RE.match(cleaned) is None:
        bad = next(c for c in cleaned if c not in "0123456789ABCDEF")
        raise ProtocolError(f"Hex value contains non-hex character {bad!r}")
    if len(cleaned) % 2 != 0:
        raise ProtocolError("Hex value must contain complete bytes")
    return cleaned


def normalize_address(value: str) -> str:
    """Normalise a Bluetooth MAC to ``AA:BB:CC:DD:EE:FF``."""
    compact = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
    if len(compact) != 12:
        raise ProtocolError("Bluetooth address must be 12 hexadecimal characters")
    return ":".join(compact[i : i + 2] for i in range(0, 12, 2))


def compact_address(value: str) -> str:
    """Normalise a Bluetooth MAC to ``AABBCCDDEEFF``."""
    return normalize_address(value).replace(":", "")


def normalize_product_info(value: str) -> str:
    """Normalise the productInfo key.

    The lock sends 6 bytes (12 hex chars) of key material in event 0x73, but
    some firmware variants append 2 padding bytes (16 hex chars).  Only the
    first 6 bytes are used by the 0x72 challenge response.
    """
    normalized = normalize_hex(value)
    if len(normalized) not in (12, 16):
        raise ProtocolError("Product info must be either 12 or 16 hexadecimal characters")
    return normalized


def checksum(data: bytes) -> int:
    """XOR every byte together."""
    ck = 0
    for b in data:
        ck ^= b
    return ck & 0xFF


# --------------------------------------------------------------------------
# Frame
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Frame:
    event: int
    source: int
    count: int
    data: bytes
    checksum_byte: int

    @property
    def length(self) -> int:
        return len(self.data)

    def to_bytes(self) -> bytes:
        body = bytes([self.event, self.source, self.count & 0xFF, self.length]) + self.data
        return body + bytes([self.checksum_byte])

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.to_bytes().hex().upper()


def build_frame(event: int, source: int, count: int, data: bytes = b"") -> bytes:
    """Build a frame and append its XOR checksum."""
    if not (0 <= event <= 0xFF and 0 <= source <= 0xFF):
        raise ProtocolError("Event and source must be 1 byte")
    if len(data) > 0xFF:
        raise ProtocolError("Data must be at most 255 bytes")
    body = bytes([event, source, count & 0xFF, len(data)]) + data
    return body + bytes([checksum(body)])


def parse_frame(payload: bytes | bytearray) -> Frame:
    """Parse and checksum-validate a frame received from the lock."""
    raw = bytes(payload)
    if len(raw) < 5:
        raise ProtocolError("Frame is shorter than the minimum 5 bytes")
    event, source, count, length = raw[0], raw[1], raw[2], raw[3]
    if len(raw) != 4 + length + 1:
        raise ProtocolError("Frame length does not match payload length")
    data = raw[4 : 4 + length]
    ck = raw[-1]
    calculated = checksum(raw[:-1])
    if calculated != ck:
        raise ProtocolError(
            f"Checksum mismatch: expected {ck:02X}, calculated {calculated:02X}"
        )
    return Frame(event=event, source=source, count=count, data=data, checksum_byte=ck)


# --------------------------------------------------------------------------
# Authentication (PROTOCOL.md §8)
# --------------------------------------------------------------------------
# Permutation table: challenge byte i is answered with (c[i] + key[PERM[i]]).
_AUTH_PERMUTATION = (0, 1, 2, 3, 4, 2, 5, 3, 2, 1, 0, 5)


def encode_auth_counter(challenge: bytes, product_info: str) -> bytes:
    """Compute the 12-byte 0x72 challenge response from the 6-byte product key."""
    if len(challenge) != 12:
        raise ProtocolError("Authentication challenge must be exactly 12 bytes")
    key = bytes.fromhex(normalize_product_info(product_info))
    if len(key) < 6:
        raise ProtocolError("Product key must be at least 6 bytes")
    return bytes(
        ((challenge[i] + key[_AUTH_PERMUTATION[i]]) & 0xFF) for i in range(12)
    )


def recover_product_info(challenge: bytes, response: bytes) -> str:
    """Invert :func:`encode_auth_counter` to recover the 6-byte key.

    This is the owner key-recovery tool: given one challenge/response pair
    observed between the phone and the lock you own, it returns the key.

    Every challenge index contributes ``response[i] - challenge[i] = key[PERM[i]]``.
    Because ``PERM`` reuses key indices (0, 1, 2, 3 and 5 each appear more than
    once), the pair is also *self-checking*: a value seen twice must agree both
    times, otherwise the pair was not produced by this scheme (truncated capture,
    wrong frame) and we refuse rather than return a plausible-looking key.
    """
    if len(challenge) != 12 or len(response) != 12:
        raise ProtocolError("Challenge and response must both be exactly 12 bytes")
    key = bytearray(6)
    seen = [False] * 6
    for i, k in enumerate(_AUTH_PERMUTATION):
        derived = (response[i] - challenge[i]) & 0xFF
        if seen[k]:
            if key[k] != derived:
                raise ProtocolError(
                    f"Inconsistent pair: key byte {k} is both {key[k]:02X} and {derived:02X}"
                )
            continue
        seen[k] = True
        key[k] = derived
    return bytes(key).hex().upper() + "0000"


# --------------------------------------------------------------------------
# Connection event payload (PROTOCOL.md §5)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ConnectionData:
    operation_mode: int
    protocol_type: int
    bridge_provisioned: int
    link_security: int
    connection_time: int
    bd_address: str
    lock_available: Optional[bool]
    reg_count: int = 0

    @property
    def is_registration_mode(self) -> bool:
        return self.operation_mode != 0

    @property
    def is_all_bad_disconnect_request(self) -> bool:
        return (
            self.operation_mode == 0
            and self.protocol_type == 0
            and self.bridge_provisioned == 0
            and self.link_security == 0xFF
            and self.connection_time == 0xFF
        )

    @property
    def should_disconnect(self) -> bool:
        return self.connection_time > SHORT_SESSION_LIMIT


# ``FrameModel.makeSmartPhoneEventFrameWithEvent`` wraps every *sub* event in a
# ``_74_IREVO_EVENT`` envelope; plain lock operations (0x10 / 0x11) are sent bare.
SUB_EVENTS_WRAPPED = frozenset(
    {
        0x70, 0x71, 0x72, 0x73, 0x76, 0x77, 0x78, 0x79,
        0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9,
        0xBA, 0xBB, 0xBC, 0xBD, 0xBE,
        0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA,
        0xAD, 0xAE, 0xAF, 0xC1, 0xC2, 0xC3,
    }
)


def unwrap_irevo_frame(frame: Frame) -> Frame:
    """``FrameModel.makeFrameModel`` — unwrap a ``_74_IREVO_EVENT`` frame.

    Layout: ``[74][src][count][len][innerEvent][innerData…][key]`` — there is
    **no inner length byte**; the outer ``len`` already covers the inner event
    byte plus its payload (the vendor implementation sets ``length = length - 1``
    and takes ``substring(10)``).  Returns the frame unchanged when it is not a
    0x74 wrapper.
    """
    if frame.event != EVENT_IREVO or len(frame.data) < 1:
        return frame
    inner_event = frame.data[0]
    inner_data = frame.data[1:]
    return Frame(
        event=inner_event,
        source=frame.source,
        count=frame.count,
        data=inner_data,
        checksum_byte=checksum(bytes([inner_event, frame.source, frame.count, len(inner_data)]) + inner_data),
    )


def wrap_irevo_frame(event: int, source: int, count: int, data: bytes = b"") -> bytes:
    """``makeSmartPhoneEventFrameWithEvent`` — wrap a sub event for the wire.

    YMI70 ignores a bare ``_70`` / ``_72`` reply; the phone must echo the
    ``_74`` envelope: ``[74][src][count][1+len(data)][event][data][XOR]``.
    """
    inner = bytes([event]) + data
    return build_frame(EVENT_IREVO, source, count, inner)


def parse_connection_data(data: bytes) -> ConnectionData:
    """Parse a ``_70_SUB_CONNECTION_EVENT`` payload.

    Two layouts exist in the firmware:

    * normal mode — 12 bytes:
      [opMode][protoType][bridgeProv][linkSec][connTime][bdaddr(6)][state]
    * registration mode — 10 bytes (``ConnectionDataModel``):
      [bridgeProv][bdAddrSource][bdaddr(6)][regCount][connMode]

    The registration layout is recognised by its length; ``bd_address`` and
    ``reg_count`` are the fields the registration flow needs.
    """
    if len(data) == 10:
        return ConnectionData(
            operation_mode=0,
            protocol_type=0,
            bridge_provisioned=data[0],
            link_security=0,
            connection_time=0,
            bd_address=data[2:8].hex().upper(),
            lock_available=None,
            reg_count=data[8],
        )
    if len(data) != 12:
        raise ProtocolError("Connection event payload must be 10 or 12 bytes")
    lock_available: Optional[bool]
    if data[11] == LOCK_STATE_UNLOCKED:
        lock_available = False
    elif data[11] == LOCK_STATE_LOCKED:
        lock_available = True
    else:
        lock_available = None
    return ConnectionData(
        operation_mode=data[0],
        protocol_type=data[1],
        bridge_provisioned=data[2],
        link_security=data[3],
        connection_time=data[4],
        bd_address=data[5:11].hex().upper(),
        lock_available=lock_available,
    )


def connection_ack_payload(controller_address: str) -> bytes:
    """Build the 0x70 ACK payload: MasterType(PHONE) + phone BD address."""
    return bytes([MASTER_TYPE_PHONE]) + bytes.fromhex(compact_address(controller_address))


def parse_saved_bd_addresses(data: bytes) -> list[tuple[str, str]]:
    """Parse the ``_BC_SUB_MODULE_SAVED_BDADDRESSES`` answer.

    ``CredentialsActivity`` does ``data.substring(6)`` and the header is a
    3-byte prefix, so the body is ``<slot><bdaddr(6)>`` repeated — 7 bytes per
    stored phone.  Malformed tails are skipped rather than raising, because a
    firmware revision may pad the list.

    Returns ``[(slot_hex, AABBCCDDEEFF), …]``.
    """
    body = data[3:]
    entries: list[tuple[str, str]] = []
    for off in range(0, len(body) - 6, 7):
        chunk = body[off : off + 7]
        if len(chunk) < 7:
            break
        entries.append((chunk[:1].hex().upper(), chunk[1:].hex().upper()))
    return entries


def build_time_payload(when: Optional[datetime] = None) -> bytes:
    """``_34_GET_TIME`` answer — ASCII "yyMMddHHmm" plus the sub-second mode byte.

    ``FragementReg8`` case 7:
    ``new SimpleDateFormat("yyMMddHHmm").format(new Date()) + HexInt(2).hexVal``
    i.e. ten ASCII digits and the byte ``02`` (2 = include seconds).
    """
    stamp = (when or datetime.now()).strftime("%y%m%d%H%M")
    return stamp.encode("ascii") + b"\x02"


def build_gmt_time_payload(when: Optional[datetime] = None) -> bytes:
    """``_38_GET_TIME`` answer — epoch seconds (min 4 bytes) + ``09 00 00``.

    ``FragementReg8`` case 8 formats ``millis/1000`` with ``Integer.toHexString``
    (no zero padding) then appends "09", "00", "00".
    """
    epoch = int((when or datetime.now(timezone.utc)).timestamp())
    return epoch.to_bytes(max(4, (epoch.bit_length() + 7) // 8), "big") + bytes.fromhex("090000")


# --------------------------------------------------------------------------
# Advertisement parsing (PROTOCOL.md §1)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ScanRecord:
    """Parsed iRevo scan record (manufacturer data)."""

    bd_address: str
    operation_mode: int
    registration_count: int

    @property
    def is_registration_mode(self) -> bool:
        return self.operation_mode != 0


def parse_scan_record(manufacturer_data: dict[int, bytes]) -> Optional[ScanRecord]:
    """Parse the lock's advertisement payload from bleak's manufacturer_data.

    Layout (byte offsets into the manufacturer payload, after the Apple
    overflow prefix on macOS):
        [0:16]  service UUID (128-bit)
        [16:25] local name (9 bytes, ASCII)
        [25:31] bd addr (6 bytes)
        [31]    operationMode (00 NORMAL / FF REGISTRATION)
        [32]    regCount
    """
    for _company, payload in manufacturer_data.items():
        # Apple (0x004C) wraps 128-bit service UUIDs in an overflow area.  The
        # iRevo payload is appended after a 7-byte "continued" header when the
        # local name is too long to fit.  Search for the service UUID
        # signature instead of assuming a fixed offset.
        idx = payload.find(bytes.fromhex("e0ff007a1700008000100000"))
        if idx < 0:
            continue
        base = idx
        end = base + 33
        if len(payload) < end:
            continue
        op_mode = payload[base + 31]
        reg_count = payload[base + 32]
        bd_addr = payload[base + 25 : base + 31][::-1].hex().upper()
        return ScanRecord(
            bd_address=bd_addr,
            operation_mode=op_mode,
            registration_count=reg_count,
        )
    return None


def lock_state_from_payload(data: bytes) -> Optional[bool]:
    """Return True=locked / False=unlocked / None=unknown for a 0x11 ACK.

    ``12`` is accepted as UNLOCKED.  It is ``_12_MOTOR_UNLOCK_DOOR_CLOSE`` — the
    bolt is back but the door is still closed — which the firmware reports for
    the whole motor cycle (~8 s on the YMI70 tested) and only replaces with
    ``00`` once the door is opened.  Treating it as "unexpected" made a
    successful unlock look like a failure and left the caller polling until the
    auto-lock fired and put the state back to ``FF``.
    """
    if len(data) != 1:
        return None
    if data[0] in (LOCK_STATE_LOCKED, LOCK_STATE_MOTOR_LOCK_DOOR_OPEN):
        return True
    if data[0] in (LOCK_STATE_UNLOCKED, LOCK_STATE_MOTOR_UNLOCK_DOOR_CLOSE):
        return False
    return None


# ``_30_ALARM_REPORT`` codes.  Keys are the full hex string first (that is what
# ``AlarmEnums.getAlarmType`` looks up), then the two-char group prefix.
ALARM_NAMES: dict[str, str] = {
    "1901": "RF_UNLOCK",
    "1904": "RF_UNLOCK_IN_PROGRESS",
    "1801": "RF_LOCK",
    "1B01": "AUTO_LOCK_LOCKED",
    "12": "KEYPAD_LOCK",
    "13": "KEYPAD_UNLOCK",
    "1501": "MANUAL_LOCK_CYLINDER_INTHUMBTURN_HANDLE",
    "1502": "MANUAL_LOCK_TOUCH_FUNCTION",
    "1503": "MANUAL_LOCK_INSIDE_BUTTON",
    "1601": "MANUAL_UNLOCK_CYLINDER_INTHUMBTURN_HANDLE",
    "1602": "MANUAL_UNLOCK_INSIDE_BUTTON",
    "9A00": "PERMANENT_UNLOCK",
    "9AFF": "PERMANENT_LOCK",
    "9C01": "LOCK_FAIL_INNER_FORCE_LOCK",
    "9C02": "UNLOCK_FAIL_INNER_FORCE_LOCK",
    "0900": "ALARM_DEADBOLD_JAM_LOCKING",
    "0901": "ALARM_DEADBOLD_JAM_UNLOCKING",
    "A701": "ALARM_LOW_BATTERY",
}

# Codes after which the door is standing open / the bolt is back.  ``1B01``
# (auto-lock) ends an unlock cycle but means the bolt came *out* again, so it
# belongs to the locked group.
_ALARM_UNLOCKED = {"1901", "1904", "13", "1601", "1602", "9A00"}
_ALARM_LOCKED = {"1801", "1B01", "12", "1501", "1502", "1503", "9AFF"}


def alarm_name(hexstr: str) -> Optional[str]:
    """Name an ``_30_ALARM_REPORT`` payload, or None when it is unknown.

    ``AlarmEnums.getAlarmType`` tries the whole string and then falls back to
    the first two chars (the alarm group), so ``1904`` is matched as a code of
    its own and ``1B01`` likewise.
    """
    code = normalize_hex(hexstr).upper()
    if code in ALARM_NAMES:
        return ALARM_NAMES[code]
    return ALARM_NAMES.get(code[:2])


def alarm_lock_state(hexstr: str) -> Optional[bool]:
    """True=locked / False=unlocked / None=cannot tell, from an alarm code."""
    code = normalize_hex(hexstr).upper()
    if code in _ALARM_UNLOCKED or code[:2] in _ALARM_UNLOCKED:
        return False
    if code in _ALARM_LOCKED or code[:2] in _ALARM_LOCKED:
        return True
    return None
