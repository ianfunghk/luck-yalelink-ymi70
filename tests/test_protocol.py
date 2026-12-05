"""Unit tests for yalelink.protocol (no Bluetooth hardware required)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from tests import conftest
from yalelink import protocol as p


# --- Published known-answer from the CVE-2019-17627 write-up ---------------
# request  = FB 2B 30 5B 06 31 2B 5C 11 42 31 73
# response = EA 83 2C 29 71 2D C5 2A 0D 9A 20 0D
# key      = EF 58 FC CE 6B 9A
CVE_REQUEST = bytes.fromhex("FB2B305B06312B5C11423173")
CVE_RESPONSE = bytes.fromhex("EA832C29712DC52A0D9A200D")
CVE_KEY = "EF58FCCE6B9A"


class TestFrame:
    def test_build_frame_matches_protocol_example(self) -> None:
        # PROTOCOL.md §14: "11 A0 02 00 XX" -> query lock status
        frame = p.build_frame(p.EVENT_GET_LOCK_STATUS, p.SOURCE_SMARTPHONE_EVENT, 0x02)
        assert frame[:4] == bytes.fromhex("11A00200")
        assert len(frame) == 5
        assert frame[4] == p.checksum(frame[:4])

    def test_build_frame_with_data(self) -> None:
        # PROTOCOL.md §14: "10 A0 03 01 00 XX" -> unlock
        frame = p.build_frame(
            p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 0x03, b"\x00"
        )
        assert frame[:5] == bytes.fromhex("10A0030100")
        assert frame[5] == 0x10 ^ 0xA0 ^ 0x03 ^ 0x01 ^ 0x00

    def test_parse_roundtrip(self) -> None:
        built = p.build_frame(p.EVENT_CONNECTION, p.SOURCE_MODULE_EVENT, 7, b"\x01\x02\x03")
        parsed = p.parse_frame(built)
        assert parsed.event == p.EVENT_CONNECTION
        assert parsed.source == p.SOURCE_MODULE_EVENT
        assert parsed.count == 7
        assert parsed.data == b"\x01\x02\x03"
        assert parsed.to_bytes() == built

    def test_parse_rejects_bad_checksum(self) -> None:
        frame = bytearray(p.build_frame(p.EVENT_GET_LOCK_STATUS, 0xA0, 1))
        frame[-1] ^= 0x01
        with pytest.raises(p.ProtocolError, match="Checksum"):
            p.parse_frame(bytes(frame))

    def test_parse_rejects_bad_length(self) -> None:
        frame = bytearray(p.build_frame(p.EVENT_GET_LOCK_STATUS, 0xA0, 1))
        frame[3] = 0x05
        with pytest.raises(p.ProtocolError, match="length"):
            p.parse_frame(bytes(frame))

    def test_parse_example_lock_status_ack(self) -> None:
        # "11 B1 02 01 FF XX" -> locked
        ck = 0x11 ^ 0xB1 ^ 0x02 ^ 0x01 ^ 0xFF
        parsed = p.parse_frame(bytes([0x11, 0xB1, 0x02, 0x01, 0xFF, ck]))
        assert parsed.event == p.EVENT_GET_LOCK_STATUS
        assert parsed.source == p.SOURCE_MODULE_ACK
        assert p.lock_state_from_payload(parsed.data) is True


class TestLockState:
    """``_11`` answers with a LockState, not just "locked".  The YMI70 reports
    ``12`` (``_12_MOTOR_UNLOCK_DOOR_CLOSE``) for the whole unlock cycle — bolt
    back, door still shut — before any ``00``.  The app's ``getLockStateType``
    folds "00" and "12" into UNLOCKED."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (b"\xff", True),   # _FF_STATE_PERMANENT_LOCK
            (b"\x21", True),   # _21_MOTOR_LOCK_DOOR_OPEN — deadbolt out
            (b"\x00", False),  # _00_STATE_PERMANENT_UNLOCK
            (b"\x12", False),  # _12_MOTOR_UNLOCK_DOOR_CLOSE — bolt back, door shut
        ],
    )
    def test_state_mapping(self, raw: bytes, expected: bool) -> None:
        assert p.lock_state_from_payload(raw) is expected

    def test_unknown_state_is_not_mistaken_for_locked(self) -> None:
        # 0x99 = _LOCKSTATE_UNDEFINE, 0xAB = not in the enum at all.
        assert p.lock_state_from_payload(b"\x99") is None
        assert p.lock_state_from_payload(b"\xab") is None
        # Wrong length must not be interpreted as a state either.
        assert p.lock_state_from_payload(b"") is None
        assert p.lock_state_from_payload(b"\x00\x00") is None


class TestAlarmReport:
    """The lock announces its own cycles with ``_30``; the app relies on these
    instead of polling ``_11``.  Observed pairs on a YMI70: ``1904`` when an
    unlock starts, ``1B01`` when the auto-lock fires ~8 s later."""

    @pytest.mark.parametrize(
        ("code", "name", "state"),
        [
            ("1901", "RF_UNLOCK", False),
            ("1904", "RF_UNLOCK_IN_PROGRESS", False),
            ("13", "KEYPAD_UNLOCK", False),
            ("1801", "RF_LOCK", True),
            ("1B01", "AUTO_LOCK_LOCKED", True),
            ("12", "KEYPAD_LOCK", True),
            ("21", None, None),  # motor-lock-door-open is a _11 state, not an alarm
        ],
    )
    def test_codes(self, code: str, name: str | None, state: bool | None) -> None:
        assert p.alarm_name(code) == name
        assert p.alarm_lock_state(code) is state

    def test_unknown_alarm_is_reported_not_guessed(self) -> None:
        assert p.alarm_name("ABCD") is None
        assert p.alarm_lock_state("ABCD") is None


class TestAuth:
    def test_encode_matches_cve_known_answer(self) -> None:
        # CVE write-up: response = request + key under the permutation.
        # Indices:  0  1  2  3  4  5  6  7  8  9 10 11
        # key idx:  0  1  2  3  4  2  5  3  2  1  0  5
        assert p.encode_auth_counter(CVE_REQUEST, CVE_KEY) == CVE_RESPONSE

    def test_encode_accepts_16_char_key_with_padding(self) -> None:
        assert p.encode_auth_counter(CVE_REQUEST, CVE_KEY + "0000") == CVE_RESPONSE

    def test_recover_key_from_pair(self) -> None:
        recovered = p.recover_product_info(CVE_REQUEST, CVE_RESPONSE)
        assert recovered == CVE_KEY + "0000"

    def test_recover_roundtrip_random(self) -> None:
        for seed in range(50):
            challenge = bytes((i * 7 + seed * 13) & 0xFF for i in range(12))
            key = bytes(((seed + 1) * (i + 3)) & 0xFF for i in range(6)).hex().upper()
            response = p.encode_auth_counter(challenge, key)
            assert p.recover_product_info(challenge, response).startswith(key)

    def test_recover_with_zero_key_byte(self) -> None:
        # A key byte of 0x00 must not be confused with the "unset" sentinel.
        key = "000102030405"
        challenge = bytes(range(12))
        response = p.encode_auth_counter(challenge, key)
        assert p.recover_product_info(challenge, response) == key + "0000"

    def test_recover_rejects_inconsistent_pair(self) -> None:
        """PERM reuses key indices, so a genuine pair is self-checking.

        Corrupt one response byte whose key index is seen twice and the two
        derivations disagree — the old code silently took the *first* value
        and returned a key that does not reproduce the response.
        """
        challenge = bytes(range(12))
        key = "EF58FCCE6B9A"
        response = bytearray(p.encode_auth_counter(challenge, key))
        # PERM[0] == 0 and PERM[11] == 0: both derive key[0].
        response[11] ^= 0x01
        with pytest.raises(p.ProtocolError, match="Inconsistent pair"):
            p.recover_product_info(challenge, bytes(response))

    def test_rejects_wrong_challenge_length(self) -> None:
        with pytest.raises(p.ProtocolError):
            p.encode_auth_counter(b"\x00" * 11, CVE_KEY)


class TestConnectionData:
    def test_parse_example(self) -> None:
        # PROTOCOL.md §14: 00 00 00 00 02 11 22 33 44 55 66 FF
        cd = p.parse_connection_data(bytes.fromhex("0000000002112233445566FF"))
        assert cd.operation_mode == 0
        assert cd.protocol_type == 0
        assert cd.bridge_provisioned == 0
        assert cd.link_security == 0
        assert cd.connection_time == 2
        assert cd.bd_address == "112233445566"
        assert cd.lock_available is True
        assert not cd.is_registration_mode
        assert not cd.is_all_bad_disconnect_request
        assert not cd.should_disconnect

    def test_all_bad_payload(self) -> None:
        # 12-byte payload (PROTOCOL.md §5 all-bad example):
        #   opMode=00 proto=00 bridge=00 linkSec=FF connTime=FF
        #   bd=000000000000 availability=FF
        cd = p.parse_connection_data(
            bytes.fromhex("00" "00" "00" "FF" "FF" "000000000000" "FF")
        )
        assert cd.is_all_bad_disconnect_request
        assert cd.link_security == 0xFF
        assert cd.connection_time == 0xFF

    def test_registration_mode(self) -> None:
        cd = p.parse_connection_data(bytes.fromhex("FF000000" + "00" * 8))
        assert cd.is_registration_mode

    def test_should_disconnect_after_limit(self) -> None:
        cd = p.parse_connection_data(bytes.fromhex("0000000014" + "00" * 7))
        assert cd.should_disconnect

    def test_ack_payload(self) -> None:        assert p.connection_ack_payload("AA:BB:CC:DD:EE:FF") == bytes.fromhex(
            "00AABBCCDDEEFF"
        )

    def test_registration_mode_10_byte_layout(self) -> None:
        """Registration-mode 0x70 payload, as decrypted from a captured session.

        ``ConnectionDataModel`` layout (Java splits 20 hex chars):
        [bridgeProv][bdAddrSource][bdaddr(6)][regCount][connMode]
        """
        # Synthetic trace (see conftest): bdAddrSource=02, bd=LOCK_BD, regCount=03
        cd = p.parse_connection_data(bytes.fromhex("0002" + conftest.LOCK_BD + "0300"))
        assert cd.bd_address == conftest.LOCK_BD
        assert cd.reg_count == 3
        assert cd.lock_available is None


class TestIrevoWrapper:
    def test_unwrap_real_74_frame(self) -> None:
        """PT_05 stream: 74 wrapper carrying a 0x70 connection event.

        The outer length counts the inner event byte plus its payload — there is
        no separate inner length byte (``FrameModel.makeFrameModel``).
        """
        reg70 = "0002" + conftest.LOCK_BD + "0300"
        outer = p.parse_frame(bytes.fromhex("74B0C80B70" + reg70 + "D7"))
        assert outer.event == p.EVENT_IREVO
        assert outer.length == 0x0B  # 1 inner-event byte + 10 payload bytes
        inner = p.unwrap_irevo_frame(outer)
        assert inner.event == p.EVENT_CONNECTION
        assert inner.source == 0xB0
        assert inner.data.hex().upper() == reg70
        assert p.parse_connection_data(inner.data).bd_address == conftest.LOCK_BD

    def test_wrap_74_round_trip(self) -> None:
        """Our 0x70 ACK must be enclosed in a 0x74 envelope or the lock ignores it."""
        payload = p.connection_ack_payload(conftest.LOCAL_BD)
        wire = p.wrap_irevo_frame(p.EVENT_CONNECTION, p.SOURCE_SMARTPHONE_ACK, 1, payload)
        assert wire.hex().upper() == "74A101087000" + conftest.LOCAL_BD + "18"
        back = p.unwrap_irevo_frame(p.parse_frame(wire))
        assert back.event == p.EVENT_CONNECTION
        assert back.source == p.SOURCE_SMARTPHONE_ACK
        assert back.data == payload

    def test_unwrap_is_noop_for_plain_frames(self) -> None:
        plain = p.parse_frame(
            p.build_frame(p.EVENT_CONNECTION, 0xB0, 1, bytes.fromhex("02" + conftest.LOCK_BD + "0300"))
        )
        assert p.unwrap_irevo_frame(plain).event == p.EVENT_CONNECTION


class TestTimePayloads:
    """``_34`` / ``_38`` answers — the lock asks for the clock before provisioning."""

    def test_time_payload_matches_java_format(self) -> None:
        # FragementReg8 case 7: SimpleDateFormat("yyMMddHHmm") + HexInt(2).hexVal
        assert p.build_time_payload(datetime(2026, 12, 2, 14, 59)) == b"2612021459\x02"

    def test_time_frame_is_bare_not_74_wrapped(self) -> None:
        frame = p.build_frame(p.EVENT_GET_TIME, p.SOURCE_SMARTPHONE_ACK, 1, p.build_time_payload())
        parsed = p.parse_frame(frame)
        assert parsed.event == p.EVENT_GET_TIME  # not EVENT_IREVO
        assert parsed.source == p.SOURCE_SMARTPHONE_ACK
        assert parsed.length == 11

    def test_gmt_payload(self) -> None:
        # FragementReg8 case 8: epoch seconds (min 4 bytes) + "09" "00" "00"
        when = datetime(2026, 12, 2, 14, 59, tzinfo=timezone.utc)
        payload = p.build_gmt_time_payload(when)
        assert payload[-3:] == bytes.fromhex("090000")
        assert int.from_bytes(payload[:-3], "big") == int(when.timestamp())


class TestScanRecord:
    def test_parse_real_advertisement(self) -> None:
        # Apple overflow-encoded manufacturer data from a YMI70 (Company 0x004C).
        # Note: byte order of the service UUID is reversed in the live packet.
        payload = bytes.fromhex("0215ffe0111111111111000000000000000000010001c6")
        rec = p.parse_scan_record({0x004C: payload})
        # The live packet does not contain the documented 16-byte UUID layout,
        # so the parser must refuse it rather than mis-decode the state.
        assert rec is None

    def test_parse_documented_layout(self) -> None:
        uuid_le = bytes.fromhex("e0ff007a170000800010000000980000")
        name = b"iRevoLock"[::-1].ljust(9, b"\x00")[:9]
        bd = bytes.fromhex("665544332211")  # little-endian of 11:22:33:44:55:66
        payload = uuid_le + name + bd + bytes([0xFF, 0x02])
        rec = p.parse_scan_record({0x004C: payload})
        assert rec is not None
        assert rec.is_registration_mode
        assert rec.registration_count == 2


class TestNormalisation:
    def test_normalize_hex(self) -> None:
        assert p.normalize_hex("aa:bb-cc dd") == "AABBCCDD"
        assert p.normalize_hex("aa_bb\tcc\ndd ee") == "AABBCCDDEE"

    def test_normalize_hex_rejects_non_hex_characters(self) -> None:
        """A stray character is an error, not silently deleted.

        The old regex stripped everything non-hex, so a typo could turn one
        value into a different, still even-length one.
        """
        with pytest.raises(p.ProtocolError, match="non-hex character 'G'"):
            p.normalize_hex("EF58FCCE6B9G")
        with pytest.raises(p.ProtocolError, match="non-hex character 'X'"):
            p.normalize_hex("FB2B305B06312B5C1142317X")
        # separators and whitespace are still fine
        assert p.normalize_hex(" EF58:FCCE-6B9A ") == "EF58FCCE6B9A"

    def test_normalize_hex_rejects_odd_length(self) -> None:
        with pytest.raises(p.ProtocolError, match="complete bytes"):
            p.normalize_hex("ABC")

    def test_normalize_hex_accepts_empty(self) -> None:
        # alarm_name("") and friends rely on this not raising.
        assert p.normalize_hex("") == ""

    def test_normalize_address(self) -> None:
        assert p.normalize_address("aabbccddeeff") == "AA:BB:CC:DD:EE:FF"
        assert p.compact_address("AA:BB:CC:DD:EE:FF") == "AABBCCDDEEFF"

    def test_normalize_product_info(self) -> None:
        assert p.normalize_product_info("ef58fcce6b9a") == "EF58FCCE6B9A"
        assert p.normalize_product_info("ef58fcce6b9a0000") == "EF58FCCE6B9A0000"
        with pytest.raises(p.ProtocolError):
            p.normalize_product_info("ef58fc")


class TestSavedBdAddresses:
    """`_BC_SUB_MODULE_SAVED_BDADDRESSES` — ask the lock who it remembers.

    This is the only trustworthy check of whether a registration took: a saved
    SKr proves nothing, because the lock is the one that has to store the key.
    """

    def test_parse_pairs(self) -> None:
        # 3-byte header then <slot><bdaddr(6)> per stored phone.
        payload = (
            bytes.fromhex("010000")
            + bytes.fromhex("01" + conftest.PHONE_BD)
            + bytes.fromhex("02" + conftest.LOCAL_BD)
        )
        assert p.parse_saved_bd_addresses(payload) == [
            ("01", conftest.PHONE_BD),
            ("02", conftest.LOCAL_BD),
        ]

    def test_empty_list(self) -> None:
        assert p.parse_saved_bd_addresses(bytes.fromhex("010000")) == []

    def test_ignores_padded_tail(self) -> None:
        payload = bytes.fromhex("010000") + bytes.fromhex("01" + conftest.PHONE_BD) + b"\x00\x00"
        assert p.parse_saved_bd_addresses(payload) == [("01", conftest.PHONE_BD)]
