"""Build a synthetic btsnoop_hci.log containing an iRevo auth exchange, then
verify tools/parse_hci_log.py recovers the key. Uses the CVE-2019-17627 pair."""

from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from yalelink import protocol as p  # noqa: E402

CHALLENGE = bytes.fromhex("FB2B305B06312B5C11423173")
RESPONSE = bytes.fromhex("EA832C29712DC52A0D9A200D")
KEY = "EF58FCCE6B9A0000"


def hci_acl(handle: int, l2cap_payload: bytes, pb: int = 0x02) -> bytes:
    # HCI ACL packet: type(1) handle+flags(2) data_total_length(2)
    flags = (pb & 0x03) << 12
    return bytes([0x02]) + struct.pack("<HH", handle | flags, len(l2cap_payload)) + l2cap_payload


def l2cap_att(att: bytes) -> bytes:
    return struct.pack("<HH", len(att), 0x0004) + att


def att_notify(gatt_handle: int, value: bytes) -> bytes:
    return bytes([0x1B]) + struct.pack("<H", gatt_handle) + value


def att_write_cmd(gatt_handle: int, value: bytes) -> bytes:
    return bytes([0x4B]) + struct.pack("<H", gatt_handle) + value


def att_write_req(gatt_handle: int, value: bytes) -> bytes:
    return bytes([0x52]) + struct.pack("<H", gatt_handle) + value


def btsnoop(records: list[bytes]) -> bytes:
    out = b"btsnoop\x00" + struct.pack(">II", 1, 1002)
    for i, pkt in enumerate(records):
        ts = 1_000_000 + i * 500_000
        out += struct.pack(">IIIIQ", len(pkt), len(pkt), 0, 0, ts)
        out += pkt
    return out


def main() -> int:
    # Lock -> phone: 70 CONNECTION_EVENT (count 1)
    conn = p.build_frame(p.EVENT_CONNECTION, p.SOURCE_MODULE_EVENT, 0x01, bytes.fromhex("0000000002112233445566FF"))
    # Lock -> phone: 72 challenge (count 2)
    chal = p.build_frame(p.EVENT_AUTHENTICATION, p.SOURCE_MODULE_EVENT, 0x02, CHALLENGE)
    # Phone -> lock: 72 response (count 2, same as challenge)
    resp = p.build_frame(p.EVENT_AUTHENTICATION, p.SOURCE_SMARTPHONE_ACK, 0x02, RESPONSE)
    # Phone -> lock: 11 GET_LOCK_STATUS (count 3)
    status_req = p.build_frame(p.EVENT_GET_LOCK_STATUS, p.SOURCE_SMARTPHONE_EVENT, 0x03)
    # Lock -> phone: 11 ACK locked (count 3)
    status_ack = p.build_frame(p.EVENT_GET_LOCK_STATUS, p.SOURCE_MODULE_ACK, 0x03, b"\xFF")
    # Phone -> lock: 10 unlock (count 4)
    unlock = p.build_frame(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 0x04, b"\x00")
    # Lock -> phone: 10 ACK (count 4)
    unlock_ack = p.build_frame(p.EVENT_LOCK_OPERATION, p.SOURCE_MODULE_ACK, 0x04, b"\x00")

    FFE1, FFE2, FFE3 = 0x0026, 0x0028, 0x002A
    records = [
        hci_acl(0x0009, l2cap_att(att_notify(FFE1, conn))),
        hci_acl(0x0009, l2cap_att(att_notify(FFE1, chal))),
        hci_acl(0x0009, l2cap_att(att_write_cmd(FFE3, resp))),
        hci_acl(0x0009, l2cap_att(att_write_req(FFE3, status_req))),
        hci_acl(0x0009, l2cap_att(att_write_req(FFE2, p.build_frame(p.EVENT_CONNECTION, p.SOURCE_SMARTPHONE_ACK, 0x01, p.connection_ack_payload("AA:BB:CC:DD:EE:FF"))))),
        hci_acl(0x0009, l2cap_att(att_notify(FFE1, status_ack))),
        hci_acl(0x0009, l2cap_att(att_write_cmd(FFE3, unlock))),
        hci_acl(0x0009, l2cap_att(att_notify(FFE1, unlock_ack))),
    ]
    log = Path(tempfile.mkdtemp(prefix="yalelink-snoop-")) / "sample_btsnoop_hci.log"
    log.write_bytes(btsnoop(records))
    print(f"wrote {log} ({log.stat().st_size} bytes)")

    out = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools" / "parse_hci_log.py"), str(log)],
        capture_output=True, text=True,
    )
    print(out.stdout)
    print(out.stderr, file=sys.stderr)
    if KEY in out.stdout:
        print("KEY RECOVERED FROM SNOOP LOG: OK")
        return 0
    print("KEY RECOVERY FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
