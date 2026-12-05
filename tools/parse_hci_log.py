#!/usr/bin/env python3
"""Parse an Android Bluetooth HCI snoop log (btsnoop_hci.log) and extract
the ATT traffic between the phone and a Yale iRevo lock.

Usage:
    .venv/bin/python tools/parse_hci_log.py btsnoop_hci.log [--handle N] [--hex]

What it does:
    * Reads the btsnoop file format (Android "btsnoop_hci.log").
    * Keeps only HCI ACL packets and reassembles L2CAP/ATT messages.
    * Prints every ATT Write Request / Write Command / Handle Value
      Notification / Read Response with the GATT handle and raw payload.
    * Tries to decode payloads as iRevo frames (Event|Source|Count|Len|Data|XOR)
      and, when it sees a 0x72 challenge followed by a 0x72 response, derives
      the 6-byte product key.

How to capture (Android):
    Developer options -> enable "Bluetooth HCI snoop log", toggle Bluetooth
    off/on, open Yale Link, unlock the door, then
    `adb bugreport` (the log is inside the zip as FS/data/misc/bluetooth/logs/
    btsnoop_hci.log) or copy it from /data/misc/bluetooth/logs/.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from yalelink import protocol as p  # noqa: E402

# HCI packet types
HCI_ACL = 0x02
# L2CAP
L2CAP_CID_ATT = 0x0004
# ATT opcodes
ATT_OP_NAMES = {
    0x01: "ERROR",
    0x02: "MTU_REQ", 0x03: "MTU_RSP",
    0x08: "READ_REQ", 0x09: "READ_RSP",
    0x0A: "READ_BY_GROUP_REQ", 0x0B: "READ_BY_GROUP_RSP",
    0x0D: "FIND_INFO_REQ", 0x0E: "FIND_INFO_RSP",
    0x10: "READ_BY_TYPE_REQ", 0x11: "READ_BY_TYPE_RSP",
    0x12: "READ_BLOB_REQ", 0x13: "READ_BLOB_RSP",
    0x16: "PREP_WRITE_REQ", 0x17: "PREP_WRITE_RSP",
    0x18: "EXEC_WRITE_REQ", 0x19: "EXEC_WRITE_RSP",
    0x1B: "NOTIFY", 0x1D: "INDICATE", 0x1E: "CONFIRM",
    0x4B: "WRITE_CMD",
    0x52: "WRITE_REQ", 0x53: "WRITE_RSP",
}
EVENT_NAMES = {0x10: "LOCK_OP", 0x11: "GET_STATUS", 0x30: "ALARM", 0x61: "REG_COMPLETE",
               0x70: "CONNECTION", 0x72: "AUTH", 0x73: "ENCKEY", 0xB1: "CRED_LIST"}


def read_btsnoop(path: Path):
    """Yield (packet_type, timestamp_us, data) from a btsnoop file."""
    data = path.read_bytes()
    if len(data) < 16 or data[:8] != b"btsnoop\x00":
        raise SystemExit("Not a btsnoop file (bad magic)")
    version, datalink = struct.unpack(">II", data[8:16])
    off = 16
    n = 0
    while off + 24 <= len(data):
        orig_len, inc_len, flags, drops, ts = struct.unpack(">IIIIQ", data[off : off + 24])
        pkt = data[off + 24 : off + 24 + inc_len]
        off += 24 + inc_len
        n += 1
        if datalink == 1002:  # H4 (Android default): first byte is HCI packet type
            if not pkt:
                continue
            yield pkt[0], ts, pkt[1:]
        elif datalink == 1001:  # H1
            if not pkt:
                continue
            yield pkt[0] & 0x0F, ts, pkt[1:]
        else:
            # Unknown encapsulation: assume ACL packets directly
            yield HCI_ACL, ts, pkt
    print(f"[*] {n} HCI packets, datalink={datalink}", file=sys.stderr)


def reassemble_acl(packets):
    """Reassemble ACL fragments per connection handle; yield (ts, handle, l2cap_payload).

    ACL header (little-endian): handle|flags (2 bytes, PB = bits 12..13,
    BC = bits 14..15), data total length (2 bytes).
    PB = 0b10: first packet of a higher-layer message (or a complete one).
    PB = 0b01: continuing fragment.
    PB = 0b00: first packet of a complete L2CAP PDU that fits in one packet
               (used by some hosts instead of 0b10).
    """
    pending: dict[int, bytearray] = {}
    for ptype, ts, pkt in packets:
        if ptype != HCI_ACL or len(pkt) < 4:
            continue
        handle_flags, length = struct.unpack("<HH", pkt[:4])
        handle = handle_flags & 0x0FFF
        pb = (handle_flags >> 12) & 0x03
        body = pkt[4 : 4 + length]

        if pb in (0x00, 0x02):  # start (or complete) PDU
            pending[handle] = bytearray(body)
        elif pb == 0x01:  # continuation
            buf = pending.get(handle)
            if buf is None:
                continue
            buf.extend(body)
        else:
            continue

        buf = pending[handle]
        if len(buf) < 4:
            continue
        l2len = struct.unpack("<H", buf[:2])[0]
        if len(buf) >= 4 + l2len:
            # Keep the L2CAP header (length + CID) so parse_att can check CID.
            l2 = bytes(buf[: 4 + l2len])
            del pending[handle]
            yield ts, handle, l2


def parse_att(l2: bytes):
    """Return (opcode, handle, payload) for ATT PDUs, else None."""
    if len(l2) < 4:
        return None
    # L2CAP basic header: Length (2, LE) | CID (2, LE)
    length, cid = struct.unpack("<HH", l2[:4])
    if cid != L2CAP_CID_ATT:
        return None
    att = l2[4 : 4 + length]
    if not att:
        return None
    opcode = att[0]
    if opcode in (0x52, 0x53, 0x1B, 0x1D, 0x16, 0x17, 0x12, 0x13, 0x19) and len(att) >= 3:
        handle = struct.unpack("<H", att[1:3])[0]
        return opcode, handle, att[3:]
    if opcode in (0x09, 0x0B, 0x11, 0x0E) :
        return opcode, None, att[1:]
    if opcode in (0x08, 0x4B) :
        if opcode == 0x08 and len(att) >= 3:
            return opcode, struct.unpack("<H", att[1:3])[0], b""
        if opcode == 0x4B and len(att) >= 3:
            return opcode, struct.unpack("<H", att[1:3])[0], att[3:]
    if opcode in (0x02, 0x03, 0x18, 0x10, 0x0A, 0x0D, 0x01):
        return opcode, None, att[1:]
    return opcode, None, att[1:]


def try_irevo_frame(payload: bytes) -> Optional[str]:
    try:
        f = p.parse_frame(payload)
    except p.ProtocolError:
        return None
    name = EVENT_NAMES.get(f.event, "")
    d = f.data.hex().upper()
    return f"iRevo ev={f.event:02X}({name}) src={f.source:02X} cnt={f.count} len={f.length} data={d}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log", type=Path)
    ap.add_argument("--handle", type=lambda x: int(x, 0), help="only show this connection handle")
    ap.add_argument("--hex", action="store_true", help="dump every ATT payload in hex")
    args = ap.parse_args()

    packets = list(read_btsnoop(args.log))
    att_msgs = []
    for ts, handle, l2 in reassemble_acl(packets):
        parsed = parse_att(l2)
        if parsed is None:
            continue
        opcode, gatt_handle, payload = parsed
        if args.handle is not None and handle != args.handle:
            continue
        att_msgs.append((ts, handle, opcode, gatt_handle, payload))

    handles = sorted({h for _, h, _, _, _ in att_msgs})
    print(f"[*] {len(att_msgs)} ATT messages on handles {handles}", file=sys.stderr)

    auth_challenge: Optional[bytes] = None
    candidates: list[tuple[str, str]] = []
    last_ts = 0
    for ts, handle, opcode, gh, payload in att_msgs:
        opname = ATT_OP_NAMES.get(opcode, f"0x{opcode:02X}")
        direction = "phone->lock" if opcode in (0x52, 0x4B, 0x16, 0x18, 0x08, 0x12) else "lock->phone"
        gh_s = f" gatt=0x{gh:04X}" if gh is not None else ""
        dt = f"+{(ts - last_ts) / 1e6:6.3f}s" if last_ts else "   +0.000s"
        last_ts = ts
        line = f"{dt} h={handle:<4} {opname:<10} {direction:<10}{gh_s}"
        decoded = try_irevo_frame(payload) if payload else None
        if decoded:
            line += f"  {decoded}"
            # Detect auth pairs for key recovery.
            f = p.parse_frame(payload)
            if f.event == p.EVENT_AUTHENTICATION and f.source == p.SOURCE_MODULE_EVENT and len(f.data) == 12:
                auth_challenge = f.data
            elif f.event == p.EVENT_AUTHENTICATION and f.source == p.SOURCE_SMARTPHONE_ACK and len(f.data) == 12 and auth_challenge:
                try:
                    candidates.append((auth_challenge.hex().upper(), f.data.hex().upper()))
                except Exception:  # noqa: BLE001
                    pass
        elif payload and args.hex:
            line += f"  {payload.hex().upper()}"
        print(line)

    if candidates:
        print("\n[*] 0x72 authentication pairs found (challenge, response):")
        for c, r in candidates:
            key = p.recover_product_info(bytes.fromhex(c), bytes.fromhex(r))
            print(f"    challenge={c}\n    response ={r}\n    -> product key = {key}")
    elif auth_challenge:
        print("\n[*] Saw a 0x72 challenge but no response (capture incomplete?).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
