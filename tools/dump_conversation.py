"""Dump the complete ordered conversation on the lock characteristic from a
btsnoop log, including READ_BLOB_REQ offset payloads (phone->lock data hidden
in the read offset) and all read responses / notifications (lock->phone).

Usage:
    ./.venv/bin/python tools/dump_conversation.py btsnoop_hci.log [gatt-handle]
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.parse_hci_log import read_btsnoop, reassemble_acl, L2CAP_CID_ATT  # noqa: E402

DEFAULT_HANDLE = 0x001B

ATT = {0x08: "READ_REQ", 0x09: "READ_RSP", 0x12: "READ_BLOB_REQ", 0x13: "READ_BLOB_RSP",
       0x1B: "NOTIFY", 0x52: "WRITE_REQ", 0x53: "WRITE_RSP", 0x4B: "WRITE_CMD", 0x01: "ERROR"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log", type=Path)
    ap.add_argument("handle", nargs="?", type=lambda v: int(v, 0), default=DEFAULT_HANDLE,
                    help="GATT handle of the BLE_Main characteristic (default 0x001B)")
    args = ap.parse_args(argv)
    target = args.handle

    pkts = list(read_btsnoop(args.log))
    t0 = None
    i = 0
    for ts, _h, l2 in reassemble_acl(pkts):
        length, cid = struct.unpack("<HH", l2[:4])
        if cid != L2CAP_CID_ATT:
            continue
        att = l2[4 : 4 + length]
        if not att:
            continue
        op = att[0]
        if op in (0x12, 0x08):  # READ_BLOB_REQ / READ_REQ: handle(2) [+ offset(2)]
            gh = struct.unpack("<H", att[1:3])[0]
            if gh != target:
                continue
            if t0 is None:
                t0 = ts
            extra = att[3:7].hex().upper() if op == 0x12 else ""
            print(f"{i:3d} +{(ts - t0) / 1e6:7.3f}s  PHONE->LOCK  {ATT[op]:<13} {extra}")
            i += 1
        elif op in (0x13, 0x09, 0x1B):  # responses / notifications
            if op == 0x1B:
                gh = struct.unpack("<H", att[1:3])[0]
                payload = att[3:]
            else:
                gh = None
                payload = att[1:]
            if gh is not None and gh != target:
                continue
            if t0 is None:
                t0 = ts
            print(f"{i:3d} +{(ts - t0) / 1e6:7.3f}s  LOCK->PHONE  {ATT[op]:<13} {payload.hex().upper()}")
            i += 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
