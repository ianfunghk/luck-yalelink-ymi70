"""Extract every 20-byte BLE_Main packet from the snoop log, both directions.

Phone -> lock : ATT Read Blob Request on handle 0x001B with an out-of-spec
                trailing payload (Android Qualcomm trick): bytes after
                `12 1B 00` = 2-byte offset + 18 bytes = one 20-byte packet.
Lock  -> phone: ATT Handle Value Notification on 0x001B (20 bytes).

Usage:
    ./.venv/bin/python tools/extract_packets.py btsnoop_hci.log [gatt-handle]
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.parse_hci_log import read_btsnoop, reassemble_acl  # noqa: E402

DEFAULT_HANDLE = 0x001B


def packets(log: Path, handle: int = DEFAULT_HANDLE) -> Iterator[tuple[float, str, bytes]]:
    """Yield ``(seconds_since_first, "P->L"|"L->P", payload)`` for each packet."""
    pkts = list(read_btsnoop(log))
    t0 = None
    for ts, _h, l2 in reassemble_acl(pkts):
        length, cid = struct.unpack("<HH", l2[:4])
        if cid != 4:
            continue
        att = l2[4 : 4 + length]
        if not att:
            continue
        if t0 is None:
            t0 = ts
        op = att[0]
        if op == 0x12 and len(att) >= 3 and struct.unpack("<H", att[1:3])[0] == handle and len(att) > 5:
            yield ts - t0, "P->L", att[3:]
        elif op == 0x1B and len(att) >= 3 and struct.unpack("<H", att[1:3])[0] == handle:
            yield ts - t0, "L->P", att[3:]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log", type=Path)
    ap.add_argument("handle", nargs="?", type=lambda v: int(v, 0), default=DEFAULT_HANDLE,
                    help="GATT handle of the BLE_Main characteristic (default 0x001B)")
    args = ap.parse_args(argv)
    for i, (us, d, pkt) in enumerate(packets(args.log, args.handle)):
        print(f"{i:3d} +{us / 1e6:7.3f}s {d} len={len(pkt):2d} {pkt.hex().upper()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
