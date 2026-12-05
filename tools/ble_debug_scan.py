#!/usr/bin/env python3
"""Unfiltered BLE scan — diagnostic tool.

Lists EVERY Bluetooth LE advertisement the Mac can see, with name, RSSI,
service UUIDs and manufacturer data. No filtering. Used to work out why the
Yale lock does or does not show up in `yale_unlock.py scan`.

    ./.venv/bin/python tools/ble_debug_scan.py            # 10 s
    ./.venv/bin/python tools/ble_debug_scan.py --timeout 20
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from bleak import BleakScanner

# Anything that might be the lock: name prefix, or a service UUID that starts
# with the iRevo prefixes (either nibble order).
HINT_PREFIXES = ("ffe0", "687affe0", "ire_", "yale", "0eff", "e0ff")
HINT_SUFFIXES = ("0eff", "ffe0", "786")


def is_interesting(name: str, uuids: list[str]) -> bool:
    n = (name or "").lower()
    if any(n.startswith(h) for h in HINT_PREFIXES) or "yale" in n or "irevo" in n:
        return True
    for u in uuids:
        c = u.replace("-", "").lower()
        if any(c.startswith(h) for h in HINT_PREFIXES) or any(c.endswith(h) for h in HINT_SUFFIXES):
            return True
    return False


async def main(timeout: float) -> int:
    print(f"Scanning ALL BLE devices for {timeout}s (no filter)...", flush=True)
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    print(f"\nTotal devices seen: {len(devices)}\n")

    rows = []
    for _addr, (d, adv) in devices.items():
        uuids = list(adv.service_uuids or [])
        mfg = {f"{k:04x}": bytes(v).hex() for k, v in (adv.manufacturer_data or {}).items()}
        rows.append((adv.rssi, d.name or "(unnamed)", d.address, uuids, mfg))

    rows.sort(key=lambda r: -r[0])
    print(f"{'RSSI':>5}  {'NAME':<28} {'ADDRESS':<40} UUIDs / manufacturer")
    print("-" * 100)
    for rssi, name, addr, uuids, mfg in rows:
        flag = "  <-- ?" if is_interesting(name, uuids) else ""
        print(f"{rssi:>5}  {name[:28]:<28} {addr:<40} {', '.join(uuids) or '-'}{'  mfg=' + str(mfg) if mfg else ''}{flag}")

    hits = [r for r in rows if is_interesting(r[1], r[3])]
    print("\n" + "=" * 100)
    if hits:
        print(f"{len(hits)} device(s) look like they could be the lock:")
        for rssi, name, _addr, uuids, _mfg in hits:
            print(f"  {name}  rssi={rssi}  uuids={uuids}")
    else:
        print("No device looks like a Yale/iRevo lock.")
        print("If Total devices seen == 0 → Bluetooth is off or the Mac has no adapter.")
        print("If other devices ARE seen → the lock is not advertising (asleep / out of range).")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--timeout", type=float, default=10.0)
    a = ap.parse_args()
    try:
        sys.exit(asyncio.run(main(a.timeout)))
    except KeyboardInterrupt:
        sys.exit(130)
