#!/usr/bin/env python3
"""Offline decrypt of a `yale_unlock.py --log-file` session: re-derive EKc from
the DIAG lines (our_priv + lock_pub) and print every PT_05 frame in plaintext.

The DIAG key lines are only written when YALELINK_DIAG_SECRETS=1 (or
`--diag-secrets`) was set during the run.

Usage: tools/decrypt_session.py <session.log> [--session N]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from yalelink import protocol as p  # noqa: E402
from yalelink import secure as s  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa: E402

LINE_RE = re.compile(r"^\s*\[\d+:\d+:\d+\.\d+\]\s*(->|<-)\s+([0-9A-F]+)$")
DIAG_RE = re.compile(r"DIAG (lock_pub|our_pub|our_priv|SKc|EKc|raw_shared)\s*=\s*([0-9a-f]+)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log", type=Path)
    ap.add_argument("--session", type=int, default=-1, help="which ===== block (default: last)")
    args = ap.parse_args()

    text = args.log.read_text(encoding="utf-8")
    blocks = re.split(r"^===== .* =====$", text, flags=re.M)
    blocks = [b for b in blocks if b.strip()]
    blk = blocks[args.session]
    diag: dict[str, str] = {}
    for m in DIAG_RE.finditer(blk):
        diag[m.group(1)] = m.group(2)
    if "our_priv" not in diag or "lock_pub" not in diag:
        print("no DIAG our_priv/lock_pub in this session", file=sys.stderr)
        return 1
    priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(diag["our_priv"]))
    shared = priv.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(diag["lock_pub"])))
    skc = s.sha256(shared)
    ekr_hex = diag.get("EKr")
    ekr = bytes.fromhex(ekr_hex) if ekr_hex else None
    if ekr is None:
        # normal mode: EKr derives from the saved SKr
        skr_file = Path.home() / ".config" / "yalelink" / "skr"
        if skr_file.exists():
            ekr = s.derive_ek(bytes.fromhex(skr_file.read_text().strip()))
    ekc = s.derive_ek(skc)
    print(f"SKc={skc.hex()}  EKc={ekc.hex()}  CRC32(SKc)={s.crc32_hex(skc)}  EKr={'yes' if ekr else 'none'}")

    collectors: dict[int, dict[int, bytes]] = {}
    for line in blk.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        direction, hexstr = m.group(1), m.group(2)
        raw = bytes.fromhex(hexstr)
        if len(raw) != 20 or raw[0] == 0:
            continue
        f = s.SecureFrame.parse(raw)
        pt = f.packet_type
        if pt == s.PT_NACK:
            key = None
        elif pt in (s.PT_PUBLIC_KEY, s.PT_PUBLIC_KEY_ACK, s.PT_AUTHENTICATION):
            key = ekr  # normal mode: EKr
        elif pt in (s.PT_PUBLIC_KEY_REGMODE, s.PT_PUBLIC_KEY_ACK_REGMODE):
            key = None  # registration handshake is plaintext
        else:
            key = ekc
        try:
            valid = s.decrypt_secure_frame(f, key)
        except s.SecureError as exc:
            print(f"{direction} PT_{pt:02X} {f.current_packet_number}/{f.total_packet_count}  DECRYPT FAIL ({exc})")
            continue
        if pt == s.PT_NACK:
            print(f"{direction} PT_10 NACK type={valid.hex().upper()}")
            continue
        parts = collectors.setdefault(pt, {})
        parts[f.current_packet_number] = valid
        if len(parts) != f.total_packet_count:
            continue
        msg = b"".join(parts[i] for i in sorted(parts))
        collectors.pop(pt)
        if pt == s.PT_APPLICATION_EVENT:
            try:
                fr = p.parse_frame(msg)
                fr2 = p.unwrap_irevo_frame(fr)
                print(f"{direction} PT_05 legacy={msg.hex().upper()}  ev={fr2.event:02X} src={fr2.source:02X} cnt={fr2.count} data={fr2.data.hex().upper()}")
            except p.ProtocolError as exc:
                print(f"{direction} PT_05 legacy={msg.hex().upper()}  (parse: {exc})")
        else:
            print(f"{direction} PT_{pt:02X} valid={msg.hex().upper()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
