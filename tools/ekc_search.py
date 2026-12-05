#!/usr/bin/env python3
"""Offline tool: verify the lock's session key from a captured `-v` trace.

Paste the values printed by ``DIAG`` during a ``register-secure -v`` run and this
prints the derived EKc plus the decrypted PT_05 payloads, so a failure can be
diagnosed without touching the lock again.

    PYTHONPATH=. ./.venv/bin/python tools/ekc_search.py \
        --lock-pub b3443c8f… --our-priv 18a40667… \
        --pt05 A1133707A706E2DF5501D79E44CB9B61 \
        --pt05 BFD24FB16D3DCCAE9167D4757DC14423

The KDF implemented here is ``SecurityModel.calculateEKUsingPBKDF2`` as the lock
firmware actually performs it — see the note on ``secure.derive_ek``: the Java
``SHA256(String)`` helper hex-decodes its argument *before* hashing.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

from yalelink import secure as s  # noqa: E402

LEGACY_EVENTS = {0x72, 0x70, 0x74, 0x77, 0x78, 0x79, 0x71, 0x73, 0x11, 0x10}


def aes_dec(key: bytes, block: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(block) + d.finalize()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock-pub", required=True)
    ap.add_argument("--our-priv", required=True)
    ap.add_argument("--pt05", action="append", required=True, help="16-byte cipher hex (repeatable)")
    args = ap.parse_args()

    lock_pub = bytes.fromhex(args.lock_pub)
    priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(args.our_priv))
    blocks = [bytes.fromhex(h) for h in args.pt05]

    skc = s.ecdh_shared_secret(priv, lock_pub)
    ekc = s.derive_ek(skc)
    print(f"our_pub  = {priv.public_key().public_bytes_raw().hex()}")
    print(f"lock_pub = {lock_pub.hex()}")
    print(f"SKc      = {skc.hex()}")
    print(f"EKc      = {ekc.hex()}")
    print()

    ok = True
    stream = b""
    for idx, block in enumerate(blocks, start=1):
        plain = aes_dec(ekc, block)
        valid_len = plain[0]
        inner = plain[1 : 1 + valid_len]
        stream += inner
        print(f"pt05[{idx}] {block.hex().upper()}")
        print(f"    plaintext = {plain.hex().upper()}   valid_len={valid_len}  valid={inner.hex().upper()}")

    print()
    print(f"reassembled legacy stream ({len(stream)}B): {stream.hex().upper()}")
    if stream:
        event = stream[0]
        good = event in LEGACY_EVENTS
        ok = good
        print(f"    event=0x{event:02X}  {'OK' if good else 'UNEXPECTED event'}")
        if len(stream) >= 4:
            print(f"    source=0x{stream[1]:02X} count=0x{stream[2]:02X} len=0x{stream[3]:02X} key=0x{stream[-1]:02X}")
        if good:
            try:
                from yalelink import protocol as p  # noqa: PLC0415

                frame = p.unwrap_irevo_frame(p.parse_frame(stream))
                print(f"    parsed: event=0x{frame.event:02X} source=0x{frame.source:02X} data={frame.data.hex().upper()}")
            except Exception as exc:  # noqa: BLE001
                print(f"    (legacy frame parse failed: {exc})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
