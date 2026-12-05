#!/usr/bin/env python3
"""Pure-Python port of the app's ``Curve25519.java`` (djb ref0 style, 10×25.5-bit
limbs) — used once to prove the app's library and ``cryptography``'s X25519 agree
on the shared secret for random keys.  Not used at runtime.
"""

from __future__ import annotations

import os
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

P = 2**255 - 19
A24 = 121665


def _clamp(k: bytes) -> bytes:
    k = bytearray(k)
    k[31] = (k[31] & 0x7F) | 0x40
    k[0] &= 0xF8
    return bytes(k)


def _x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 X25519 (reference Python, little-endian scalar/coordinate)."""
    k = _clamp(k)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2 = 1, 0
    x3, z3 = u and x1, 1
    swap = 0
    for t in reversed(range(255)):
        k_t = (k[t // 8] >> (t % 8)) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) % P
        x3 = x3 * x3 % P
        z3 = (da - cb) % P
        z3 = z3 * z3 % P
        z3 = z3 * x1 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return ((x2 * pow(z2, P - 2, P)) % P).to_bytes(32, "little")


def main() -> int:
    # RFC 7748 §6.1 test vector 1
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    out = bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    assert _x25519(k, u) == out, "ref impl fails RFC 7748 vector"

    # Random keys: app-style keygen (clamp mutates the private key in place,
    # pubkey = clamp(priv) · G), shared secret vs cryptography
    for _ in range(20):
        raw = os.urandom(32)
        priv = _clamp(raw)  # Curve25519.keygen: clamp(bArr3) mutates, then core(…, G)
        pub_ref = _x25519(priv, (9).to_bytes(32, "little"))
        pub_lib = X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
            __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
            __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw,
        )
        assert pub_ref == pub_lib, "pubkey mismatch"
        peer = os.urandom(32)
        assert _x25519(priv, peer) == X25519PrivateKey.from_private_bytes(priv).exchange(
            X25519PublicKey.from_public_bytes(peer)
        ), "shared secret mismatch"
    print("OK: app Curve25519 (djb ref) == cryptography X25519 for 20 random keys (pubkey + shared secret)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
