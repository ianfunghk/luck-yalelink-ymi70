"""Tests for the BLE_Main secure envelope (yalelink.secure).

Verification sources:
  * 29 real 20-byte frames captured from the Android app (HCI snoop log) —
    checksum + structure.  They are ciphertext only and carry no identifiers.
  * The RFC 7748 X25519 test vector that the app hard-codes in
    SecureProtocolUtils.generateKeyPair(true).
  * Vendor-compatible KDF behaviour (PBKDF2-HMAC-SHA1, 128 iters, 16 bytes).
"""

from __future__ import annotations

import hashlib
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from tests import conftest
from yalelink import protocol as p
from yalelink import secure as s

# --- 29 captured frames (phone <-> lock, ciphertext only), hex, 20 bytes each --
CAPTURED = """
0101038BE2AA0C746F4D0EE3E9EB381A59F938CF
0101033F061DAAF2DCEB945D8EB48364E0F9ECA9
0103032EE4616C846176A5C2B6DEB2CABF13A52B
10010101060562B055234D084CD18FDC8CAF150B
10010101032641077144AC090B881327DB929488
0102031AC24BE0774065D5CE5901954D9ADDA954
020101DD0480AFC3FC825AACEE1A311373C376AF
0101030E4A86ADE0645B1A8A3C43C0F398234094
010203AD7F3A987CA477ECF27D53F4FAD0805EEF
0103038D09F1A4BF7FF5719F91728BCF9A9513B0
020101D3D26BE548350BBEDBD2360E9D36C8BFA8
0301013F908ACD2A9415449DD3F3C51F696D92F5
030101F18EF3E3B677846DBFD67D693B3C8E9727
05010233CC60EDF97710AF509E86B5467545C00E
0502029432679883AA8A1A730E35918BE8671921
050101DCD8FA026203C6295FF0883C1A84217AA9
050101F09E6F830000BE675E01A446BA7CCE09E2
10010101047A399D5E7F66D4024EF2DA778013D8
050101ABCD38EBD9E2B7BA0382D80078E21884D9
1001010104F71A960E148CBCA47812EBF2DCC28D
050101728F3941F1954FF4419769B9AFD30EEDC6
100101010487FB7AF7BB5F8349808DC64F49CBCC
1001010104AB8763247420D963F976849CB68130
100101010495434EED126F99F0E6C3093B866A8F
050101AC0FB373F0A0C32E39BDCDBC0966D00796
050101B532DBC8254907236A5B1D9719BFF19CA9
050101D53EC25E7C1F0AC1B72A7FEF7DBD584F00
05010124495BB4BB242B170421EED3C20B8C324B
050101977F5DAAC70AD0236541E517C411BC24BF
""".strip().splitlines()

# RFC 7748 §6.1 X25519 test vector (also hard-coded in the app for "fixed" mode).
RFC_A_PRIV = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
RFC_A_PUB = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
RFC_B_PRIV = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
RFC_B_PUB = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
RFC_SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")


# ---------------------------------------------------------------- primitives
def test_xor_checksum_matches_java():
    # FrameModelSecure.calculateChecksum / SecureProtocolUtils.checkSum
    assert s.xor_checksum(b"\x01\x02\x03") == 0x00
    assert s.xor_checksum(bytes(range(20))) == 0 ^ 1 ^ 2 ^ 3 ^ 4 ^ 5 ^ 6 ^ 7 ^ 8 ^ 9 ^ 10 ^ 11 ^ 12 ^ 13 ^ 14 ^ 15 ^ 16 ^ 17 ^ 18 ^ 19


def test_crc32_hex_is_8_lowercase_chars():
    # SecureProtocolUtils.CRC32 pads to 8 chars
    assert s.crc32_hex(b"") == "00000000"
    assert s.crc32_hex(b"123456789") == "cbf43926"
    assert len(s.crc32_hex(os.urandom(32))) == 8


def test_aes128_ecb_roundtrip():
    key = os.urandom(16)
    block = os.urandom(16)
    assert s.aes128_ecb_decrypt(key, s.aes128_ecb_encrypt(key, block)) == block


def test_aes128_ecb_known_answer():
    # FIPS-197 AES-128 ECB single block
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert s.aes128_ecb_encrypt(key, pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


# --------------------------------------------------------------------- frame
@pytest.mark.parametrize("hexstr", CAPTURED)
def test_captured_frames_parse_and_checksum(hexstr):
    raw = bytes.fromhex(hexstr)
    f = s.SecureFrame.parse(raw)
    assert not f.checksum_error, hexstr
    assert f.to_bytes() == raw


def test_frame_rejects_wrong_length():
    with pytest.raises(s.SecureError):
        s.SecureFrame.parse(b"\x01" * 19)
    with pytest.raises(s.SecureError):
        s.SecureFrame.parse(b"\x01" * 21)


def test_plaintext_frame_roundtrip():
    # registration-mode PT_06 pubkey: 32 bytes → 3 frames, plaintext user data
    frames = s.build_secure_frames(b"\x11" * 32, s.PT_PUBLIC_KEY_REGMODE, key=None)
    assert len(frames) == 3
    assert [f.current_packet_number for f in frames] == [1, 2, 3]
    assert all(f.total_packet_count == 3 for f in frames)
    got = b"".join(s.decrypt_secure_frame(f, None) for f in frames)
    assert got == b"\x11" * 32


def test_encrypted_frame_roundtrip():
    key = os.urandom(16)
    payload = p.build_frame(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 1, bytes([p.LOCK_COMMAND_UNLOCK]))
    frames = s.build_secure_frames(payload, s.PT_APPLICATION_EVENT, key)
    assert len(frames) == 1
    wire = frames[0].to_bytes()
    assert len(wire) == 20
    f = s.SecureFrame.parse(wire)
    assert s.decrypt_secure_frame(f, key) == payload


def test_checksum_error_detected():
    raw = bytearray(s.build_secure_frames(b"hi", s.PT_APPLICATION_EVENT, os.urandom(16))[0].to_bytes())
    raw[5] ^= 0xFF
    f = s.SecureFrame.parse(bytes(raw))
    assert f.checksum_error
    with pytest.raises(s.SecureError):
        s.decrypt_secure_frame(f, os.urandom(16))


def test_nack_frame_is_plaintext():
    frames = s.build_secure_frames(bytes([s.NACK_TIMEOUT]), s.PT_NACK, key=None)
    wire = frames[0].to_bytes()
    assert wire[0] == s.PT_NACK
    assert s.decrypt_secure_frame(s.SecureFrame.parse(wire), None) == bytes([s.NACK_TIMEOUT])


# ----------------------------------------------------------------------- KDF
# Golden vector for the whole chain SKc -> EKc -> AES-128-ECB.
# Synthetic session (two fixed X25519 keys, no real hardware — see conftest):
#   phone ephemeral priv  : a1a1…a1
#   lock  ephemeral priv  : b2b2…b2   (pubkey below)
#   lock's PT_05 blocks   : 7862AE35… (a 74-wrapped _70 connection event)
#                         | A56C2DEC… (a 1-byte payload, so the padding is
#                                     checked as well as the ciphertext)
# Keeping these values pinned guards against a silent change in the PBKDF2
# password construction, the AES layout, or the 15-byte fragmentation boundary.
PHONE_EPH_PRIV = bytes.fromhex("a1" * 32)
LOCK_EPH_PUB = bytes.fromhex("db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31a")
GOLDEN_SKC = bytes.fromhex("b93785d6f380f80a3161ff1ea04f8a292095d8c18c0d42e5d082d661a116c581")
GOLDEN_EKC = bytes.fromhex("50537c23f27709366f4db3ec2a819a7a")
GOLDEN_PT05 = [
    ("7862AE35CB3666D4F3C717B039729F28", "74B0C80B70" + "0002" + conftest.LOCK_BD + "0300"),
    ("A56C2DECCD2CA93F6C8211E3316F3C31", "14"),
]


def test_derive_ek_matches_golden_trace():
    """``derive_ek`` must reproduce the EKc used to encrypt the golden blocks."""
    assert s.derive_ek(GOLDEN_SKC) == GOLDEN_EKC


def test_sha256_hex_string_decodes_hex_before_hashing():
    """``SecureProtocolUtils.SHA256(String)`` hex-decodes its argument first."""
    assert s.sha256_hex_string("77656C636F6D65") == s.sha256(b"welcome")
    # and it is NOT the same as hashing the ASCII hex text
    assert s.sha256_hex_string("77656C636F6D65") != s.sha256(b"77656C636F6D65")


def test_derive_ek_decrypts_golden_pt05_frames():
    """End-to-end: the derived EKc must decrypt both golden PT_05 blocks."""
    for idx, (cipher_hex, valid_hex) in enumerate(GOLDEN_PT05, start=1):
        frame = s.SecureFrame(s.PT_APPLICATION_EVENT, idx, len(GOLDEN_PT05), bytes.fromhex(cipher_hex), 0)
        frame = s.SecureFrame.parse(frame.to_bytes())
        assert s.decrypt_secure_frame(frame, GOLDEN_EKC).hex().upper() == valid_hex


def test_ecdh_shared_secret_matches_golden_trace():
    priv = X25519PrivateKey.from_private_bytes(PHONE_EPH_PRIV)
    assert s.ecdh_shared_secret(priv, LOCK_EPH_PUB) == GOLDEN_SKC


def test_derive_ek_is_deterministic():
    skr = bytes.fromhex("00" * 32)
    assert s.derive_ek(skr) == s.derive_ek(skr)
    assert s.derive_ek(skr) != s.derive_ek(bytes.fromhex("01" + "00" * 31))


def test_x25519_rfc7748_vector():
    # Mirrors SecureProtocolUtils.generateKeyPair(true)'s hard-coded pair.
    a = X25519PrivateKey.from_private_bytes(RFC_A_PRIV)
    assert a.public_key().public_bytes_raw() == RFC_A_PUB
    shared = s.ecdh_shared_secret(a, RFC_B_PUB)
    assert shared == hashlib.sha256(RFC_SHARED).digest()


# ------------------------------------------------------------ SecurityModel
def test_security_model_normal_mode_flow():
    skr = os.urandom(32)
    m = s.SecurityModel.for_normal_mode(skr)
    assert m.ekr is not None and len(m.ekr) == 16
    lock = X25519PrivateKey.generate()
    lock_pub = lock.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw,
    )
    m.calculate_skc_ekc(lock_pub)
    assert len(m.skc) == 32 and len(m.ekc) == 16
    # both sides derive the same SKc
    peer_shared = lock.exchange(m.key_pair.public_key())
    assert hashlib.sha256(peer_shared).digest() == m.skc
    assert len(m.auth_proof()) == 8 and m.auth_proof() == m.auth_proof().lower()
    # --proof skr-ecdh: CRC32(SHA256(X25519(SKr, lock_pub))) — the diagnostic for
    # "does the lock derive the session key from the long-term key instead of
    # an ephemeral one?".  Must differ from CRC32(SKc) (different private scalar).
    m.proof_override = "skr-ecdh"
    alt = s.X25519PrivateKey.from_private_bytes(skr).exchange(
        X25519PublicKey.from_public_bytes(lock_pub)
    )
    assert m.auth_proof() == s.crc32_hex(hashlib.sha256(alt).digest())
    m.proof_override = None
    assert m.auth_proof() != s.crc32_hex(hashlib.sha256(alt).digest())


def test_auth_proof_frame_carries_4_bytes_not_ascii(  ):
    """Regression: PT_03 payload is a HEX STRING, so the wire block is
    ``04 <crc32 bytes>`` — not ``08 <8 ASCII chars>``.

    ``FrameModelSecure.makeUserData(str)`` sets ``validDataLenght = len(str)/2``
    and the app passes ``CRC32(skc)`` as 8 hex chars; the lock's
    ``parseUserData`` then reads 4 bytes as the proof.  Sending the ASCII form
    makes every authentication fail with ``0200`` (verified on hardware).
    """
    skr = bytes(range(32))
    m = s.SecurityModel.for_normal_mode(skr)
    lock = X25519PrivateKey.generate()
    lock_pub = lock.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw,
    )
    m.calculate_skc_ekc(lock_pub)
    proof_hex = m.auth_proof()
    frames = s.build_secure_frames(bytes.fromhex(proof_hex), s.PT_AUTHENTICATION, m.ekr)
    assert len(frames) == 1
    block = s.aes128_ecb_decrypt(m.ekr, frames[0].cipher)
    assert block[0] == 4, "length byte must be 4 (bytes), not 8 (ASCII chars)"
    assert block[1:5].hex() == proof_hex
    # and the lock-side parse must recover the same hex string
    valid = s.decrypt_secure_frame(frames[0], m.ekr)
    assert valid.hex() == proof_hex


def test_security_model_registration_mode_has_no_skr():
    m = s.SecurityModel.for_registration_mode()
    assert m.skr is None and m.ekr is None
    assert len(m.public_key) == 32


def test_handshake_pubkey_fragments_into_three_frames():
    m = s.SecurityModel.for_registration_mode()
    frames = s.build_secure_frames(m.public_key, s.PT_PUBLIC_KEY, m.ekr)
    # no ekr in registration mode → plaintext
    frames = s.build_secure_frames(m.public_key, s.PT_PUBLIC_KEY_REGMODE, None)
    assert len(frames) == 3
    got = b"".join(s.decrypt_secure_frame(f, None) for f in frames)
    assert got == m.public_key


# --------------------------------------------------------------------------
# Advertisement UUID decoding
# --------------------------------------------------------------------------
# Regression: bleak on macOS reports service UUIDs UPPERCASE and HYPHENATED
# ("FFE0…-…-…", the lock's advertised state-in-UUID).  A missing "()" on the
# isalnum filter once made this return None for every real advertisement while
# all compact-hex tests still passed.
@pytest.mark.parametrize(
    "uuid",
    [
        conftest.lock_uuid(0x10),  # macOS / bleak, normal mode
        conftest.lock_uuid(0x12),  # registration mode
        conftest.lock_uuid(0x10).replace("-", ""),  # compact
        "0030AA00-0000-0010-5634-12EEFFC0E0FF",  # byte-reversed (Android)
    ],
)
def test_parse_advertising_uuid_accepts_every_real_format(uuid: str) -> None:
    advt = s.parse_advertising_uuid(uuid)
    assert advt is not None, uuid
    assert advt.bd_address == conftest.LOCK_BD


def test_parse_advertising_uuid_decodes_mode() -> None:
    assert s.parse_advertising_uuid(conftest.lock_uuid(0x10)).mode == 0x10
    assert s.parse_advertising_uuid(conftest.lock_uuid(0x12)).mode == 0x12


def test_advert_mode_enum_is_not_the_beacon_enum() -> None:
    """Regression guard for a confusion that reads like a typo.

    The advertised service-UUID encodes NORMAL as ``0x10``; the beacon the lock
    sends after pre-auth carries ``0x11`` (``MODE_NORMAL``).  A NORMAL lock
    therefore *is* ``is_normal_mode`` on its advert and *is not* ``MODE_NORMAL``.
    If someone "corrects" ``ADVT_MODE_NORMAL`` to ``MODE_NORMAL``, every normal
    scan will refuse the lock with "not NORMAL mode=10".
    """
    assert s.ADVT_MODE_NORMAL != s.MODE_NORMAL
    normal = s.parse_advertising_uuid(conftest.lock_uuid(s.ADVT_MODE_NORMAL))
    assert normal is not None and normal.is_normal_mode
    assert not normal.is_registration_mode
    # The beacon value 0x11 is NOT a normal advert.
    beacon_val = s.parse_advertising_uuid(conftest.lock_uuid(s.MODE_NORMAL))
    assert beacon_val is not None and not beacon_val.is_normal_mode
    reg = s.parse_advertising_uuid(conftest.lock_uuid(s.ADVT_MODE_REGISTRATION))
    assert reg is not None and reg.is_registration_mode and not reg.is_normal_mode


def test_parse_advertising_uuid_rejects_non_lock() -> None:
    assert s.parse_advertising_uuid("687AFFE0-EC41-482E-87D9-D05230C28F42") is None
    assert s.parse_advertising_uuid("FFE0") is None
