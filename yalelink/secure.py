"""Yale "BLE_Main" secure envelope (Curve25519 ECDH + PBKDF2 + AES-128-ECB).

Mirrors the BLE_Main secure envelope used by the Yale Link app v2.8.0. See
``BLE_MAIN_PROTOCOL.md`` for the full write-up.  Each public function names the
vendor component whose behaviour it reproduces.

Layering::

    +---------------------------------------------------------------+
    | FrameModelSecure  (20-byte GATT frame, this module)           |
    |   [type][num][tot][AES-128-ECB(userData 15B)][XOR checksum]   |
    +---------------------------------------------------------------+
             userData plaintext = [len][validData][random padding]

    For PT_05_APPLICATION_EVENT the inner ``validData`` is the legacy iRevo
    ``FrameModel`` string (``yalelink.protocol.build_frame``).

Keys::

    SKr / EKr   long-term handshake key (stored on lock + phone)
    SKc / EKc   per-connection key = SHA256(Curve25519(phone_priv, lock_pub))
    EK(k)       = PBKDF2-HMAC-SHA1(SHA256(hex(MD5(k)) || counter), salt=k, 128 iters, 16 bytes)
"""

from __future__ import annotations

import hashlib
import os
import zlib
from dataclasses import dataclass, field
from typing import Iterable, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# --------------------------------------------------------------------------
# PacketType / NACKType  (FrameModelSecure.PacketType / .NACKType)
# --------------------------------------------------------------------------
PT_PUBLIC_KEY = 0x01  # _01_PT_PUBLIC_KEY
PT_PUBLIC_KEY_ACK = 0x02  # _02_PT_PUBLIC_KEY_ACK
PT_AUTHENTICATION = 0x03  # _03_PT_AUTHENTICATION
PT_UPDATE_EVENT = 0x04  # _04_PT_UPDATE_EVENT
PT_APPLICATION_EVENT = 0x05  # _05_PT_APPLICATION_EVENT
PT_PUBLIC_KEY_REGMODE = 0x06  # _06_PT_PUBLIC_KEY_REGMODE
PT_PUBLIC_KEY_ACK_REGMODE = 0x07  # _07_PT_PUBLIC_KEY_ACK_REGMODE
PT_NACK = 0x10  # _10_PT_NACK

NACK_CRC = 0x01
NACK_TIMEOUT = 0x02
NACK_MISSING_FRAME = 0x03
NACK_DECRYPTION_FAIL = 0x04
NACK_DATA_LEN_ERROR = 0x05
NACK_FRAME_COUNT_ERROR = 0x06

# Pre-auth beacon mode byte (NProtocol.ZERO_MODE_*_NEW / PreAuthentication).
# This is the byte the lock sends in its *beacon* (``00 00 <mode> <bd> ...``).
MODE_NORMAL = 0x11  # _11_PREAUTH_NORMAL_MODE
MODE_REGISTRATION = 0x12  # _12_PREAUTH_REGISTRATION_MODE
MODE_ALREADY_OPEN = 0x13  # _13_PREAUTH_ALREADY_OPEN_MODE
MODE_DELETED = 0x14  # _14_PREAUTH_DELETED_MODE
MODE_MASTER_CONFIG = 0x15  # _15_PREAUTH_MASTER_CONFIG_MODE
MODE_LOCKOUT_3MIN = 0x1A  # _1A_PREAUTH_3MIN_LOCKOUT_MODE

# Mode byte encoded in the *advertised service UUID* (AdvertisingData /
# PhoneAvtMode).  This is a different enumeration from the beacon above: the
# same "NORMAL" lock advertises ``10`` but beacons ``11``.  Verified on a
# YMI70 fw 48 — ``scan`` prints ``mode=10 (NORMAL)`` while the beacon that
# follows the pre-auth is ``00 00 11 …``.  Do not "fix" one to match the other.
ADVT_MODE_NORMAL = 0x10  # PhoneAvtMode.ZERO_MODE_NORMAL_OLD / _NEW advert value
ADVT_MODE_REGISTRATION = 0x12  # same value as the beacon, different enum
ADVT_MODE_MASTER_CONFIG = 0x15  # lock finishing setup; returns to NORMAL by itself

DEFAULT_COUNTER_KEY = "0000000000000000"  # Define.DEFAULT_COUNTER_KEY
FRAME_LEN = 20
USER_DATA_LEN = 16  # [len(1)][valid][random padding] — always exactly one AES block
MAX_VALID_LEN = 15  # max valid bytes per frame (1 length byte + 15)
CIPHER_LEN = 16


class SecureError(ValueError):
    """Raised when a secure frame is malformed or fails integrity checks."""


# --------------------------------------------------------------------------
# Primitives
# --------------------------------------------------------------------------
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def md5(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def crc32_hex(data: bytes) -> str:
    """``SecureProtocolUtils.CRC32`` — 8 lowercase hex chars."""
    return f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"


def xor_checksum(data: bytes) -> int:
    """``SecureProtocolUtils.checkSum`` — XOR of every byte."""
    ck = 0
    for b in data:
        ck ^= b
    return ck & 0xFF


def aes128_ecb_encrypt(key: bytes, block: bytes) -> bytes:
    """``AES128Cipher.encrypt`` — AES/ECB/NoPadding on a single 16-byte block."""
    if len(key) != 16:
        raise SecureError("AES-128 key must be 16 bytes")
    if len(block) != 16:
        raise SecureError("AES-ECB block must be exactly 16 bytes (NoPadding)")
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def aes128_ecb_decrypt(key: bytes, block: bytes) -> bytes:
    """``AES128Cipher.decrypt``."""
    if len(key) != 16:
        raise SecureError("AES-128 key must be 16 bytes")
    if len(block) != 16:
        raise SecureError("AES-ECB block must be exactly 16 bytes (NoPadding)")
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(block) + dec.finalize()


# --------------------------------------------------------------------------
# Key derivation  (SecurityModel / SecureProtocolUtils)
# --------------------------------------------------------------------------
def sha256_hex_string(s: str) -> bytes:
    """``SecureProtocolUtils.SHA256(String)``.

    The Java helper does ``hexStringToByteArray(str)`` **before** hashing, so a
    hex string is decoded to bytes first:  ``SHA256(bytes.fromhex(s))``.
    """
    return sha256(bytes.fromhex(s))


def to_hex_upper(data: bytes) -> str:
    """``CommonUtils.toHexString`` — uppercase, no separators."""
    return data.hex().upper()


def derive_ek(key: bytes, counter: str = DEFAULT_COUNTER_KEY) -> bytes:
    """``SecurityModel.calculateEKUsingPBKDF2(str, false)``.

    password = SHA256_hex_string( toHexString(MD5(key)) || counter )
               -> ``SHA256(bytes.fromhex(hex(MD5(key)).upper() + counter))``
                  i.e. the hex string is **hex-decoded before hashing**.
    salt     = toHexString(key).toLowerCase().getBytes()  -> 64 ASCII bytes
    PBKDF2-HMAC-SHA1, 128 iterations, 128-bit output.
    """
    if len(key) != 32:
        raise SecureError("SKr/SKc must be 32 bytes (SHA256 output)")
    md5_hex = to_hex_upper(md5(key))
    password = sha256_hex_string(md5_hex + counter)
    # generatePBKDF2Key lowercases its password argument (already 64 lowercase chars here)
    password_bytes = to_hex_upper(password).lower().encode("ascii")
    salt = to_hex_upper(key).lower().encode("ascii")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=salt, iterations=128)
    return kdf.derive(password_bytes)


def x25519_raw_shared(private_key: X25519PrivateKey, peer_public: bytes) -> bytes:
    """Raw 32-byte X25519 shared secret (before the SHA-256 in ``ecdh_shared_secret``)."""
    if len(peer_public) != 32:
        raise SecureError("Curve25519 public key must be 32 bytes")
    return private_key.exchange(X25519PublicKey.from_public_bytes(peer_public))


def ecdh_shared_secret(private_key: X25519PrivateKey, peer_public: bytes) -> bytes:
    """``SecurityModel.calculateSKc_EKc`` — SKc = SHA256(Curve25519(priv, peer_pub))."""
    return sha256(x25519_raw_shared(private_key, peer_public))


# --------------------------------------------------------------------------
# Frame  (FrameModelSecure)
# --------------------------------------------------------------------------
@dataclass
class SecureFrame:
    packet_type: int
    current_packet_number: int
    total_packet_count: int
    cipher: bytes  # 16 bytes as transmitted (or plaintext user-data for unencrypted types)
    checksum: int
    valid_data: bytes = b""
    random_data: bytes = b""
    checksum_error: bool = False

    # -- encode ------------------------------------------------------------
    def to_bytes(self) -> bytes:
        body = (
            bytes([self.packet_type, self.current_packet_number & 0xFF, self.total_packet_count & 0xFF])
            + self.cipher
        )
        return body + bytes([xor_checksum(body)])

    # -- decode ------------------------------------------------------------
    @classmethod
    def parse(cls, raw: bytes | bytearray) -> "SecureFrame":
        raw = bytes(raw)
        if len(raw) != FRAME_LEN:
            raise SecureError(f"Secure frame must be {FRAME_LEN} bytes, got {len(raw)}")
        body, ck = raw[:19], raw[19]
        frame = cls(
            packet_type=body[0],
            current_packet_number=body[1],
            total_packet_count=body[2],
            cipher=body[3:19],
            checksum=ck,
        )
        frame.checksum_error = xor_checksum(body) != ck
        return frame

    @property
    def is_encrypted_type(self) -> bool:
        """Types that are normally AES-encrypted (everything except NACK)."""
        return self.packet_type != PT_NACK


def _pad_user_data(valid: bytes) -> bytes:
    """``FrameModelSecure.makeUserData`` — [len][valid][random → 16 bytes total]."""
    if len(valid) > MAX_VALID_LEN:
        raise SecureError(f"valid data must fit in {MAX_VALID_LEN} bytes")
    return bytes([len(valid)]) + valid + os.urandom(USER_DATA_LEN - 1 - len(valid))


def _unpad_user_data(block: bytes) -> tuple[bytes, bytes]:
    """``FrameModelSecure.parseUserData`` — returns (valid_data, random_data)."""
    if len(block) != USER_DATA_LEN:
        raise SecureError("user data must be 16 bytes")
    n = block[0]
    if n > MAX_VALID_LEN:
        raise SecureError(f"declared valid length {n} exceeds frame capacity")
    return block[1 : 1 + n], block[1 + n :]


def encrypt_user_data(valid: bytes, key: bytes) -> bytes:
    """``SecureProtocolUtils.encryptAES128`` — 16-byte padded plaintext → 16-byte block."""
    return aes128_ecb_encrypt(key, _pad_user_data(valid))


def decrypt_user_data(block: bytes, key: bytes) -> bytes:
    """Decrypt a 16-byte block and return the inner ``valid_data``."""
    valid, _rand = _unpad_user_data(aes128_ecb_decrypt(key, block))
    return valid


def build_secure_frames(valid: bytes, packet_type: int, key: Optional[bytes]) -> list[SecureFrame]:
    """``FrameModelSecure.makeFrameModelSecureList`` + ``notifySecureEvent``.

    Splits ``valid`` into ceil(len/15) frames of up to 15 valid bytes each
    (``makeFrameModelSecureList`` fragments on 15-byte boundaries).  Each frame's
    user data is padded to 16 bytes and AES-encrypted with ``key``.

    ``key=None`` sends the user data **in plaintext** — used for NACK frames
    (``_10_PT_NACK``) and registration-mode PT 06/07 pubkey frames.
    """
    chunks = [valid[i : i + MAX_VALID_LEN] for i in range(0, len(valid), MAX_VALID_LEN)] or [b""]
    total = len(chunks)
    frames: list[SecureFrame] = []
    for idx, chunk in enumerate(chunks, start=1):
        cipher = _pad_user_data(chunk) if key is None else encrypt_user_data(chunk, key)
        frames.append(SecureFrame(packet_type, idx, total, cipher, 0))
    return frames


def decrypt_secure_frame(frame: SecureFrame, key: Optional[bytes]) -> bytes:
    """Return the inner ``valid_data`` of a received frame.

    ``key=None`` for plaintext types (NACK / registration-mode pubkey).  Raises
    ``SecureError`` on checksum or length errors so the caller can send a NACK.
    """
    if frame.checksum_error:
        raise SecureError("checksum mismatch")
    if key is None:
        valid, _ = _unpad_user_data(frame.cipher)
        return valid
    return decrypt_user_data(frame.cipher, key)


def reassemble(frames: Iterable[bytes]) -> bytes:
    """Concatenate the ``valid_data`` of ordered frames (``handleSecureModel``)."""
    return b"".join(frames)


# --------------------------------------------------------------------------
# Advertisement  (AdvertisingData.getAdvertisingData)
# --------------------------------------------------------------------------
# The lock encodes its state in the advertised 128-bit service UUID:
#   FFE0 <bdaddr 12 hex> <mode 2> <source 2> <alarm 8> <moduleVersion 2> + 000000000000
# e.g. ffe0c0ffee123456-1010-00xxxxxxxx-000000000000  (synthetic; bd C0FFEE123456,
#      mode 10 = NORMAL — see tests/conftest.py for the fixture values)
ADVT_SERVICE_PREFIX = "ffe0"


@dataclass(frozen=True)
class AdvertisingData:
    bd_address: str  # 12 hex chars
    mode: int  # PhoneAvtMode value (0x10 normal, 0x12 pack-reg, 0x15 master, …)
    source: int  # AvtSource
    alarm: str  # 8 hex chars
    module_version: int

    @property
    def is_registration_mode(self) -> bool:
        return self.mode == ADVT_MODE_REGISTRATION

    @property
    def is_normal_mode(self) -> bool:
        # Advert value 0x10 — NOT MODE_NORMAL (0x11), which is the beacon byte.
        return self.mode == ADVT_MODE_NORMAL


def parse_advertising_uuid(uuid: str) -> Optional[AdvertisingData]:
    """Decode a service UUID from a scan into :class:`AdvertisingData`.

    Returns ``None`` if the UUID is not an iRevo lock advertisement.  Android
    reports the UUID little-endian; we accept both the natural and reversed
    nibble order.
    """
    compact = "".join(c for c in uuid.lower() if c.isalnum())
    if len(compact) != 32:
        return None
    if not compact.startswith(ADVT_SERVICE_PREFIX):
        # macOS may present the 128-bit UUID byte-reversed
        compact = "".join(reversed([compact[i : i + 2] for i in range(0, 32, 2)]))
        if not compact.startswith(ADVT_SERVICE_PREFIX):
            return None
    bd = compact[4:16]
    try:
        mode = int(compact[16:18], 16)
        source = int(compact[18:20], 16)
        version = int(compact[28:30], 16)
    except ValueError:
        return None
    return AdvertisingData(bd_address=bd.upper(), mode=mode, source=source, alarm=compact[20:28].upper(), module_version=version)


# --------------------------------------------------------------------------
# Security model  (SecurityModel)
# --------------------------------------------------------------------------
@dataclass
class SecurityModel:
    """Holds the long-term ``skr/ekr`` and per-session ``skc/ekc``."""

    skr: Optional[bytes] = None  # 32 bytes, long-term
    ekr: Optional[bytes] = None  # 16 bytes
    skc: Optional[bytes] = None  # 32 bytes, session
    ekc: Optional[bytes] = None  # 16 bytes
    key_pair: X25519PrivateKey = field(default_factory=X25519PrivateKey.generate)
    # Diagnostic only: force the phone's ephemeral X25519 private key (e.g. reuse
    # the registration-time key to test whether the lock pinned that pubkey).
    ephemeral_priv_override: Optional[bytes] = None
    # Diagnostic only: when set, ``auth_proof`` returns this instead of
    # CRC32(skc).  Used to probe what the lock actually verifies.
    proof_override: Optional[str] = None
    _raw_shared: Optional[bytes] = None  # raw X25519 output of the last calculate_skc_ekc
    _lock_public_key: Optional[bytes] = None  # lock's ephemeral pubkey (for --proof skr-ecdh)

    def __post_init__(self) -> None:
        if self.ephemeral_priv_override is not None:
            self.key_pair = X25519PrivateKey.from_private_bytes(self.ephemeral_priv_override)

    @classmethod
    def for_normal_mode(cls, skr: bytes) -> "SecurityModel":
        """``initSecurityModel(sm, addr, fixed=false)`` with a known SKr."""
        model = cls(skr=skr)
        model.ekr = derive_ek(skr)
        return model

    @classmethod
    def for_registration_mode(cls) -> "SecurityModel":
        """``initSecurityModel(null, null, false)`` — no SKr, plaintext handshake."""
        return cls()

    @property
    def public_key(self) -> bytes:
        """Phone's Curve25519 public key (32 bytes) — ``keyPair.getPublic().getEncoded()``."""
        return self.key_pair.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def calculate_skc_ekc(self, lock_public_key: bytes, counter: str = DEFAULT_COUNTER_KEY) -> None:
        """``calculateSKc_EKc`` — derive the session key from the lock's ephemeral key."""
        self._raw_shared = x25519_raw_shared(self.key_pair, lock_public_key)
        self._lock_public_key = lock_public_key
        self.skc = sha256(self._raw_shared)
        self.ekc = derive_ek(self.skc, counter)

    def auth_proof(self) -> str:
        """``notifyAuthData`` — CRC32(skc) as 8 lowercase hex chars.

        This is a *hex string*, exactly what ``makeUserData`` expects: it sets
        the length byte to ``len/2`` and the wire carries those 4 bytes, so the
        lock's ``parseUserData`` sees ``04 <crc32 bytes>``.
        """
        if self.proof_override is not None:
            return self._resolve_proof(self.proof_override)
        if self.skc is None:
            raise SecureError("session key not derived yet")
        return crc32_hex(self.skc)

    def _resolve_proof(self, spec: str) -> str:
        """Resolve a diagnostic ``--proof`` spec to the 8 hex chars to send.

        Keywords name alternative quantities a firmware might verify instead of
        ``CRC32(Skc)``; anything else must be 8 literal hex chars.
        """
        kw = spec.strip().lower()
        if kw == "skc":
            return crc32_hex(self.skc or b"")
        if kw == "skr":
            return crc32_hex(self.skr or b"")
        if kw == "ekc":
            return crc32_hex(self.ekc or b"")
        if kw == "ekr":
            return crc32_hex(self.ekr or b"")
        if kw == "raw":
            # CRC32 of the raw X25519 shared secret (before SHA-256), i.e. what
            # a lock that skipped the hash would have computed.
            if self._raw_shared is None or self.skc is None:
                raise SecureError("session key not derived yet")
            return crc32_hex(self._raw_shared)
        if kw == "skr-ecdh":
            # Hypothesis: the lock derives the session key from the long-term
            # SKr instead of an ephemeral key: SKc' = SHA256(X25519(SKr, lock_pub)).
            if self.skr is None or self._lock_public_key is None:
                raise SecureError("need SKr and the lock pubkey for skr-ecdh")
            alt_skc = sha256(x25519_raw_shared(X25519PrivateKey.from_private_bytes(self.skr), self._lock_public_key))
            return crc32_hex(alt_skc)
        if kw.startswith("priv:"):
            # Hypothesis: the lock stored our *registration-time* pubkey and uses
            # X25519(lock_eph, reg_pub) for the session key.  ``priv:<32-byte hex>``
            # is that key's private half (DIAG our_priv from the registration log).
            alt_skc = sha256(x25519_raw_shared(X25519PrivateKey.from_private_bytes(bytes.fromhex(kw[5:])), self._lock_public_key or b""))
            return crc32_hex(alt_skc)
        if kw == "ekr-as-skc":
            # Hypothesis: the lock verifies CRC32(EKr) — already covered by "ekr".
            return crc32_hex(self.ekr or b"")
        if len(kw) == 8 and all(c in "0123456789abcdef" for c in kw):
            return kw
        raise SecureError(f"invalid --proof spec {spec!r}: use skc/skr/ekc/ekr/raw or 8 hex chars")
