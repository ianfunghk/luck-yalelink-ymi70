#!/usr/bin/env python3
"""Yale Link replacement CLI for Yale iRevo / BLEPack locks (YMI70 etc.).

Two dialects:
  legacy  — iRevo plug-in module (FFE1/FFE2/FFE3), productInfo key. (default)
  secure  — built-in BLE_Main module (service 687affe0, Curve25519 + AES), YMI70.
            Needs `register-secure` once (lock in REGISTRATION mode) → saves SKr.

Examples:
    yale_unlock.py scan
    yale_unlock.py info --address AA:BB:CC:DD:EE:FF
    yale_unlock.py register --address AA:BB:CC:DD:EE:FF     # legacy: capture key (lock in registration mode)
    yale_unlock.py recover-key --challenge FB2B...73 --response EA83...0D
    yale_unlock.py status --key-file ~/.config/yalelink/key
    yale_unlock.py unlock  --key-file ~/.config/yalelink/key
    yale_unlock.py unlock  --dry-run                          # print frames, write nothing

    # YMI70 with built-in Bluetooth (BLE_Main):
    yale_unlock.py register-secure                            # hold the lock's registration button first
    yale_unlock.py unlock --dialect secure
    yale_unlock.py unlock --dialect secure --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

if __package__ in (None, ""):  # allow `python yale_unlock.py`
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from yalelink import protocol as p  # noqa: E402
from yalelink import localaddr  # noqa: E402
from yalelink.localaddr import controller_address  # noqa: E402
from yalelink import secure as sec  # noqa: E402
from yalelink.client import (  # noqa: E402
    AuthFailedError,
    LockBusyError,
    LockError,
    YaleLockClient,
    scan_locks,
)
from yalelink.secure_client import (  # noqa: E402
    HandshakeRejected,
    SecureLockError,
    YaleSecureClient,
)
from bleak.exc import BleakError  # noqa: E402

DEFAULT_KEY_PATH = Path(os.environ.get("YALELINK_KEY_FILE", Path.home() / ".config" / "yalelink" / "key"))
DEFAULT_SKR_PATH = Path(os.environ.get("YALELINK_SKR_FILE", Path.home() / ".config" / "yalelink" / "skr"))
LOG = logging.getLogger("yalelink")


# --------------------------------------------------------------------------- key storage
def load_key(path: Path) -> str:
    if not path.exists():
        raise SystemExit(
            f"Key file {path} not found.\n"
            "Run `register` (lock in registration mode) or `recover-key` first; see README.md."
        )
    return p.normalize_product_info(path.read_text().strip())


def save_key(path: Path, key: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(p.normalize_product_info(key) + "\n")
    print(f"Saved product key to {path} ({localaddr.protect(path)}). Do NOT commit this file.")


def load_skr(path: Path) -> bytes:
    """Load the 32-byte long-term BLE_Main key (SKr) saved at registration."""
    if not path.exists():
        raise SystemExit(
            f"SKr file {path} not found.\n"
            "This lock uses the built-in BLE_Main module: run `register` with the lock in\n"
            "REGISTRATION mode first (see BLE_MAIN_PROTOCOL.md)."
        )
    raw = bytes.fromhex(p.normalize_hex(path.read_text().strip()))
    if len(raw) != 32:
        raise SystemExit(f"SKr file {path} must contain exactly 32 bytes (64 hex chars)")
    return raw


def save_skr(path: Path, skr: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(skr.hex().upper() + "\n")
    print(f"Saved SKr to {path} ({localaddr.protect(path)}). Do NOT commit this file.")


# --------------------------------------------------------------------------- commands
async def cmd_scan(args: argparse.Namespace) -> int:
    print(f"Scanning for {args.timeout}s...")
    found = await scan_locks(timeout=args.timeout)
    if not found:
        print("No iRevo locks found. Make sure the lock is awake (touch keypad) and Bluetooth is on.")
        return 1
    for device, adv in found:
        print(f"\n{device.name or '(unknown)'}  address={device.address}  rssi={adv.rssi}")
        print(f"  service uuids : {', '.join(adv.service_uuids) or '(none)'}")
        for cid, data in (adv.manufacturer_data or {}).items():
            print(f"  manufacturer  : {cid:04x} {bytes(data).hex().upper()}")
        rec = p.parse_scan_record(adv.manufacturer_data or {})
        if rec:
            mode = "REGISTRATION" if rec.is_registration_mode else "NORMAL"
            print(f"  scan record   : bd={rec.bd_address} mode={mode} registered={rec.registration_count}")
        # BLE_Main (built-in module): the state lives in the advertised service UUID.
        for u in adv.service_uuids or []:
            a = sec.parse_advertising_uuid(u)
            if a is None:
                continue
            # Advert-UUID mode values (not the beacon MODE_* enum): 10 NORMAL,
            # 11 BRIDGE-REG, 12 REGISTRATION, 15 MASTER-CONFIG.
            mode_name = {
                sec.ADVT_MODE_NORMAL: "NORMAL",
                sec.MODE_NORMAL: "BRIDGE-REG",  # 0x11 in the advert = bridge registration
                sec.ADVT_MODE_REGISTRATION: "REGISTRATION",
                sec.ADVT_MODE_MASTER_CONFIG: "MASTER-CONFIG",
            }.get(a.mode, f"{a.mode:02X}")
            print(
                f"  BLE_Main advt : bd={a.bd_address} mode={a.mode:02X} ({mode_name}) "
                f"source={a.source:02X} alarm={a.alarm} fw={a.module_version}"
            )
            print("  → this lock uses the secure BLE_Main dialect: use `register-secure` (lock in REGISTRATION mode) then `unlock --dialect secure`.")
            break
    return 0


async def cmd_info(args: argparse.Namespace) -> int:
    client = YaleLockClient(
        args.address,
        product_info=args.key or "0000000000000000",
        controller_address=controller_address(),
        on_frame=lambda f, d: print(f"  {d} {f}"),
    )
    print(f"Connecting to {args.address} ...")
    try:
        device = await client.find_device(timeout=args.timeout)
        print(f"Found {device.name or '(unknown)'} ({device.address})")
        # Connect without locating characteristics first so we can always
        # dump the raw GATT table (useful when UUIDs differ from the spec).
        from bleak import BleakClient  # noqa: PLC0415

        raw = BleakClient(device)
        await asyncio.wait_for(raw.connect(), timeout=args.timeout)
        print(f"Connected={raw.is_connected}. GATT services:")
        try:
            for svc in raw.services:
                print(f"  service {svc.uuid}")
                for ch in svc.characteristics:
                    props = ",".join(
                        k
                        for k, v in (
                            ("notify", "notify" in ch.properties),
                            ("indicate", "indicate" in ch.properties),
                            ("write", "write" in ch.properties),
                            ("write-nr", "write-without-response" in ch.properties),
                            ("read", "read" in ch.properties),
                        )
                        if v
                    )
                    print(f"    {ch.uuid}  handle={ch.handle} [{props}]")
        finally:
            await raw.disconnect()

        # Now run the real handshake through the client.
        await client.connect_device(device, timeout=args.timeout)
        print("Handshake observed. Connection data:")
        if client.connection_data:
            cd = client.connection_data
            print(
                f"  mode={'REGISTRATION' if cd.is_registration_mode else 'NORMAL'} "
                f"protocol={cd.protocol_type} bridge={cd.bridge_provisioned} "
                f"linkSec={cd.link_security:02X} connTime={cd.connection_time} "
                f"bd={cd.bd_address} available={cd.lock_available}"
            )
        return 0
    finally:
        await client.disconnect()


async def cmd_register(args: argparse.Namespace) -> int:
    """Capture the productInfo key by putting the lock into registration mode.

    This is the lock's own "add a phone" flow: the lock hands the key to
    whichever phone completes the 0x70 -> 0x73 handshake while in
    REGISTRATION mode.  Only do this on a lock you own.
    """
    client = YaleLockClient(
        args.address,
        product_info="0000000000000000",
        controller_address=controller_address(),
        on_frame=lambda f, d: print(f"  {f}"),
    )
    key: Optional[str] = None
    done: asyncio.Future = asyncio.get_running_loop().create_future()  # type: ignore[type-var]

    orig = client._handle_frame

    def hook(frame: p.Frame) -> None:
        nonlocal key
        if frame.event == p.EVENT_ENCKEY and frame.source == p.SOURCE_MODULE_EVENT:
            key = p.normalize_product_info(frame.data.hex())
            print(f"  <- 0x73 ENCKEY  product key = {key}")
            asyncio.ensure_future(_finish(frame))
            return
        orig(frame)

    async def _finish(frame: p.Frame) -> None:
        try:
            await client._write(p.EVENT_ENCKEY, p.SOURCE_SMARTPHONE_ACK, frame.count, b"", channel="ack")
            await client._write(p.EVENT_REGISTER_COMPLETE, p.SOURCE_SMARTPHONE_EVENT, client._next_count(), b"", channel="event")
            print("  -> 0x61 REGISTER_COMPLETE sent")
        finally:
            if not done.done():
                done.set_result(None)

    client._handle_frame = hook  # type: ignore[method-assign]
    print(f"Connecting to {args.address} (lock must be in REGISTRATION mode) ...")
    try:
        device = await client.find_device(timeout=args.timeout)
        await client.connect_device(device)
        await asyncio.wait_for(done, timeout=20.0)
    finally:
        await client.disconnect()
    if not key:
        print("No 0x73 ENCKEY received. Is the lock in registration mode?")
        return 1
    save_key(Path(args.key_file), key)
    return 0


def cmd_recover_key(args: argparse.Namespace) -> int:
    challenge = bytes.fromhex(p.normalize_hex(args.challenge))
    response = bytes.fromhex(p.normalize_hex(args.response))
    key = p.recover_product_info(challenge, response)
    # Verify by re-encoding.
    if p.encode_auth_counter(challenge, key) != response:
        print("Recovered key does not reproduce the response; check the captured pair.")
        return 1
    print(f"Recovered product key: {key}")
    if getattr(args, "save", False):
        save_key(Path(args.key_file), key)
    else:
        print("(pass --save to write it to the key file)")
    return 0


async def _with_session(args: argparse.Namespace, operation) -> int:
    key = args.key or load_key(Path(args.key_file))
    client = YaleLockClient(
        args.address,
        product_info=key,
        controller_address=controller_address(),
        on_frame=(lambda f, d: print(f"  {d} {f}")) if args.verbose else None,
    )
    try:
        await client.connect(timeout=args.timeout)
        return await operation(client)
    except LockBusyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    except AuthFailedError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 4
    except LockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except asyncio.TimeoutError:
        print("ERROR: timed out talking to the lock (out of range, or busy with another client).", file=sys.stderr)
        return 2
    finally:
        await client.disconnect()


async def cmd_status(args: argparse.Namespace) -> int:
    if args.dialect == "secure":
        return await _secure_session(args, _secure_status)
    async def op(client: YaleLockClient) -> int:
        locked = await client.get_lock_status()
        print("LOCKED" if locked else "UNLOCKED")
        return 0

    return await _with_session(args, op)


async def cmd_unlock(args: argparse.Namespace) -> int:
    return await _lock_cmd(args, unlock=True)


async def cmd_lock(args: argparse.Namespace) -> int:
    return await _lock_cmd(args, unlock=False)


# --------------------------------------------------------------------------- BLE_Main (secure)
def _print_frame(direction: str, hexstr: str) -> None:
    line = f"  [{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {direction} {hexstr}"
    # Only print(): with --log-file the stdout _Tee mirrors it into the file, so
    # writing _FRAME_LOG here as well would duplicate every line.
    print(line)


_FRAME_LOG = None  # set by --log-file: tee every frame + DIAG line to a file


class _Tee:
    """stdout tee so that ``print()`` output (frames, DRY RUN dumps) lands in the log too."""

    def __init__(self, stream, mirror) -> None:
        self._stream = stream
        self._mirror = mirror

    def write(self, s) -> int:
        self._stream.write(s)
        self._mirror.write(s)
        return len(s)

    def flush(self) -> None:
        self._stream.flush()
        self._mirror.flush()

    def isatty(self) -> bool:
        return getattr(self._stream, "isatty", lambda: False)()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _open_frame_log(path: str) -> None:
    global _FRAME_LOG
    _FRAME_LOG = open(path, "a", encoding="utf-8", buffering=1)
    _FRAME_LOG.write(f"\n===== {datetime.now().isoformat(timespec='seconds')} =====\n")
    sys.stdout = _Tee(sys.__stdout__, _FRAME_LOG)  # type: ignore[assignment]
    sys.stderr = _Tee(sys.__stderr__, _FRAME_LOG)  # type: ignore[assignment]
    # Also mirror our own logger's INFO/DEBUG lines (frame log + scan decisions).
    h = logging.StreamHandler(_FRAME_LOG)
    h.setLevel(logging.DEBUG)
    h.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logging.getLogger("yalelink").addHandler(h)


async def cmd_register_secure(args: argparse.Namespace) -> int:
    """Register this machine as a new phone on a BLE_Main lock (lock must be in REGISTRATION mode).

    Generates a fresh Curve25519 key pair, runs the ECDH + legacy 0x72/0x70/0x73
    handshake, and stores the resulting long-term key (SKr = SKc) for future
    normal-mode sessions.  Only do this on a lock you own.
    """
    client = YaleSecureClient(
        args.address,
        controller_address=controller_address(),
        product_info=args.key,  # 0x72 challenge needs the productInfo key (optional for some firmware)
        on_frame=_print_frame if args.verbose else None,
        key_index=getattr(args, "key_index", None),
        linger=getattr(args, "linger", 10.0),
    )
    print(f"Connecting to {args.address or 'iRe_PK'} (lock must be in REGISTRATION mode) ...")
    print("Still scanning for up to 60 s — if the lock is not in REGISTRATION mode yet,")
    print("hold its registration button until it beeps now; this command will pick it up.")
    try:
        await client.connect(timeout=args.timeout, registration=True)
    except SecureLockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except asyncio.TimeoutError:
        print(
            "ERROR: the lock was found (it is advertising) but the Bluetooth stack never completed\n"
            "       the connection within the timeout. Usually the lock stopped advertising between the\n"
            "       scan and the connect (registration window closed) or the signal is too weak (-85 or\n"
            "       worse). Wake the keypad, hold the registration button again, and retry right away.",
            file=sys.stderr,
        )
        return 2
    except BleakError as exc:
        print(
            f"ERROR: could not connect over Bluetooth after retrying ({exc}).\n"
            "       Walk closer to the lock, wake it (touch the keypad), confirm `scan` still shows\n"
            "       mode=12, then retry — the lock sleeps between advertisements in registration mode.",
            file=sys.stderr,
        )
        return 2
    finally:
        await client.disconnect()
    skr = client.new_skr
    if skr is None:
        print("Registration did not complete (no 0x73 provision received).", file=sys.stderr)
        return 1
    print(f"Registered as key index {client.registered_key_index}. Lock BD address {client.lock_bd_address}.")
    if client.already_registered:
        print(
            "WARNING: the lock reported an already-registered phone slot for this address "
            "(the Yale Link app warns 'already registered phone' in this case).",
            file=sys.stderr,
        )
    save_skr(Path(args.skr_file), skr)
    # The lock's credential slot is keyed on the address inside the pre-auth
    # frame, so freeze it now: a later `system_profiler` failure (or a platform
    # without it) would otherwise hand normal mode a different (random) address
    # and the SKr would not fit.
    addr_file = localaddr.remember(client.controller_address)
    print(f"Phone address used for this slot: {localaddr.format_address(client.controller_address)}")
    print(f"Saved it to {addr_file} ({localaddr.protect(addr_file)}) — normal mode must present the same one.")
    print("\nNow verify the lock actually stored it (the only trustworthy check):")
    print("  python yale_unlock.py phones --dialect secure")
    return 0


async def cmd_phones(args: argparse.Namespace) -> int:
    """Ask the lock which phone addresses it actually has credentials for.

    The only trustworthy answer to "did my registration take?": ``_BC`` makes
    the lock list its stored slots.
    """
    return await _secure_session(
        args, lambda client: _cmd_phones_inner(client)
    )


async def _cmd_phones_inner(client: YaleSecureClient) -> int:
    entries = await client.get_saved_phone_addresses()
    if not entries:
        print("The lock reports NO stored phone credentials.", file=sys.stderr)
        return 1
    print(f"Lock knows {len(entries)} phone slot(s) (lock BD {client.lock_bd_address}):")
    ours = client.controller_address
    for slot, addr in entries:
        mark = "  <-- this machine" if addr == ours else ""
        print(f"  slot {slot}  {localaddr.format_address(addr)}{mark}")
    if not any(addr == ours for _slot, addr in entries):
        print(
            f"\nThis machine ({localaddr.format_address(ours)}) is NOT among them, so the lock "
            "does not have our key. Register again with the lock in REGISTRATION mode.",
            file=sys.stderr,
        )
        return 1
    return 0


async def cmd_phone_address(args: argparse.Namespace) -> int:
    """Show or override the phone address presented to the lock."""
    if args.address:
        saved = localaddr.remember(args.address)
        print(f"Phone address set to {localaddr.format_address(localaddr.controller_address())}")
        print(f"Saved to {saved} ({localaddr.protect(saved)}).")
        print("If the lock was registered with a different address, run register-secure again.")
        return 0
    current = controller_address()
    print(f"Phone address : {localaddr.format_address(current)}")
    print(f"Compact form  : {current}")
    print(f"Source        : {os.environ.get('YALELINK_CONTROLLER_ADDRESS') or localaddr.DEFAULT_ADDR_FILE}")
    return 0


async def _secure_session(args: argparse.Namespace, operation) -> int:
    skr = load_skr(Path(args.skr_file))
    proof = getattr(args, "proof", None)
    if proof is not None:
        proof = proof.strip().lower()
        if proof not in ("skc", "skr", "ekc", "ekr", "raw", "skr-ecdh") and not (
            len(proof) == 8 and all(c in "0123456789abcdef" for c in proof)
        ) and not proof.startswith("priv:"):
            print("ERROR: --proof must be skc/skr/ekc/ekr/raw/skr-ecdh, priv:<64 hex> or exactly 8 hex chars", file=sys.stderr)
            return 2
    eph_priv: Optional[bytes] = None
    eph = getattr(args, "ephemeral_priv", None)
    if eph:
        try:
            eph_priv = bytes.fromhex(eph.strip().lower())
            if len(eph_priv) != 32:
                raise ValueError
        except ValueError:
            print("ERROR: --ephemeral-priv must be exactly 64 hex chars (32 bytes)", file=sys.stderr)
            return 2
    client = YaleSecureClient(
        args.address,
        skr=skr,
        controller_address=p.compact_address(args.phone_addr) if getattr(args, "phone_addr", None) else controller_address(),
        on_frame=_print_frame if args.verbose else None,
        proof_override=proof,
        ephemeral_priv=eph_priv,
    )
    try:
        if args.verbose:
            print("Scanning for the lock in NORMAL mode (mode=10); if it just finished registering it may")
            print("sit in MASTER-CONFIG (mode=15) for ~20 s first — this command waits for it.")
        await client.connect(timeout=args.timeout)
        if not client.authenticated:
            print("ERROR: lock did not accept authentication.", file=sys.stderr)
            return 4
        return await operation(client)
    except HandshakeRejected as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 4
    except SecureLockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except BleakError as exc:
        print(f"ERROR: Bluetooth connection failed after retrying ({exc}). Move closer and retry.", file=sys.stderr)
        return 2
    except asyncio.TimeoutError:
        print("ERROR: timed out talking to the lock (out of range, busy, or wrong SKr).", file=sys.stderr)
        return 2
    finally:
        await client.disconnect()


async def _secure_status(client: YaleSecureClient) -> int:
    locked = await client.get_lock_status()
    print("LOCKED" if locked else "UNLOCKED")
    return 0


async def _secure_lock_cmd(args: argparse.Namespace, *, unlock: bool) -> int:
    if args.dry_run:
        skr = load_skr(Path(args.skr_file))
        ekr = sec.derive_ek(skr)
        model = sec.SecurityModel.for_normal_mode(skr)
        frames = sec.build_secure_frames(model.public_key, sec.PT_PUBLIC_KEY, ekr)
        print("DRY RUN — nothing will be written to the lock.")
        print(f"SKr             : {skr.hex().upper()[:16]}...")
        print(f"EKr             : {ekr.hex().upper()}")
        print(f"our pubkey      : {model.public_key.hex().upper()}")
        print(f"first PT_01 frame: {frames[0].to_bytes().hex().upper()}")
        legacy = p.build_frame(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 0x01, bytes([p.LOCK_COMMAND_UNLOCK if unlock else p.LOCK_COMMAND_LOCK]))
        print(f"{'unlock' if unlock else 'lock'} legacy     : {legacy.hex().upper()}  (sent inside PT_05, AES-ECB with EKc)")
        return 0

    async def op(client: YaleSecureClient) -> int:
        before = await client.get_lock_status()
        print(f"Before: {'LOCKED' if before else 'UNLOCKED'}")
        moved = await client.set_lock_state(unlock is False)
        after = await client.get_lock_status()
        print(f"After : {'LOCKED' if after else 'UNLOCKED'}  ({'ok' if moved else 'bolt did not move'})")
        if not moved:
            print(
                "The lock accepted the command but never reported the new state — "
                "check for a jammed bolt, inner force-lock, or low battery.",
                file=sys.stderr,
            )
        return 0 if moved else 5

    return await _secure_session(args, op)


async def _lock_cmd(args: argparse.Namespace, *, unlock: bool) -> int:
    if args.dialect == "secure":
        return await _secure_lock_cmd(args, unlock=unlock)
    command = p.LOCK_COMMAND_UNLOCK if unlock else p.LOCK_COMMAND_LOCK

    if args.dry_run:
        key = args.key or load_key(Path(args.key_file))
        print("DRY RUN - nothing will be written to the lock.")
        print(f"product key     : {key[:12]}{'...' if len(key) > 12 else ''}")
        print("auth response   : 72 A1 <count> 0C <challenge + key, 12 bytes> <ck>")
        frame = p.build_frame(p.EVENT_LOCK_OPERATION, p.SOURCE_SMARTPHONE_EVENT, 0x03, bytes([command]))
        print(f"{'unlock' if unlock else 'lock'} frame   : {frame.hex().upper()}")
        return 0

    async def op(client: YaleLockClient) -> int:
        before = await client.get_lock_status()
        print(f"Before: {'LOCKED' if before else 'UNLOCKED'}")
        ok = await (client.unlock() if unlock else client.lock())
        after = await client.get_lock_status()
        print(f"After : {'LOCKED' if after else 'UNLOCKED'}  ({'ok' if ok else 'no ack'})")
        return 0 if (ok and after == (not unlock)) else 5

    return await _with_session(args, op)


# --------------------------------------------------------------------------- entry
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-v", "--verbose", action="store_true", help="log every frame and scan decision (bleak stays at WARNING)")
    parser.add_argument("--ble-debug", action="store_true", help="also log bleak's Bluetooth backend internals (very noisy; needs -v)")
    parser.add_argument(
        "--diag-secrets",
        action="store_true",
        help="DIAGNOSTIC: also log the ephemeral private key and derived session keys "
        "(equivalent to YALELINK_DIAG_SECRETS=1). Anyone holding that log can impersonate "
        "this machine on the lock — use it only for offline protocol work, never attach the output to a bug report",
    )
    parser.add_argument(
        "--log-file",
        help="tee every frame and yalelink log line to this file as well (append) — use for registration/unlock so nothing scrolls away. "
        "The file contains session frames; add YALELINK_DIAG_SECRETS=1 only if you also need the session keys, and never paste either into an issue",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--address", default=os.environ.get("YALELINK_ADDRESS"), help="lock MAC (AA:BB:CC:DD:EE:FF) or bleak address")
        sp.add_argument(
            "--phone-addr",
            default=None,
            help="DIAGNOSTIC: present this phone BD address in the pre-auth frame instead of the saved one "
            "(12 hex chars). The lock picks the SKr slot by this address.",
        )
        sp.add_argument("--timeout", type=float, default=20.0)
        sp.add_argument("--key", help="product key hex (12 or 16 chars); overrides --key-file")
        sp.add_argument("--key-file", default=str(DEFAULT_KEY_PATH))
        sp.add_argument(
            "--dialect",
            choices=("legacy", "secure"),
            default=os.environ.get("YALELINK_DIALECT", "legacy"),
            help="legacy = iRevo FFE1/FFE3 plug-in module; secure = built-in BLE_Main (YMI70). Default: legacy.",
        )
        sp.add_argument("--skr-file", default=str(DEFAULT_SKR_PATH), help="BLE_Main long-term key file (from register)")
        sp.add_argument(
            "--proof",
            help="DIAGNOSTIC: override the PT_03 proof instead of CRC32(SKc). "
            "skc|skr|ekc|ekr|raw|skr-ecdh (raw = unhashed X25519 output; skr-ecdh = "
            "CRC32(SHA256(X25519(SKr, lock_pub)))) or 8 literal hex chars. "
            "Each rejected attempt locks the lock out for 3 minutes — use only to probe the firmware.",
        )
        sp.add_argument(
            "--ephemeral-priv",
            help="DIAGNOSTIC: force the phone's ephemeral X25519 private key (64 hex chars) "
            "instead of a fresh random one — e.g. reuse the registration-time key to test "
            "whether the lock pinned that public key.",
        )

    s = sub.add_parser("scan", help="list nearby iRevo locks")
    s.add_argument("--timeout", type=float, default=8.0)
    s.set_defaults(func=cmd_scan)

    for name, fn, hlp in (
        ("info", cmd_info, "connect and dump GATT + connection data"),
        ("register", cmd_register, "capture the product key (lock must be in registration mode)"),
        ("status", cmd_status, "query locked/unlocked"),
        ("unlock", cmd_unlock, "unlock the door"),
        ("lock", cmd_lock, "lock the door"),
    ):
        sp = sub.add_parser(name, help=hlp)
        common(sp)
        if name in ("unlock", "lock"):
            sp.add_argument("--dry-run", action="store_true", help="print the frames without writing")
        sp.set_defaults(func=fn)

    sp = sub.add_parser(
        "register-secure",
        help="BLE_Main: register this machine as a phone (lock must be in REGISTRATION mode); saves SKr",
    )
    common(sp)
    sp.add_argument(
        "--key-index",
        type=lambda x: int(x, 0),
        default=None,
        help="DIAGNOSTIC: value echoed in the _73 ACK (default: regCount+1). The app sends its local DB max+1 (=1 on a fresh install).",
    )
    sp.add_argument(
        "--linger",
        type=float,
        default=10.0,
        help="Stay connected this many seconds after `_73` before disconnecting (default 10, like the "
        "app's 'complete' animation; the lock may need that time to persist the slot). Use 0 to close immediately.",
    )
    sp.set_defaults(func=cmd_register_secure)

    sp = sub.add_parser(
        "phones",
        help="ask the lock which phone addresses it has credentials for (proves whether registration took)",
    )
    common(sp)
    sp.set_defaults(func=cmd_phones)

    sp = sub.add_parser(
        "phone-address",
        help="show or set the address this machine presents to the lock (must match the one used at registration)",
    )
    sp.add_argument("address", nargs="?", help="12 hex chars or AA:BB:CC:DD:EE:FF; omit to show the current value")
    sp.set_defaults(func=cmd_phone_address)

    sp = sub.add_parser("recover-key", help="derive key from a captured 0x72 challenge/response pair")
    sp.add_argument("--challenge", required=True, help="12-byte challenge hex from the lock")
    sp.add_argument("--response", required=True, help="12-byte response hex sent by the phone")
    sp.add_argument("--key-file", default=str(DEFAULT_KEY_PATH))
    sp.add_argument("--save", action="store_true", help="write the key to --key-file (default: print only)")
    sp.set_defaults(func=cmd_recover_key)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "diag_secrets", False):
        # Same switch as YALELINK_DIAG_SECRETS=1; read by secure_client.
        os.environ["YALELINK_DIAG_SECRETS"] = "1"
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    if args.verbose and not getattr(args, "ble_debug", False):
        # bleak's backend (CoreBluetooth, WinRT, BlueZ) logs one DEBUG line per advertisement.
        # At 40+ devices × several adverts/second that is several hundred lines
        # per scan, which scrolls our own INFO lines ("Lock not found yet",
        # "Connect attempt failed", …) off the terminal before anyone reads
        # them.  Keep bleak at WARNING unless the user explicitly asks for it.
        logging.getLogger("bleak").setLevel(logging.WARNING)
    if getattr(args, "log_file", None):
        _open_frame_log(args.log_file)
    fn = args.func
    if asyncio.iscoroutinefunction(fn):
        return asyncio.run(fn(args))
    return fn(args)


if __name__ == "__main__":
    sys.exit(main())
