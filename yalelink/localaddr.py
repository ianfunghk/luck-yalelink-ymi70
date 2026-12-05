"""This machine's Bluetooth identity, as the lock sees it.

The YMI70 stores one key slot per *phone address*.  Two messages carry it:

* normal-mode pre-auth: ``00 00 11 <addr(6)> 31`` — written before the lock
  will answer with its beacon;
* the ``_70`` connection ACK payload: ``00 <addr(6)>``.

Android has ``BluetoothAdapter.getAddress()`` (and falls back to the Wi-Fi MAC,
then to a random value it stores forever — see ``LauncherActivity``).  macOS
exposes no controller MAC at all, and neither does Windows or Linux through
bleak, so we do what the app does in its last resort: generate a random
6-byte address once and persist it, because the lock keys our slot on it.
``00:00:00:00:00:00`` must never be used — the app explicitly regenerates
while the value contains ``000000``.
"""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path

from .protocol import ProtocolError, compact_address

DEFAULT_ADDR_FILE = Path.home() / ".config" / "yalelink" / "phone_address"


def _is_usable(compact: str) -> bool:
    return len(compact) == 12 and "000000" not in compact


def _from_env() -> str | None:
    raw = os.environ.get("YALELINK_CONTROLLER_ADDRESS")
    if not raw:
        return None
    return compact_address(raw).upper()


def _from_file(path: Path) -> str | None:
    if not path.exists():
        return None
    try:
        stored = compact_address(path.read_text().strip()).upper()
    except ProtocolError:
        return None
    return stored if _is_usable(stored) else None


def _from_system_profiler() -> str | None:
    """macOS sometimes reports a real address; usually it reports nothing.

    ``system_profiler`` only exists on macOS.  On Windows and Linux this
    returns ``None`` straight away, so ``controller_address`` falls through to
    the generated, persisted address instead of spawning a missing binary.
    """
    if platform.system() != "Darwin":
        return None
    try:
        out = subprocess.check_output(
            ["system_profiler", "SPBluetoothDataType"], text=True, timeout=5
        )
    except Exception:  # noqa: BLE001
        return None
    for line in out.splitlines():
        if "Address:" not in line:
            continue
        try:
            found = compact_address(line.split("Address:", 1)[1].strip()).upper()
        except ProtocolError:
            continue
        if _is_usable(found):
            return found
    return None


def protect(path: Path) -> str:
    """Make a key file owner-only where the OS supports it; describe the result.

    POSIX: ``chmod 0600``.  Windows has no POSIX mode bits — ``os.chmod`` there
    only toggles the read-only attribute — so the file is left to the user-profile
    ACL that ``~/.config`` already carries, and the caller prints that instead of
    claiming ``0600``.
    """
    if os.name == "posix":
        os.chmod(path, 0o600)
        return "mode 0600"
    return "protected by your user profile permissions; this OS has no POSIX mode bits"


def _generate(path: Path) -> str:
    raw = os.urandom(6).hex().upper()
    while not _is_usable(raw):  # LauncherActivity regenerates while it has 000000
        raw = os.urandom(6).hex().upper()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(raw + "\n")
    protect(path)
    return raw


def controller_address(path: Path | None = None) -> str:
    """Return a stable 12-hex-char local address (no separators).

    Order: ``$YALELINK_CONTROLLER_ADDRESS`` → ``$YALELINK_PHONE_ADDR_FILE`` →
    persisted file → ``system_profiler`` → freshly generated + persisted.
    """
    env = _from_env()
    if env is not None:
        return env
    addr_file = Path(os.environ.get("YALELINK_PHONE_ADDR_FILE") or path or DEFAULT_ADDR_FILE)
    stored = _from_file(addr_file)
    if stored is not None:
        return stored
    system = _from_system_profiler()
    if system is not None:
        return system
    return _generate(addr_file)


def remember(compact: str, path: Path | None = None) -> Path:
    """Persist the address this machine registered with.

    The lock keys our credential slot on the address carried by the pre-auth
    frame, so a later session MUST present the same one.  ``system_profiler``
    is flaky on macOS (it reports the controller MAC only sometimes), which is
    exactly how a registration could otherwise be lost: register with a real
    MAC, then unlock with a freshly generated random one.
    """
    addr_file = Path(os.environ.get("YALELINK_PHONE_ADDR_FILE") or path or DEFAULT_ADDR_FILE)
    value = compact_address(compact).upper()
    if not _is_usable(value):
        raise ProtocolError(f"refusing to remember unusable phone address {value!r}")
    addr_file.parent.mkdir(parents=True, exist_ok=True)
    addr_file.write_text(value + "\n")
    protect(addr_file)
    return addr_file


def format_address(compact: str) -> str:
    """``AABBCCDDEEFF`` → ``AA:BB:CC:DD:EE:FF``."""
    return ":".join(compact[i : i + 2] for i in range(0, 12, 2))
