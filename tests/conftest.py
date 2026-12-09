"""Shared test helpers.

``fake_scanner`` replaces ``bleak.BleakScanner`` with an object that replays a
fixed set of advertisements through the detection callback as soon as
``start()`` is awaited — the same shape the real CoreBluetooth backend uses.
This lets ``find_device`` be tested for its *early-exit* behaviour (connect on
the first matching advert, like the Android app) without a radio.
"""

from __future__ import annotations

import asyncio

import pytest


@pytest.fixture(scope="session", autouse=True)
def _no_real_dotenv(tmp_path_factory) -> None:
    """Keep a developer's real ``.env`` and shell out of the whole test run.

    ``yale_server`` calls ``load_dotenv()`` when it is imported, and that writes
    every key from ``<repo>/.env`` into ``os.environ``.  Whichever test module
    is imported first therefore decides the environment for the rest of the
    run: a real token, address and dialect then leak into later tests and into
    the child processes the server tests start, which build their environment
    from ``os.environ``.  Pointing the reader at a file that does not exist
    makes the run depend only on what each test sets itself.
    """
    import os

    for name in [n for n in os.environ if n.startswith("YALELINK_")]:
        os.environ.pop(name, None)
    os.environ["YALELINK_ENV_FILE"] = str(tmp_path_factory.mktemp("no-dotenv") / "no-such.env")


# --- synthetic identifiers used by every test fixture ----------------------
# These are made-up values.  Real lock / phone addresses must never be
# committed: a MAC is a permanent hardware identifier and, combined with the
# household's phone addresses, it fingerprints one specific door.
#
# Never commit any of these shapes:
#   * a Bluetooth MAC  — ``([0-9A-F]{2}:){5}[0-9A-F]{2}``
#   * a CoreBluetooth UUID from ``yale_unlock.py scan`` (macOS assigns one per
#     Mac+lock pair; it is a stable local identifier)
#   * a 64-hex ``SKr`` or any ``DIAG our_priv`` / ``DIAG SKc`` line from ``-v``
# ``tools/check_repo_hygiene.py`` enforces this on every tracked file in CI.
LOCK_BD = "C0FFEE123456"        # sample lock BD address
PHONE_BD = "BEEF00AABBCC"       # sample phone (Android app) BD address
LOCAL_BD = "0BADCAFE1234"       # sample address this machine registers with
LOCK_UUID = "5EC0DE00-0000-0000-0000-000000AAAA00"  # sample CoreBluetooth UUID


class FakeDev:
    def __init__(self, address: str, name: str = "iRe_PK"):
        self.address = address
        self.name = name


class FakeAdv:
    def __init__(self, uuid: str | None, rssi: int = -62, name: str | None = None):
        self.service_uuids = [uuid] if uuid else []
        self.manufacturer_data = {}
        self.rssi = rssi
        self.local_name = name


def lock_uuid(mode: int, bd: str = LOCK_BD, version: int = 0x30) -> str:
    """Build the 128-bit state-in-UUID advert the lock broadcasts."""
    compact = f"FFE0{bd}{mode:02X}00" + "000000AA" + f"{version:02X}" + "0000"
    return f"{compact[0:8]}-{compact[8:12]}-{compact[12:16]}-{compact[16:20]}-{compact[20:32]}"


@pytest.fixture
def fake_scanner(monkeypatch):
    """Install a fake BleakScanner; call the returned function to queue adverts."""

    import yalelink.secure_client as sc

    queued: list[tuple[FakeDev, FakeAdv]] = []
    instances: list[_FakeScanner] = []

    class _FakeScanner:
        def __init__(self, detection_callback, *a, **kw):
            self.cb = detection_callback
            self.stopped = False
            instances.append(self)

        async def start(self):
            # Deliver on the next loop iteration so the awaiting coroutine is
            # already parked on the future, exactly like a real advert.
            for d, adv in list(queued):
                asyncio.get_running_loop().call_soon(self.cb, d, adv)

        async def stop(self):
            self.stopped = True

    monkeypatch.setattr(sc, "BleakScanner", _FakeScanner)

    def _queue(*pairs):
        queued.extend(pairs)

    _queue.instances = instances  # type: ignore[attr-defined]
    return _queue
