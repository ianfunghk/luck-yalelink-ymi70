#!/usr/bin/env python3
"""Remote unlock server: exposes the lock over HTTPS/Tailscale with token auth.

Design:
    * stdlib http.server (no extra deps), runs in the background on the machine
      (macOS, Windows or Linux) that stays within Bluetooth range of the lock.
    * Two ways to unlock:
        1. Permanent admin token  -> POST /unlock            (for your own phone/shortcuts)
        2. One-time guest links   -> GET  /g/<one-time-code> (expires after N minutes)
    * All BLE work is serialised through a single asyncio lock: the lock only
      accepts one BLE client at a time, and concurrent sessions cause "all-bad".
    * Rate limited (default 1 unlock / 20 s) and every attempt is logged.

Environment / flags (environment variables, or a ``.env`` file in the project
root — see ``yalelink/dotenv.py``; the environment always wins):
    YALELINK_ADDRESS   lock address (macOS CoreBluetooth UUID or MAC)
    YALELINK_DIALECT   legacy (default: iRevo plug-in module) | secure (YMI70 built-in BLE_Main)
    YALELINK_KEY_FILE  path to product key (legacy dialect; default ~/.config/yalelink/key)
    YALELINK_SKR_FILE  path to long-term SKr (secure dialect; default ~/.config/yalelink/skr)
    YALELINK_TOKEN     admin token; required (the server refuses to start without it)
    YALELINK_PORT      default 8787
    YALELINK_BIND      default 127.0.0.1 (put Tailscale/proxy in front); use
                       0.0.0.0 only behind an authenticated tunnel.
    YALELINK_BLE_TIMEOUT  max seconds one HTTP request waits on the Bluetooth
                       path before answering 504 (default 240).  Raise it only
                       if you also raise YALELINK_CONNECT_TIMEOUT.
    YALELINK_KEY_MODE  server (default) | client.  ``server``: this machine holds the
                       SKr and the bridge web app only sends commands.
                       ``client`` (SKr on the phone, this machine relays frames)
                       is not implemented yet; the server refuses to start.
    YALELINK_API_CORS_ORIGINS
                       comma-separated list of origins allowed to call the JSON
                       API from a browser (e.g. ``https://me.github.io``).
                       Empty (default) = no CORS headers, so only same-origin
                       pages and non-browser clients work.  ``*`` is refused.

JSON API (used by ``web-bridge/``; every route except ``/api/health`` needs
``Authorization: Bearer <token>``):
    GET  /api/health   no auth — {"ok":true,"server":"yalelink-bridge","version":1,"key_mode":…}
    GET  /api/status   {"ok":true,"locked":true|false}
    POST /api/unlock   {"ok":true,"locked":false}   (502 if the bolt did not move, 429 rate limited)
    POST /api/lock     {"ok":true,"locked":true}

Security notes:
    * Bind to 127.0.0.1 and expose via Tailscale (WireGuard, authenticated) or
      an HTTPS tunnel with its own auth. Do NOT port-forward this directly —
      there is no other network-level guard in this file.
    * Tokens are compared in constant time. Guest codes are single-use.
    * Every interpolated value is HTML-escaped and the request body is capped,
      so the tiny web UI cannot be used for reflected XSS or memory pressure.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import json
import logging
import os
import re
import secrets
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Awaitable, Callable, Optional
from urllib.parse import parse_qs, urlparse
from concurrent.futures import TimeoutError as FuturesTimeoutError

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

# ``.env`` first, so every module-level setting below can come from it.  Values
# already in the environment are never overwritten.
from yalelink.dotenv import load_dotenv  # noqa: E402

load_dotenv()

from yalelink.client import LockBusyError, LockError, YaleLockClient  # noqa: E402
from yalelink.localaddr import controller_address  # noqa: E402
from yalelink.secure_client import (  # noqa: E402
    HandshakeRejected,
    SecureLockError,
    YaleSecureClient,
)
from bleak.exc import BleakError  # noqa: E402

log = logging.getLogger("yalelink.server")

ADDRESS = os.environ.get("YALELINK_ADDRESS")
KEY_FILE = Path(os.environ.get("YALELINK_KEY_FILE", Path.home() / ".config" / "yalelink" / "key"))
SKR_FILE = Path(os.environ.get("YALELINK_SKR_FILE", Path.home() / ".config" / "yalelink" / "skr"))
DIALECT = os.environ.get("YALELINK_DIALECT", "legacy")  # legacy | secure
TOKEN = os.environ.get("YALELINK_TOKEN")
PORT = int(os.environ.get("YALELINK_PORT", "8787"))
BIND = os.environ.get("YALELINK_BIND", "127.0.0.1")
RATE_LIMIT_S = float(os.environ.get("YALELINK_RATE_LIMIT", "20"))
GUEST_TTL_S = int(os.environ.get("YALELINK_GUEST_TTL", str(15 * 60)))

# Where the long-term key lives.  ``server`` (the default and the only mode
# implemented) keeps the SKr on this machine; ``client`` would relay frames for
# a phone that holds the key itself and is refused until it exists.
KEY_MODE = os.environ.get("YALELINK_KEY_MODE", "server").strip().lower() or "server"

# Origins allowed to call the JSON API from a browser.  Kept as a frozenset of
# exact ``scheme://host[:port]`` strings; ``*`` is refused because the API is
# authenticated with a bearer token.
API_VERSION = 1
API_SERVER_NAME = "yalelink-bridge"


def _parse_cors_origins(raw: str) -> frozenset[str]:
    origins = frozenset(o.strip().rstrip("/") for o in raw.split(",") if o.strip())
    if "*" in origins:
        print("[!] YALELINK_API_CORS_ORIGINS must list explicit origins; '*' is not allowed.", file=sys.stderr)
        sys.exit(2)
    return origins


API_CORS_ORIGINS = _parse_cors_origins(os.environ.get("YALELINK_API_CORS_ORIGINS", ""))

# A browser form post is a few hundred bytes; anything larger is not ours.
MAX_BODY_BYTES = 64 * 1024

# Upper bound (seconds) on draining a rejected, unread request body before the
# socket is closed; see ``Handler._close_without_reset``.
LINGER_CLOSE_S = 1.0

# Upper bound on one BLE request as seen from an HTTP handler thread.  The
# worst legitimate case is slow but finite: 60 s scan budget + 3 link attempts
# x 45 s + 15 s handshake + 12 s state poll, i.e. roughly 220 s.  ``_run``
# blocks the handler thread on the asyncio loop, so without a bound a coroutine
# that never returns would pin that thread (and the ``ble_lock``) forever.
# ThreadingHTTPServer spawns a thread per request, so this is a pile-up guard,
# not a deadlock guard.
BLE_REQUEST_TIMEOUT = float(os.environ.get("YALELINK_BLE_TIMEOUT", "240"))

# ``Host`` is echoed into the guest link, so accept only a literal host[:port]
# or a bracketed IPv6 literal. Anything else falls back to BIND:PORT.
HOST_RE = re.compile(r"^(?:[A-Za-z0-9.\-]+|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$")


@dataclass
class GuestCode:
    code: str
    expires_at: float
    label: str = ""
    used: bool = False


class _LockFailure(Exception):
    """Internal: carries ``(message, http_status)`` out of a BLE session."""

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


@dataclass
class ServerState:
    lock_address: str
    product_key: str
    admin_token: str
    skr: Optional[bytes] = None  # BLE_Main long-term key (secure dialect)
    dialect: str = "legacy"  # legacy | secure
    ble_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    guests: dict[str, GuestCode] = field(default_factory=dict)
    last_unlock: float = 0.0
    events: list[dict] = field(default_factory=list)
    dry_run: bool = False

    def log_event(self, kind: str, **kw) -> None:
        ev = {"t": time.time(), "kind": kind, **kw}
        self.events.append(ev)
        if len(self.events) > 500:
            del self.events[:100]
        log.info("%s %s", kind, kw)

    # ----------------------------------------------------------- guest codes
    def new_guest(self, ttl: int, label: str = "") -> GuestCode:
        code = secrets.token_urlsafe(12)
        gc = GuestCode(code=code, expires_at=time.time() + ttl, label=label)
        self.guests[code] = gc
        return gc

    def take_guest(self, code: str) -> Optional[GuestCode]:
        """Atomically consume a valid guest code (used by tests and the
        single-shot path).  Returns ``None`` if unknown, used or expired."""
        gc = self.guests.get(code)
        if gc is None or gc.used or time.time() > gc.expires_at:
            self.guests.pop(code, None)
            return None
        gc.used = True
        self.guests.pop(code, None)
        return gc

    def peek_guest(self, code: str) -> Optional[GuestCode]:
        """Return the guest code *without* consuming it, or ``None``.

        The code is only spent once the unlock it authorises has succeeded
        (see :meth:`consume_guest`).  A visitor whose first tap is rate limited,
        or whose lock was asleep, keeps the link and can simply tap again.
        """
        gc = self.guests.get(code)
        if gc is None:
            return None
        if gc.used or time.time() > gc.expires_at:
            self.guests.pop(code, None)
            return None
        return gc

    def consume_guest(self, code: str) -> bool:
        """Spend the code **after** a successful unlock.  First caller wins:
        a second request that peeked the same code in the meantime gets
        ``False`` and must not run a second unlock."""
        gc = self.guests.pop(code, None)
        if gc is None or gc.used:
            return False
        gc.used = True
        return True

    # --------------------------------------------------------------- unlock
    async def unlock(self, who: str, *, dry_run: Optional[bool] = None) -> tuple[bool, str, int]:
        async with self.ble_lock:
            return await self._unlock_locked(who, dry_run=dry_run)

    async def unlock_guest(self, code: str, who: str) -> tuple[bool, str, int]:
        """Unlock with a guest link; the code is checked and spent under ``ble_lock``.

        The check and the unlock must be one step.  A peek in the HTTP handler
        followed by a later ``consume`` let two requests carrying the same link
        both pass the peek, queue on the lock, and both open the door; the
        second ``consume`` then only decided who got the credit.  Here the
        second request finds the code already gone and answers 410 without
        touching the lock.
        """
        async with self.ble_lock:
            if self.peek_guest(code) is None:
                return False, "link invalid or already used", HTTPStatus.GONE
            ok, msg, status = await self._unlock_locked(who)
            # Only a successful unlock spends the link: a visitor who was rate
            # limited, or whose lock was asleep, keeps it and can tap again.
            if ok and not self.consume_guest(code):
                # Spent by a request that peeked it before this method existed;
                # do not claim the unlock as this link's doing twice.
                self.log_event("guest_double_use_blocked", who=who)
            return ok, msg, status

    async def _unlock_locked(self, who: str, *, dry_run: Optional[bool] = None) -> tuple[bool, str, int]:
        """The body of :meth:`unlock`; the caller holds ``ble_lock``."""
        since = time.time() - self.last_unlock
        if since < RATE_LIMIT_S:
            wait = RATE_LIMIT_S - since
            return False, f"rate limited; retry in {wait:.0f}s", HTTPStatus.TOO_MANY_REQUESTS
        if (dry_run if dry_run is not None else self.dry_run):
            self.last_unlock = time.time()
            self.log_event("unlock", who=who, dry_run=True)
            return True, "dry-run: would unlock", HTTPStatus.OK
        if not ADDRESS and not self.lock_address:
            return False, "lock address not configured", HTTPStatus.INTERNAL_SERVER_ERROR
        if self.dialect == "secure":
            return await self._unlock_secure(who)
        return await self._unlock_legacy(who)

    # ------------------------------------------------------- bridge JSON API
    async def _secure_session(
        self,
        fn: Callable[[YaleSecureClient], Awaitable[tuple[Optional[bool], str]]],
        who: str,
        kind: str,
    ) -> tuple[Optional[bool], str, int]:
        """Connect, authenticate, run ``fn(client)``; map every failure to an HTTP status.

        ``fn`` returns ``(value, "ok")`` on success.  Any exception it raises
        is logged under ``<kind>_failed`` and turned into a 502/504 so the JSON
        API never leaks a traceback to the phone.
        """
        if self.skr is None:
            return None, f"SKr file {SKR_FILE} missing (run `yale_unlock.py register-secure`)", HTTPStatus.INTERNAL_SERVER_ERROR
        client = YaleSecureClient(self.lock_address, skr=self.skr, controller_address=controller_address())
        try:
            await client.connect(timeout=float(os.environ.get("YALELINK_CONNECT_TIMEOUT", "40")))
            if not client.authenticated:
                self.log_event(f"{kind}_failed", who=who, error="auth")
                return None, "lock rejected authentication (SKr no longer valid — re-register)", HTTPStatus.BAD_GATEWAY
            value, msg = await fn(client)
            return value, msg, HTTPStatus.OK
        except _LockFailure as exc:
            return None, exc.message, exc.status
        except (HandshakeRejected, SecureLockError) as exc:
            self.log_event(f"{kind}_failed", who=who, error=str(exc))
            return None, f"lock error: {exc}", HTTPStatus.BAD_GATEWAY
        except BleakError as exc:
            self.log_event(f"{kind}_failed", who=who, error=f"ble: {exc}")
            return None, "Bluetooth link failed (lock asleep or out of range)", HTTPStatus.GATEWAY_TIMEOUT
        except asyncio.TimeoutError:
            self.log_event(f"{kind}_failed", who=who, error="timeout")
            return None, "lock did not respond (out of range or busy)", HTTPStatus.GATEWAY_TIMEOUT
        finally:
            await client.disconnect()

    async def lock_state(self, who: str = "status") -> tuple[Optional[bool], str, int]:
        """Read the bolt state (True = locked).  Read-only, so not rate limited.

        Returns ``(None, message, status)`` when the lock could not be asked.
        """
        async with self.ble_lock:
            if self.dry_run:
                self.log_event("status", who=who, dry_run=True)
                return None, "dry-run", HTTPStatus.OK
            if not ADDRESS and not self.lock_address:
                return None, "lock address not configured", HTTPStatus.INTERNAL_SERVER_ERROR
            if self.dialect == "secure":

                async def read(client: YaleSecureClient) -> tuple[Optional[bool], str]:
                    locked = await client.get_lock_status()
                    self.log_event("status", who=who, locked=locked)
                    return locked, "ok"

                return await self._secure_session(read, who, "status")
            # legacy dialect
            client = YaleLockClient(self.lock_address, self.product_key, controller_address=os.environ.get("YALELINK_CONTROLLER_ADDRESS"))
            try:
                await client.connect(timeout=float(os.environ.get("YALELINK_CONNECT_TIMEOUT", "40")))
                locked = await client.get_lock_status()
                self.log_event("status", who=who, locked=locked)
                return locked, "ok", HTTPStatus.OK
            except LockError as exc:
                self.log_event("status_failed", who=who, error=str(exc))
                return None, f"lock error: {exc}", HTTPStatus.BAD_GATEWAY
            except asyncio.TimeoutError:
                self.log_event("status_failed", who=who, error="timeout")
                return None, "lock did not respond (out of range or busy)", HTTPStatus.GATEWAY_TIMEOUT
            finally:
                await client.disconnect()

    async def set_state(self, locked: bool, who: str = "bridge") -> tuple[Optional[bool], str, int]:
        """Lock or unlock through the JSON API and report the observed state.

        Both directions share the limiter with the HTML Unlock button, so a
        bridge client cannot hammer the lock (3 failed handshakes = lockout).
        """
        async with self.ble_lock:
            since = time.time() - self.last_unlock
            if since < RATE_LIMIT_S:
                wait = RATE_LIMIT_S - since
                return None, f"rate limited; retry in {wait:.0f}s", HTTPStatus.TOO_MANY_REQUESTS
            if self.dry_run:
                self.last_unlock = time.time()
                self.log_event("lock" if locked else "unlock", who=who, dry_run=True)
                return locked, "dry-run", HTTPStatus.OK
            if not ADDRESS and not self.lock_address:
                return None, "lock address not configured", HTTPStatus.INTERNAL_SERVER_ERROR
            if self.dialect != "secure":
                # Legacy module: only unlock exists there (as in the HTML UI).
                if locked:
                    return None, "locking is not supported on the legacy module", HTTPStatus.NOT_IMPLEMENTED
                ok, msg, status = await self._unlock_legacy(who)
                return (False, "ok", HTTPStatus.OK) if ok else (None, msg, status)
            kind = "lock" if locked else "unlock"

            async def move(client: YaleSecureClient) -> tuple[Optional[bool], str]:
                moved = await client.set_lock_state(locked)
                after = await client.get_lock_status()
                if not moved:
                    self.log_event(f"{kind}_failed", who=who, error="bolt did not move")
                    raise _LockFailure("command ACKed but the bolt did not move", HTTPStatus.BAD_GATEWAY)
                self.log_event(kind, who=who, after=after, moved=moved)
                return after, "ok"

            result = await self._secure_session(move, who, kind)
            # Stamp on every outcome, not only on success: a rejected handshake
            # feeds the lock's 3-minute lockout just like an unlock, so failed
            # attempts must open the rate window too.
            self.last_unlock = time.time()
            return result

    async def _unlock_legacy(self, who: str) -> tuple[bool, str, int]:
        client = YaleLockClient(
            self.lock_address, self.product_key, controller_address=os.environ.get("YALELINK_CONTROLLER_ADDRESS")
        )
        try:
            await client.connect(timeout=float(os.environ.get("YALELINK_CONNECT_TIMEOUT", "40")))
            before = await client.get_lock_status()
            ok = await client.unlock()
            after = await client.get_lock_status()
            self.log_event("unlock", who=who, before=before, after=after)
            return (ok and after is False), ("unlocked" if after is False else "sent but state unknown"), HTTPStatus.OK
        except LockBusyError as exc:
            self.log_event("unlock_failed", who=who, error="busy")
            return False, str(exc), HTTPStatus.CONFLICT
        except LockError as exc:
            self.log_event("unlock_failed", who=who, error=str(exc))
            return False, f"lock error: {exc}", HTTPStatus.BAD_GATEWAY
        except asyncio.TimeoutError:
            self.log_event("unlock_failed", who=who, error="timeout")
            return False, "lock did not respond (out of range or busy)", HTTPStatus.GATEWAY_TIMEOUT
        finally:
            # A rejected handshake counts toward the limiter exactly like a
            # successful one: every failed attempt feeds the lock's 3-minute
            # lockout, so they must not be retryable without a pause.
            self.last_unlock = time.time()
            await client.disconnect()

    async def _unlock_secure(self, who: str) -> tuple[bool, str, int]:
        """BLE_Main (built-in module, YMI70): Curve25519 + AES envelope."""
        if self.skr is None:
            return False, f"SKr file {SKR_FILE} missing (run `yale_unlock.py register-secure`)", HTTPStatus.INTERNAL_SERVER_ERROR
        client = YaleSecureClient(
            self.lock_address, skr=self.skr, controller_address=controller_address()
        )
        try:
            await client.connect(timeout=float(os.environ.get("YALELINK_CONNECT_TIMEOUT", "40")))
            if not client.authenticated:
                self.log_event("unlock_failed", who=who, error="auth")
                return False, "lock rejected authentication (SKr no longer valid — re-register)", HTTPStatus.BAD_GATEWAY
            before = await client.get_lock_status()
            # ``_10`` ACKs in ~50 ms, long before the motor turns; ``_11`` in
            # between still answers the old state.  Poll until it flips.
            moved = await client.set_lock_state(False)
            after = await client.get_lock_status()
            self.log_event("unlock", who=who, before=before, after=after, moved=moved)
            if not moved:
                return False, "command ACKed but the bolt did not move", HTTPStatus.BAD_GATEWAY
            return (after is False), ("unlocked" if after is False else "sent but state unknown"), HTTPStatus.OK
        except (HandshakeRejected, SecureLockError) as exc:
            self.log_event("unlock_failed", who=who, error=str(exc))
            return False, f"lock error: {exc}", HTTPStatus.BAD_GATEWAY
        except BleakError as exc:
            self.log_event("unlock_failed", who=who, error=f"ble: {exc}")
            return False, "Bluetooth link failed (lock asleep or out of range)", HTTPStatus.GATEWAY_TIMEOUT
        except asyncio.TimeoutError:
            self.log_event("unlock_failed", who=who, error="timeout")
            return False, "lock did not respond (out of range or busy)", HTTPStatus.GATEWAY_TIMEOUT
        finally:
            await client.disconnect()


STATE: Optional[ServerState] = None


def _html(body: str, status: int = 200) -> bytes:
    page = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Yale Link</title>
<style>body{{font-family:-apple-system,system-ui,sans-serif;max-width:420px;margin:12vh auto;padding:0 20px;text-align:center}}
.ok{{color:#0a7}}.err{{color:#c33}}.small{{color:#888;font-size:13px}}</style></head>
<body>{body}</body></html>"""
    return page.encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "YaleLink/1.0"

    def log_message(self, fmt, *args):  # quiet default access log; we log ourselves
        log.debug("%s " + fmt, self.client_address[0], *args)

    # -------------------------------------------------------------- helpers
    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8", extra_headers: Optional[dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # The admin token travels in the query string, so it must not leak in a
        # Referer when someone follows a guest link; the page needs no scripts.
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict, extra_headers: Optional[dict[str, str]] = None) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json; charset=utf-8", extra_headers)

    # -------------------------------------------------------------- CORS
    def _cors_headers(self) -> dict[str, str]:
        """``Access-Control-Allow-Origin`` for the JSON API, if the caller is allow-listed.

        The response is always paired with ``Vary: Origin`` so a shared cache
        never serves an allow-listed answer to a different origin.  With no
        allow-list configured, no CORS header is sent: the browser then refuses
        the cross-origin call, which is the safe default.
        """
        headers = {"Vary": "Origin"}
        origin = (self.headers.get("Origin") or "").strip()
        if origin and origin.rstrip("/") in API_CORS_ORIGINS:
            headers["Access-Control-Allow-Origin"] = origin
        return headers

    def do_OPTIONS(self) -> None:  # noqa: N802
        """Preflight for the JSON API — only for allow-listed origins."""
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        if not origin or origin not in API_CORS_ORIGINS:
            self._send(HTTPStatus.FORBIDDEN, b"", "text/plain")
            return
        self._send(
            HTTPStatus.NO_CONTENT,
            b"",
            "text/plain",
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": "Authorization, Content-Type",
                "Access-Control-Max-Age": "600",
                "Vary": "Origin",
            },
        )

    def _header_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def _token_ok(self, token: str) -> bool:
        assert STATE is not None
        # Compare bytes: ``compare_digest`` refuses non-ASCII ``str`` with a
        # ``TypeError`` (which would turn a bad header into a 500) but takes
        # any ``bytes``.
        return bool(token) and hmac.compare_digest(token.encode("utf-8"), STATE.admin_token.encode("utf-8"))

    def _authorized(self) -> bool:
        """Admin token from the ``Authorization`` header or ``?token=``."""
        qs = parse_qs(urlparse(self.path).query)
        token = self._header_token() or (qs.get("token") or [""])[0]
        return self._token_ok(token)

    def _run(self, coro):
        """Run a coroutine on the asyncio loop from this handler thread.

        Returns ``(ok, message, status)`` like ``ServerState.unlock``.  A BLE
        path that exceeds ``BLE_REQUEST_TIMEOUT`` answers 504 instead of
        pinning this thread forever.
        """
        fut = asyncio.run_coroutine_threadsafe(coro, LOOP)
        try:
            return fut.result(timeout=BLE_REQUEST_TIMEOUT)
        except FuturesTimeoutError:
            # ``concurrent.futures.TimeoutError`` is a *different* class from the
            # builtin TimeoutError until Python 3.11, so the builtin would not
            # catch it on 3.9/3.10.
            # The coroutine is cancelled instead of being left running on the
            # loop for as long as it takes the lock to finish, during which it
            # would keep holding a BLE client and its radio link.  The door may
            # still have opened, but the session is torn down here.
            fut.cancel()
            log.error("BLE request exceeded %.0fs; abandoning the wait", BLE_REQUEST_TIMEOUT)
            return False, f"lock still busy after {BLE_REQUEST_TIMEOUT:.0f}s", HTTPStatus.GATEWAY_TIMEOUT

    def _close_without_reset(self) -> None:
        """End this connection after a reply whose request body was not read.

        The client may still be sending the body we rejected.  If the socket is
        closed while those bytes are in flight, the TCP stack answers them with
        a reset, and on Windows that reset races the 413 reply: the client then
        sees "connection aborted" instead of the status line.  So send FIN,
        discard whatever arrives until the client closes, and give up after
        ``LINGER_CLOSE_S`` seconds.  Nothing read here is kept.
        """
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + LINGER_CLOSE_S
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.connection.settimeout(remaining)
                if not self.connection.recv(65536):
                    return  # the client closed: nothing else can arrive
        except OSError:
            pass  # already reset by the peer; nothing left to protect

    # -------------------------------------------------------------- routes
    def do_GET(self) -> None:  # noqa: N802
        assert STATE is not None
        path = urlparse(self.path).path
        if path == "/api/health":
            # No auth: lets the bridge app's "test connection" tell a wrong URL
            # from a wrong token.  Reveals nothing the network path does not.
            self._json(HTTPStatus.OK, {"ok": True, "server": API_SERVER_NAME, "version": API_VERSION, "key_mode": KEY_MODE}, self._cors_headers())
            return
        if path == "/api/status":
            cors = self._cors_headers()
            # Header-only, like the POST routes: a token in a query string
            # would end up in browser history, proxies and access logs.
            if not self._token_ok(self._header_token()):
                self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"}, cors)
                return
            locked, msg, status = self._run(STATE.lock_state(who="bridge"))
            body: dict = {"ok": status == HTTPStatus.OK, "locked": locked}
            if status != HTTPStatus.OK:
                body["error"] = msg
            else:
                body["dry_run"] = STATE.dry_run
            self._json(status, body, cors)
            return
        if path in ("/", "/index.html"):
            if not self._authorized():
                self._send(HTTPStatus.UNAUTHORIZED, _html("<h2>Yale Link</h2><p class='err'>Unauthorized</p>"))
                return
            # The forms need the token again: carry it as a hidden field so the
            # Unlock / Create-guest buttons work without re-entering the URL.
            token = html.escape(self._header_token() or (parse_qs(urlparse(self.path).query).get("token") or [""])[0])
            hidden = f"<input type=hidden name=token value=\"{token}\">"
            self._send(HTTPStatus.OK, _html(
                "<h2>Yale Link</h2>"
                f"<form method=post action=/unlock>{hidden}"
                "<button style='font-size:22px;padding:16px 28px'>Unlock door</button></form>"
                f"<form method=post action=/guest>{hidden}<input name=ttl placeholder='minutes' value='15' size=4>"
                "<button>Create guest link</button></form>"
                "<p class='small'>POST /unlock with Bearer token also works from Shortcuts.</p>"))
            return
        if path.startswith("/g/"):
            code = path[3:]
            gc = STATE.peek_guest(code)
            if gc is None:
                self._send(HTTPStatus.GONE, _html("<h2 class='err'>Link invalid or already used</h2>"))
                return
            who = f"guest:{gc.label or code[:6]}"
            # The code is checked again *and* spent inside ``unlock_guest``,
            # under the BLE lock, so two taps on the same link cannot both open
            # the door (see ServerState.unlock_guest).
            ok, msg, status = self._run(STATE.unlock_guest(code, who=who))
            if not ok and status != HTTPStatus.GONE:
                # Refund: the door did not open (rate limited, lock asleep, auth
                # rejected), so the visitor at the door keeps the link and can
                # retry.  Only a successful unlock spends it.
                if status == HTTPStatus.TOO_MANY_REQUESTS:
                    STATE.log_event("guest_rate_limited", who=who)
                else:
                    STATE.log_event("guest_failed_link_kept", who=who, status=int(status))
            cls = "ok" if ok else "err"
            heading = "Link invalid or already used" if status == HTTPStatus.GONE else ("Door unlocked" if ok else "Failed")
            self._send(status, _html(
                f"<h2 class='{cls}'>{heading}</h2>"
                f"<p>{html.escape(msg)}</p>"))
            return
        if path == "/status":
            if not self._authorized():
                self._send(HTTPStatus.UNAUTHORIZED, _html("<p class='err'>Unauthorized</p>"))
                return
            self._json(HTTPStatus.OK, {"events": STATE.events[-50:], "guests_active": len(STATE.guests)})
            return
        self._send(HTTPStatus.NOT_FOUND, _html("<p class='err'>Not found</p>"))

    def _drain_json_body(self) -> bool:
        """Discard a JSON request body so the connection stays usable.

        ``fetch(..., {method: "POST"})`` sends an empty body, but a client may
        add one; leaving it unread would make the next request on this
        keep-alive connection start mid-body.  Returns ``False`` when the body
        was oversized and a 413 has already been sent — the caller must then
        stop, exactly like the form paths (see ``_close_without_reset``).
        """
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._send(HTTPStatus.BAD_REQUEST, json.dumps({"ok": False, "error": "bad Content-Length"}).encode(), "application/json; charset=utf-8")
            return False
        if length <= 0:
            return True
        if length > MAX_BODY_BYTES:
            # The body is deliberately left unread (it may be arbitrarily large).
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, json.dumps({"ok": False, "error": "request too large"}).encode(), "application/json; charset=utf-8")
            self._close_without_reset()
            return False
        self.rfile.read(length)
        return True

    def do_POST(self) -> None:  # noqa: N802
        assert STATE is not None
        path = urlparse(self.path).path
        if path in ("/api/unlock", "/api/lock"):
            # The JSON API takes the token from the header only (no form body,
            # no ``?token=``), so a browser client never puts it in a URL.
            cors = self._cors_headers()
            if not self._drain_json_body():
                return
            if not self._token_ok(self._header_token()):
                self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"}, cors)
                return
            locked = path == "/api/lock"
            state, msg, status = self._run(STATE.set_state(locked, who="bridge"))
            body: dict = {"ok": status == HTTPStatus.OK, "locked": state}
            if status == HTTPStatus.OK:
                body["dry_run"] = STATE.dry_run
            else:
                body["error"] = msg
            self._json(status, body, cors)
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._send(HTTPStatus.BAD_REQUEST, _html("<p class='err'>Bad Content-Length</p>"))
            return
        if length < 0 or length > MAX_BODY_BYTES:
            # The body is deliberately left unread (it may be arbitrarily large).
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, _html("<p class='err'>Request too large</p>"))
            self._close_without_reset()
            return
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace") if length else "")
        token = (form.get("token") or [""])[0]
        if not self._authorized() and not self._token_ok(token):
            self._send(HTTPStatus.UNAUTHORIZED, _html("<p class='err'>Unauthorized</p>"))
            return
        if path == "/unlock":
            ok, msg, status = self._run(STATE.unlock(who="admin"))
            cls = "ok" if ok else "err"
            self._send(status, _html(
                f"<h2 class='{cls}'>{'Door unlocked' if ok else 'Failed'}</h2>"
                f"<p>{html.escape(msg)}</p>"))
            return
        if path == "/guest":
            # ``YALELINK_GUEST_TTL`` (seconds) is the default when the form sends
            # no ``ttl``; 15 min if it is unset or unparsable.
            default_ttl_min = GUEST_TTL_S // 60 if GUEST_TTL_S > 0 else 15
            try:
                ttl_min = int((form.get("ttl") or [str(default_ttl_min)])[0])
            except ValueError:
                ttl_min = default_ttl_min
            ttl_min = max(1, min(ttl_min, 24 * 60))
            # The label is rendered in the audit log and the guest page: drop
            # control characters and keep it short.
            label = (form.get("label") or [""])[0][:64]
            label = "".join(c for c in label if c.isprintable())
            gc = STATE.new_guest(ttl_min * 60, label=label)
            host = self.headers.get("Host", "") or f"{BIND}:{PORT}"
            if not HOST_RE.match(host):
                host = f"{BIND}:{PORT}"
            scheme = "https" if os.environ.get("YALELINK_PUBLIC_SCHEME") == "https" or self.headers.get("X-Forwarded-Proto") == "https" else "http"
            link = html.escape(f"{scheme}://{host}/g/{gc.code}")
            STATE.log_event("guest_created", label=gc.label, ttl_min=ttl_min)
            self._send(HTTPStatus.OK, _html(
                f"<h2>Guest link</h2><p><a href='{link}'>{link}</a></p>"
                f"<p class='small'>Single use, expires in {ttl_min} min.</p>"))
            return
        self._send(HTTPStatus.NOT_FOUND, _html("<p class='err'>Not found</p>"))


LOOP: Optional[asyncio.AbstractEventLoop] = None


async def serve() -> None:
    global LOOP, STATE
    LOOP = asyncio.get_running_loop()
    if not TOKEN:
        print("[!] YALELINK_TOKEN not set. Generate one with:\n    python3 -c 'import secrets;print(secrets.token_urlsafe(32))'\n"
              "    export YALELINK_TOKEN=<that value>\n", file=sys.stderr)
        sys.exit(2)
    if TOKEN == "change-me":
        # The value shipped in ``.env.example`` and the README: public, so a
        # server that accepted it would be open to anyone who has read them.
        print("[!] YALELINK_TOKEN is still the placeholder 'change-me'. Set your own with:\n"
              "    python3 -c 'import secrets;print(secrets.token_urlsafe(32))'\n"
              "    # then put that value in .env as YALELINK_TOKEN=<value>\n", file=sys.stderr)
        sys.exit(2)
    if DIALECT not in ("legacy", "secure"):
        print(f"[!] YALELINK_DIALECT must be 'legacy' or 'secure' (got {DIALECT!r}).", file=sys.stderr)
        sys.exit(2)
    if KEY_MODE not in ("server", "client"):
        print(f"[!] YALELINK_KEY_MODE must be 'server' or 'client' (got {KEY_MODE!r}).", file=sys.stderr)
        sys.exit(2)
    if KEY_MODE == "client":
        print(
            "[!] YALELINK_KEY_MODE=client (SKr on the phone, this machine relays frames) is not implemented yet.\n"
            "    Use YALELINK_KEY_MODE=server: the key stays on this machine and web-bridge sends commands.",
            file=sys.stderr,
        )
        sys.exit(2)
    skr: Optional[bytes] = None
    product_key = ""
    if DIALECT == "secure":
        if not SKR_FILE.exists():
            print(f"[!] SKr file {SKR_FILE} not found. Run `yale_unlock.py register-secure` first.", file=sys.stderr)
            sys.exit(2)
        skr = bytes.fromhex(SKR_FILE.read_text().strip())
        if len(skr) != 32:
            print(f"[!] SKr file {SKR_FILE} must contain 32 bytes (64 hex chars).", file=sys.stderr)
            sys.exit(2)
    else:
        if not KEY_FILE.exists():
            print(f"[!] Key file {KEY_FILE} not found. Run yale_unlock.py first.", file=sys.stderr)
            sys.exit(2)
        product_key = KEY_FILE.read_text().strip()
    STATE = ServerState(
        lock_address=ADDRESS or "",
        product_key=product_key,
        admin_token=TOKEN,
        skr=skr,
        dialect=DIALECT,
        dry_run=os.environ.get("YALELINK_DRY_RUN", "0") == "1",
    )
    httpd = ThreadingHTTPServer((BIND, PORT), Handler)
    httpd.daemon_threads = True
    # The HTTP server MUST run in its own thread: request handlers schedule BLE
    # work onto this asyncio loop via run_coroutine_threadsafe, so the loop has
    # to keep spinning on the main thread (never blocked by serve_forever).
    thread = threading.Thread(target=httpd.serve_forever, name="http", daemon=True)
    thread.start()
    log.warning(
        "Yale Link server on http://%s:%d  dialect=%s  dry_run=%s  guests via Tailscale/tunnel",
        BIND, PORT, STATE.dialect, STATE.dry_run,
    )
    try:
        while thread.is_alive():
            await asyncio.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.shutdown()
        httpd.server_close()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not ADDRESS:
        print("[!] YALELINK_ADDRESS is not set (run `yale_unlock.py scan` to find it).", file=sys.stderr)
        return 2
    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
