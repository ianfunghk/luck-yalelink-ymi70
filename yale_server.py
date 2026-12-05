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

Environment / flags:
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
from typing import Optional
from urllib.parse import parse_qs, urlparse
from concurrent.futures import TimeoutError as FuturesTimeoutError

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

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

    async def _unlock_legacy(self, who: str) -> tuple[bool, str, int]:
        client = YaleLockClient(
            self.lock_address, self.product_key, controller_address=os.environ.get("YALELINK_CONTROLLER_ADDRESS")
        )
        try:
            await client.connect(timeout=float(os.environ.get("YALELINK_CONNECT_TIMEOUT", "40")))
            before = await client.get_lock_status()
            ok = await client.unlock()
            after = await client.get_lock_status()
            self.last_unlock = time.time()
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
            self.last_unlock = time.time()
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
    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8") -> None:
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
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json")

    def _header_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def _token_ok(self, token: str) -> bool:
        assert STATE is not None
        return bool(token) and hmac.compare_digest(token, STATE.admin_token)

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
            # The coroutine keeps running on the loop (it may still finish and
            # open the door); we only stop *waiting* for it.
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
            ok, msg, status = self._run(STATE.unlock(who=who))
            if not ok:
                # Refund: the door did not open (rate limited, lock asleep, auth
                # rejected), so the visitor at the door keeps the link and can
                # retry.  Only a successful unlock spends it.
                if status == HTTPStatus.TOO_MANY_REQUESTS:
                    STATE.log_event("guest_rate_limited", who=who)
                else:
                    STATE.log_event("guest_failed_link_kept", who=who, status=int(status))
            elif not STATE.consume_guest(code):
                # Someone else spent it between our peek and now; do not claim
                # the unlock as this link's doing twice.
                STATE.log_event("guest_double_use_blocked", who=who)
            cls = "ok" if ok else "err"
            self._send(status, _html(
                f"<h2 class='{cls}'>{'Door unlocked' if ok else 'Failed'}</h2>"
                f"<p>{html.escape(msg)}</p>"))
            return
        if path == "/status":
            if not self._authorized():
                self._send(HTTPStatus.UNAUTHORIZED, _html("<p class='err'>Unauthorized</p>"))
                return
            self._json(HTTPStatus.OK, {"events": STATE.events[-50:], "guests_active": len(STATE.guests)})
            return
        self._send(HTTPStatus.NOT_FOUND, _html("<p class='err'>Not found</p>"))

    def do_POST(self) -> None:  # noqa: N802
        assert STATE is not None
        path = urlparse(self.path).path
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
            ttl_min = 15
            try:
                ttl_min = int((form.get("ttl") or ["15"])[0])
            except ValueError:
                pass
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
    if DIALECT not in ("legacy", "secure"):
        print(f"[!] YALELINK_DIALECT must be 'legacy' or 'secure' (got {DIALECT!r}).", file=sys.stderr)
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
