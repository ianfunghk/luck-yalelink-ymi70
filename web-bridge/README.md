# yalelink-web-bridge

An installable web app (PWA) that unlocks, locks and checks a compatible lock
**through your own bridge** — a Mac or PC within Bluetooth range that runs
`yale_server.py`. It works in any phone browser (iOS Safari, Android Chrome,
desktop), needs no vendor cloud, no account and no app store, and is free and
non-commercial.

> **Name.** *web* because it runs in the browser; *bridge* because the browser
> does **not** talk to the lock itself — it sends a command to `yale_server.py`
> over HTTPS (or a Tailscale name) and that machine does the Bluetooth. For a
> desktop browser that talks to the lock directly, see
> [`../web-direct/`](../web-direct/README.md).

相容於 Yale Link 系列門鎖（Yale 為 ASSA ABLOY 旗下品牌，本專案與其無任何關聯、未獲認可或贊助）。

## What it does

* **Unlock / Lock / Status** — two big buttons and the current bolt state.
* **Your endpoint, your token.** You type the address of your bridge and the
  admin token once; both are kept in the browser's `localStorage` so an
  installed PWA never asks again.
* **Test connection.** Before saving, the app calls `GET /api/health` (no
  token) and shows which bridge answered and in which key mode — so a wrong
  URL, a wrong token and a CORS block look different.
* **Works offline as an app.** The service worker pre-caches the app shell;
  only the API calls need the network. English and 繁體中文, switchable in Settings.
* **The key never leaves the bridge.** In `server` key mode (the only mode
  today) the long-term `SKr` stays on the Mac/PC; this app only ever holds the
  admin token.

## What it does not do — deliberately

This project is for **local interoperability with a lock you already own**.
It will never:

* connect to, emulate, proxy or reimplement the vendor cloud or its API endpoints;
* provide remote unlock via a vendor service, push notifications, guest virtual
  keys, or cloud-synced access logs;
* replace or reflash the vendor Wi-Fi bridge firmware;
* ship, extract or cache any offline key, AES key, root certificate, vendor
  master key or third-party pairing file;
* include any vendor binary, decompiled code, icon, UI text or manual.

It also does **not** register a lock, manage phones or hold the `SKr` — those
stay in the Python CLI and `web-direct`.

## Before you use it

**Unofficial. Provided as-is, without warranty of any kind. Unlocking a door is
a high-risk action; you assume all responsibility for its use.**

* Only operate locks you own or are authorised to operate.
* Test with the door open or in a way that lets you get back in safely.
* **The token opens the door.** It is stored in plain text in the browser
  profile (like a saved password). Anyone who can unlock your phone can open
  the door. Lock the device; use **Forget endpoint and token** on a shared phone.
* Repeated failed authentication attempts put the lock into a 3-minute lockout.
  The server rate-limits unlock (default 20 s) for that reason; do not hammer it.
* Keep the bridge on a network you trust: HTTPS or a Tailscale name, never a
  plain `http://` address over the public internet.

**Which lock?** Whatever the bridge can reach — today that is the lock with the
**built-in** Bluetooth module (`YALELINK_DIALECT=secure`, the default in
`.env.example`) or the older plug-in module (`legacy`, unlock only).

## Requirements

* A bridge running `yale_server.py` **built from this repository** (it needs the
  JSON API: `/api/health`, `/api/status`, `/api/unlock`, `/api/lock`) and
  configured with `YALELINK_KEY_MODE=server`.
* The bridge reachable from the phone: an HTTPS reverse proxy in front of it, or
  a Tailscale / WireGuard name. The server itself binds to `127.0.0.1` by default
  and speaks plain HTTP — that is fine inside a tunnel, not on a LAN.
* This app served over **HTTPS or `localhost`** (a secure context) from an
  origin listed in `YALELINK_API_CORS_ORIGINS` on the server.

## Install and run

### 1. On the bridge (Mac/PC within Bluetooth range)

```bash
cd <repo>
cp .env.example .env            # then edit: token, address, CORS origin
./.venv/bin/python yale_server.py
```

Set at least:

| Variable | Example | Why |
|---|---|---|
| `YALELINK_TOKEN` | `python3 -c 'import secrets;print(secrets.token_urlsafe(32))'` | the token the app will ask for |
| `YALELINK_ADDRESS` | what `yale_unlock.py scan` prints | which lock |
| `YALELINK_API_CORS_ORIGINS` | `https://you.github.io` | the origin this app is served from, comma-separated. Empty = the browser will block it. `*` is refused. |
| `YALELINK_DRY_RUN` | `1` first, `0` later | log only, never touch the lock |

See the repository `README.md` → *Remote unlock* for HTTPS / Tailscale / launchd.

### 2. Build and host this app

**Already hosted.** This app is built and published by GitHub Actions on every
push to `main`: **<https://ianfunghk.github.io/luck-yalelink-ymi70/web-bridge/>**.
To use the hosted copy, set `YALELINK_API_CORS_ORIGINS=https://ianfunghk.github.io`
on the server, restart it, and skip to step 3.

**Build it yourself:**

```bash
cd web-bridge
npm install
npm run build
```

`dist/` is a static folder with relative paths — host it anywhere HTTPS:
GitHub Pages, a folder behind your Tailscale proxy, or for a first try:

```bash
npx vite preview --host 127.0.0.1 --port 4173   # http://127.0.0.1:4173
```

and add `http://127.0.0.1:4173` to `YALELINK_API_CORS_ORIGINS` on the server.

### 3. On the phone

Open the app → **Settings** → type the endpoint and the token → **Test
connection** (it should say *Connected: yalelink-bridge v1, key mode server*)
→ **Save**. Choose **Install** / *Add to Home Screen* so it starts as an app.

## API

Every route except `health` needs `Authorization: Bearer <YALELINK_TOKEN>`; the
token is **never** accepted in a query string. The server never sends CORS
headers unless the request's `Origin` is in `YALELINK_API_CORS_ORIGINS`.

| Method | Path | Success | Failure |
|---|---|---|---|
| `GET` | `/api/health` | `200 {"ok":true,"server":"yalelink-bridge","version":1,"key_mode":"server"}` | — |
| `GET` | `/api/status` | `200 {"ok":true,"locked":true\|false}` | `401` no/bad token · `502` lock rejected · `504` lock unreachable · `500` no address |
| `POST` | `/api/unlock` | `200 {"ok":true,"locked":false}` | `401` · `429` rate limited (`{"error":"rate limited; retry in 14s"}`) · `502` bolt did not move / auth · `504` |
| `POST` | `/api/lock` | `200 {"ok":true,"locked":true}` | same, plus `501` on the legacy module |

With `YALELINK_DRY_RUN=1` the status is `{"locked":null,"dry_run":true}` and
unlock/lock answer `{"ok":true,"dry_run":true}` without touching the radio.

## Privacy

* The endpoint and token live only in this browser's `localStorage`. Nothing is
  sent anywhere except the endpoint you typed.
* No analytics, no telemetry, no third-party requests; the service worker
  caches only this app's own files and never sees an API call.
* The server writes an audit log (`who=bridge`) — keep it if you want a record.

## Security notes

* **Token in the profile.** See *Before you use it*. "Forget endpoint and
  token" removes it; it does not rotate it — do that on the server.
* **CORS is the second lock.** Even with the token, a random web page cannot
  call your bridge: the server only answers browsers from the origins you
  listed, and a preflight from any other origin is a `403`.
* **Rate limit is shared.** The HTML Unlock button, iOS Shortcuts and this app
  all draw from the same `YALELINK_RATE_LIMIT` window.
* **The server tells you it is a bridge.** `health` returns
  `"server":"yalelink-bridge"`; the app checks that, so pointing it at some
  other HTTPS service by mistake is reported as *not a yalelink bridge*.

## Development

```bash
npm run test          # vitest: API client (stubbed fetch), settings, i18n
npm run build         # tsc --noEmit + vite build + service worker
```

No runtime dependencies; dev-only: Vite, TypeScript, `vite-plugin-pwa`, Vitest.
The Python side of the API is tested by `tests/test_server.py`,
`tests/test_server_cors.py`, `tests/test_server_api.py` and
`tests/test_server_process.py` at the repository root.

**`client` key mode** (SKr on the phone, server relays frames) is *not*
implemented; the server refuses to start with `YALELINK_KEY_MODE=client` and
this app has no UI for it.

Contributions that add cloud, vendor-API or key-extraction features will not be
accepted — see "What it does not do" above.

## Licence

MIT. See [`../LICENSE`](../LICENSE).

**The open-source licence does not grant any trademark rights.** *Yale*,
*Yale Link*, *ASSA ABLOY* and *iRevo* are trademarks of their respective owners.
Use of those names here is purely to describe compatibility and does not imply
any affiliation, endorsement or sponsorship.
