# yalelink-web-direct

An installable web app (PWA) that operates a compatible lock **directly over
Bluetooth Low Energy** from a Chromium-based browser on a **desktop** computer.
It uses Web Bluetooth, needs no vendor cloud, no account and no server, and is
free and non-commercial.

> **Name.** *web* because it runs in the browser; *direct* because the browser
> itself talks to the lock over Bluetooth — no machine in between. The
> *bridge* variant (a phone relaying through a Mac/PC within Bluetooth range)
> now exists as a sibling project: see [`../web-bridge/`](../web-bridge/README.md).

相容於 Yale Link 系列門鎖（Yale 為 ASSA ABLOY 旗下品牌，本專案與其無任何關聯、未獲認可或贊助）。

## What it does

* **Near-range BLE only.** The browser talks to the lock's built-in Bluetooth
  module. Nothing leaves the device: there is no telemetry, no remote relay and
  no developer-hosted service.
* **Register, unlock, lock, status.** Registration follows the same
  "add a phone" flow the lock has always supported; the long-term key the lock
  issues is stored in the browser's IndexedDB and nowhere else.
* **Encrypted backup.** Export the key and phone address as a passphrase-encrypted
  blob (WebCrypto PBKDF2 + AES-GCM) so a browser reset does not force a re-register.
* **Import from the Python CLI.** If you already registered with `yale_unlock.py`,
  paste the saved `SKr` and phone address instead of registering again.

It speaks the same secure dialect as the Python client and is pinned by the same
known-answer vectors (`tests/`), so the two can be cross-checked.

## What it does not do — deliberately

This project is for **local interoperability with a lock you already own**. It
will never:

* connect to, emulate, proxy or reimplement the vendor cloud or its API endpoints;
* provide remote unlock via a vendor service, push notifications, guest virtual
  keys, or cloud-synced access logs;
* replace or reflash the vendor Wi-Fi bridge firmware;
* ship, extract or cache any offline key, AES key, token, root certificate,
  vendor master key or third-party pairing file;
* include any vendor binary, decompiled code, icon, UI text or manual.

The only key this app ever knows is the one **you** obtain by registering your
own lock with your own device. It is stored locally and never leaves the browser.

## Before you use it

**Unofficial. Provided as-is, without warranty of any kind. Unlocking a door is
a high-risk action; you assume all responsibility for its use.**

* Only operate locks you own or are authorised to operate.
* Test with the door open or in a way that lets you get back in safely.
* Repeated failed authentication attempts put the lock into a 3-minute lockout.
  Do not loop on a failing handshake.
* Keep a backup of the key. Clearing browser data without one means re-registering.

**Which lock?** This app targets locks with the **built-in** Bluetooth module
(advertised as `iRe_PK…`). It does **not** work with the older plug-in Bluetooth
pack, and it is **not** part of the Yale View ecosystem, which is a separate
product line with its own app and support period.

**After the vendor app retires.** Fingerprint, PIN, RFID card and mechanical key
continue to work on the lock itself. Affected models cannot be migrated to the
Yale Home app. This project is one way to keep Bluetooth access; it is not an
official migration path.

## Platform support

| Platform | State |
|---|---|
| Chrome / Edge on **desktop** (macOS, Windows, Linux) | **Supported** |
| Android **12 or newer** | **Not supported** — see below |
| Android 11 or older | Untested; may work (the Android 12 restriction does not apply) |
| iOS Safari, Firefox | Not possible — no Web Bluetooth API |

**Why Android 12+ does not work.** From Android 12 onward, Chrome declares the
`BLUETOOTH_SCAN` permission with the `neverForLocation` flag. Android then
filters every advertisement that matches its iBeacon/Eddystone denylist out of
Chrome's scan results — and this lock's advertisement (`iRe_PK…`) is caught by
that filter. The lock therefore **never appears in the browser's device
chooser**, even though it is visible in Android's own Bluetooth settings and in
apps such as nRF Connect. There is currently no way for a web page to bypass
this (Chromium issues [1296054](https://crbug.com/1296054) and
[1324831](https://crbug.com/1324831)). It is an OS/browser limitation, not a
bug in this app, and it is the reason the bridge variant exists on the roadmap.

If you need to open the door from an Android 12+ phone today, use the
remote-unlock server (`yale_server.py`, see the repository README) with a
Mac/PC left within Bluetooth range — and drive it from the phone with
[`yalelink-web-bridge`](../web-bridge/README.md).

## Requirements

* Chrome or Edge on **desktop** (Web Bluetooth is required). See "Platform
  support" above for Android.
* The app must be served over **HTTPS or `localhost`** — Web Bluetooth needs a
  secure context and a `file://` URL will not work.
* iOS Safari has no Web Bluetooth; this app cannot run there.
* A lock with its built-in Bluetooth module, within range.

## Install and run

**Already hosted.** This app is built and published by GitHub Actions on every
push to `main`: **<https://ianfunghk.github.io/luck-yalelink-ymi70/web-direct/>**.
Open it in desktop Chrome or Edge and continue at *Install* below — no Node.js,
no build.

**Build it yourself:**

```bash
cd web-direct
npm install
npm run build
# Serve dist/ over HTTPS or from localhost, e.g.:
npx vite preview --host 127.0.0.1
```

Open the hosted URL, `http://127.0.0.1:4173` or your own HTTPS URL, and choose
**Install** from the browser menu so the app appears on the desktop / launcher
and starts offline.
The service worker pre-caches the whole app shell; nothing is downloaded at
run time.

> **On an Android 12+ phone the lock will not appear in the device chooser** —
> see "Platform support" above. The steps in this section apply to desktop
> browsers and to Android 11 or older.

### Set up this computer — two ways

**A. Register from the app** (the lock must be in registration mode): open the
app → **Register** → follow the steps → choose the lock (`iRe_PK…`) in the
browser's device chooser. The new key is saved in the browser's IndexedDB.

**B. Import the key from the Python CLI**: copy the 64-hex `SKr` from
`~/.config/yalelink/skr` and the 12-hex phone address from
`~/.config/yalelink/phone_address`, then in the app → **Import** → paste both.
The address must be the one the lock was registered with — it identifies your
credential slot.

### Keep a backup

Because the browser profile owns the key, **clearing browser data means
re-registering the lock**. **Settings → Encrypted backup** exports the key and
phone address, encrypted with a passphrase you choose; **Restore** reads it back.

## Privacy

* The key and phone address live only in the browser's IndexedDB on your device.
* The app makes **no network requests** at run time (the service worker serves
  everything from cache).
* Access history, if any, stays on your device. Nothing is collected, hosted or
  uploaded by the developers.
* Never publish your `SKr`, phone address, or a `-v` / HCI capture log.

## Roadmap — `yalelink-web-bridge` (Mac/PC)

The direct-BLE design of this app cannot reach an Android 12+ phone (see
"Platform support"). The answer is a **bridge**: a small program on a Mac or PC
that stays within Bluetooth range of the lock and relays unlock / lock / status
to your phone over the network — the same model as `yale_server.py`, which
already provides token auth, one-time guest links, rate limiting and an audit
log.

* `yalelink-web-direct` (this app, `web-direct/`) is the **direct-BLE** client
  for desktop browsers; it will not grow remote-unlock features.
* `yalelink-web-bridge` (`web-bridge/`) **now exists** — a separate web app
  that drives `yale_server.py` over HTTPS/Tailscale from any phone browser. It
  has its own README at [`../web-bridge/README.md`](../web-bridge/README.md).

## Development

```bash
npm run test          # vitest: known-answer vectors + fake-lock handshake, no hardware
npm run build         # type-check + PWA build
```

The test suite runs headless. Protocol fixtures are synthetic or
ciphertext-only; see [`docs/interop-necessity.md`](docs/interop-necessity.md)
for why each is needed.

Contributions that add cloud, remote-unlock or key-extraction features will not
be accepted — see "What it does not do" above.

## Licence

MIT. See [`../LICENSE`](../LICENSE).

**The open-source licence does not grant any trademark rights.** *Yale*,
*Yale Link*, *ASSA ABLOY* and *iRevo* are trademarks of their respective owners.
Use of those names here is purely to describe compatibility and does not imply
any affiliation, endorsement or sponsorship.
