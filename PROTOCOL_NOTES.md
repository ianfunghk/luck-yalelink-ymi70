# Yale iRevo BLE protocol notes

Findings while building `yale_unlock.py`. Two distinct iRevo dialects exist;
the YMI70 with the **built-in** module speaks dialect B.

## Dialect A — "BLEPACK2" (plug-in Yale Link Bluetooth Pack)

Documented in [LoyieKing/ha-yale-irevo](https://github.com/LoyieKing/ha-yale-irevo)
(`PROTOCOL.md`, MIT) and implemented
in `yalelink/protocol.py` + `yalelink/client.py`. Tested upstream on YDM4109.

| Item | Value |
|---|---|
| Advertised name | `iRevoLock` |
| Scan service UUID (LE) | `E0FF007A-1700-0080-0010-000000980000` |
| Main service | `00009800-0000-1000-8000-00177A00FFE0` |
| FFE1 (notify, lock→phone) | `0000AA00-…-00177A00FFE1` / `0000FFE1-…-00177A00FFE0` |
| FFE2 (write ACK) | `…FFE2` |
| FFE3 (write commands) | `…FFE3` |
| DIS Model Number (`2A24`) | `424C455041434B32` = "BLEPACK2" |
| Auth | lock sends `72 B0 <cnt> 0C <12-byte challenge>`; phone replies `72 A1 <cnt> 0C <12-byte response>` where `resp[i] = chal[i] + key[PERM[i]]`, `PERM = (0,1,2,3,4,2,5,3,2,1,0,5)` mod 256 |
| Unlock | `10 A0 <cnt> 01 00 <ck>` → ACK `10 B1 <cnt> 00 <ck>` (no ACK if already unlocked) |
| Lock | `10 A0 <cnt> 01 FF <ck>` |
| Status | `11 A0 <cnt> 00 <ck>` → `11 B1 <cnt> 01 00|FF <ck>` |
| Checksum | XOR of all preceding bytes |

Key recovery for dialect A: `recover_product_info(challenge, response)` in
`yalelink/protocol.py` inverts the auth math (verified against the CVE-2019-17627
published pair). The key is a static 6-byte value burned in at the factory.

## Dialect B — "BLE_Main" (built-in module in YMI70)

Observed live via `yale_unlock.py info` (address is synthetic):

```
Name            iRe_PK
Address (macOS) 5EC0DE00-0000-0000-0000-000000AAAA00
Advertised svc  ffe0c0ff-ee12-3456-1000-000000aa3000   (Apple overflow-encoded)
Manufacturer    004c 0215FFE0111111111111 000000000000000000 010001C6
GATT service    687affe0-ec41-482e-87d9-d05230c28f42
Characteristic  687affe1-ec41-482e-87d9-d05230c28f42  [notify, write, read]
DIS Manufacturer 'iRevo_Inc'   Model 'BLE_Main'   HW '20'   FW '23'
                System ID 06000000F0000000
```

Differences from dialect A:

1. **One characteristic** carries notify + write + read (no FFE1/FFE2/FFE3 split).
2. On connect the lock pushes **no** `70 CONNECTION_EVENT`. A `read` returns a
   20-byte blob: `05 01 01 EE B2 6E 5E 41 3E 13 10 8F 3B 5B A5 3C C1 F7 F2 A7`
   (header `05 01 01` + 17 bytes). This looks like an encrypted /
   randomised challenge, not the plain iRevo frame format.
3. The advertised service UUID decodes to the AA00 family
   (`0000aa00-…-00177a00ffe0`) once Apple's overflow encoding is undone, so
   the *frame* format may still be iRevo — only the transport and handshake
   differ.

Status: **implemented** — the frame format, key derivation and both handshakes
were recovered from Yale Link 2.8.0 (Android) and ported in
`yalelink/secure.py` + `yalelink/secure_client.py`. See
[BLE_MAIN_PROTOCOL.md](BLE_MAIN_PROTOCOL.md) for the full protocol write-up.

## Security notes

* Dialect A auth is a fixed 6-byte key + byte addition: no nonce, no replay
  protection. Anyone with one captured challenge/response pair can derive the
  key. Treat the key like a physical key.
* Keep the recovered key in `~/.config/yalelink/key` (mode 0600) or Keychain.
  Never commit it; `.gitignore` excludes `*.key`, `.env` and `skr`, and
  `tools/check_repo_hygiene.py` fails the build if a machine-specific path, a
  real MAC or an `SKr`-shaped value ever reaches a tracked file.
* Only operate locks you own.
