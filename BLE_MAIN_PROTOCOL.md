# Yale "BLE_Main" secure protocol

Protocol behaviour was determined by analysing the Yale Link Android app
(`com.yale.blen` **v2.8.0 (2802)**) and verified byte-for-byte against real HCI
snoop captures (every captured frame passes the XOR checksum).

## 1. GATT

| | |
|---|---|
| Service | `687affe0-ec41-482e-87d9-d05230c28f42` (`BLE_N_SERVICE_UUID`) |
| Characteristic | `687AFFE1-EC41-482E-87D9-D05230C28F42` (`CHAR_FFE1`), notify + write |
| Device name | `iRe_PK` |
| Phone → lock | 20-byte write (Android abuses *Read Blob* with trailing bytes; CoreBluetooth `writeValue(.withResponse)` of the same 20 bytes) |
| Lock → phone | 20-byte notification |

## 2. Frame (`FrameModelSecure`) — 20 bytes

```
 0     1     2     3 .. 18              19
+-----+-----+-----+--------------------+----------+
|type | num | tot | AES-128-ECB block  | XOR chk  |
|     |     |     | (16 bytes)         | (1 byte) |
+-----+-----+-----+--------------------+----------+
```

* `type` — `PacketType`: `01` PUBKEY, `02` PUBKEY_ACK, `03` AUTH, `04` UPDATE_EVENT,
  `05` APP_EVENT, `06` PUBKEY_REGMODE, `07` PUBKEY_ACK_REGMODE, `10` NACK
* `num`/`tot` — fragmentation: payload >15 bytes is split into ceil(n/15) frames
* **ciphertext** = `AES-128-ECB-NoPadding(key, userData)` where `userData` (15 B) =
  `[len(1)][validData(len)][random padding → 15]`; output truncated to 16 bytes
* **checksum** = XOR of bytes `0..18` (i.e. everything except the checksum byte)
* NACK frames (`type=10`) are **not encrypted**: `validData` = NACKType
  (`01` CRC, `02` TIMEOUT, `03` MISSING_FRAME, `04` DECRYPT_FAIL, `05` LEN, `06` COUNT, `FF` none)

## 3. Keys (`SecurityModel`)

Two AES-128 keys, both derived with the same KDF:

```
EK(key) = PBKDF2-HMAC-SHA1( password = SHA256_hex( hex(MD5(key)) || counter ),
                           salt     = lower(hex(key)),  iterations = 128,  dkLen = 16 )
# counter = "0000000000000000"  (Define.DEFAULT_COUNTER_KEY)
```

| Key | Value | Encrypts |
|---|---|---|
| **SKr / EKr** | long-term, stored on lock + phone. Set at registration: `SKr = SKc` of the reg session | `PT 01/02/03` handshake frames |
| **SKc / EKc** | per-connection: `SKc = SHA256(Curve25519(phone_priv, lock_eph_pub))` | everything else (`PT 05` app events) |

**Two traps in `calculateEKUsingPBKDF2` — both matter, and both were verified
against a real YMI70 capture:**

1. `SecureProtocolUtils.SHA256(String)` runs `hexStringToByteArray(str)` **before**
   hashing. So the PBKDF2 password is
   `SHA256(bytes.fromhex(hex(MD5(key)).upper() + counter))` — the hex text is
   *decoded*, not hashed as ASCII. (Hashing the ASCII text gives a completely
   different EKc; this was the bug that made every `PT 05` undecryptable.)
2. `generatePBKDF2Key` lowercases its password **and** its salt, so the PBE
   password/salt are the *lowercase hex strings* (`PBEKeySpec` char[]), i.e.
   the salt is 64 ASCII bytes, not the raw 32-byte key.

## 4. Normal-mode session (what the capture shows)

**The phone speaks first.** Connecting and waiting for a beacon makes the lock drop the
link before a single frame is exchanged.  `MainKeyListActivity` writes the pre-auth frame
as raw bytes on FFE1 as soon as the notification descriptor is written
(`ACTION_WRITE_DESCRIPTOR` → `notifyPreAuthEvent("000011" + sm.getBDAddress() + "31")`):

```
P→L  000011 <phone bdaddr(6)> 31      # raw 10 bytes, NOT a secure frame
L→P  0000 11 <lock bdaddr(6)> 30 00   # plaintext beacon = _11_PREAUTH_NORMAL_MODE
```

The address in the pre-auth frame is how the lock finds *our* credential slot, so it must
stay identical to the one used at registration (see `yalelink/localaddr.py`).

Then the ECDH starts:

```
P→L  PT_01 ×3  EKr( phone Curve25519 pubkey 32 B )               # 15+15+2 split
L→P  PT_02     EKr( "01" )                                      # publicKeyAckReceived
P→L  PT_01 ×3  (resent only on NACK: the app's GATT writes are not serialised, so a
                frame can arrive out of order → lock answers PT_10 NACK 06 (COUNT) /
                03 (MISSING); the app then resends its ``backupModelList`` verbatim.
                A clean single write per frame never triggers this.)
L→P  PT_02     EKr( "01" )
L→P  PT_01 ×3  EKr( lock ephemeral Curve25519 pubkey 32 B )
P→L  PT_02     EKr( "01" )        → SKc = SHA256(ECDH(priv, lock_pub)); EKc = PBKDF2(SKc)
P→L  PT_03     EKr( CRC32(SKc) as 4 raw bytes )                  # proof we derived the same secret
L→P  PT_03     EKr( "01 01" )                                   # auth OK (lock persists SKr ← SKc when 2nd byte == 01)
L→P  PT_05     EKc( legacy iRevo FrameModel: lock status )
P→L  PT_05     EKc( legacy FrameModel: commands — e.g. Events._10_LOCK_OPERATION )
L→P  PT_05     EKc( response ) / PT_10 plaintext NACK on error
```

**Observed on a YMI70 (fw 48) with the Android app** (HCI snoop, handle 5 and 6 —
two unlocks in a row, both accepted; addresses below are synthetic):

```
P→L  000011 BEEF00AABBCC 31           pre-auth
L→P  000011 C0FFEE123456 30 00        beacon (mode 11)
P→L  010103 39D784B6…  010103 906EAC9E…   ← two "1/3" frames: write race
L→P  100101 01 06 …                    PT_10 NACK 06 (FRAME_COUNT_ERROR)
P→L  010303 A4C9305C…
L→P  100101 01 03 …                    PT_10 NACK 03 (MISSING_FRAME)
P→L  010103 39D784B6…  010203 8819617B…  010303 A4C9305C…   ← verbatim resend
L→P  020101 1AE4D673…                  PT_02 "01"
L→P  010103 169DDCB4…  010203 EE2FF8FB…  010303 A7DFA6B5…   ← lock pubkey
P→L  020101 AD82EF33…                  PT_02 "01"
P→L  030101 F92CCDD7…                  PT_03 CRC32(SKc) — 4 raw bytes, not the 8 ASCII hex chars
L→P  030101 CAFD7D85…                  PT_03 "0101" → authenticated
L→P  050102 8EA6949F…  050202 5EE1E4A7…                    PT_05 status
P→L  050101 42C95DB5…                  PT_05 unlock command
```

The important detail: the Android app's write queue is **not** serialised, so frames can
reach the lock out of order (here a second `1/3` right after the first). The lock answers
with a plaintext `PT_10` NACK and the app resends `backupModelList` verbatim — the *same*
ciphertext (same random padding), not a re-encryption. Our client writes one frame at a
time and never hits this, so it does not need the resend logic.

Inside `PT_05`, the plaintext `validData` is the **legacy iRevo `FrameModel` string**
(`event + source + counter + data + checksum`), i.e. the protocol already implemented in
`yalelink/protocol.py`. The secure layer is just an ECDH/PBKDF2 + AES envelope around it.

Unlock: `notifyCommand(Events._10_LOCK_OPERATION, LockOperation._00_OPERATION_PERMANENT_UNLOCK, …)`
built with `FrameModel.makeSmartPhoneEventFrameWithEvent(event, Sources._A0_SOURCE_SMARTPHONE_EVENT, frameCounter, op)`
then wrapped in `PT_05`.

### `_10` ACK, and the `12` state you get for the whole unlock cycle

Measured on a YMI70 during an unlock (`-v` client log):

```
22.833  P→L  05 _10 A0 03 01 00        unlock command
22.833  L→P  05 _10 B1 03 00           ACK — empty payload, "received"
23.267  L→P  05 _30 B0 0E 02 19 04     alarm _1904 (unlock in progress)
25.396  L→P  05 _11 B1 04 01 12        ← status = 12
26.447  L→P  05 _11 B1 05 01 12
…                                      (12 repeats every poll, ~8 s)
31.322  L→P  05 _30 B0 0F 02 1B 01     alarm _1B01 AUTO_LOCK_LOCKED — door was open, cycle over
```

Two separate traps, both of which made a *successful* unlock look like a failure:

1. **The `_10` ACK is not the result.** Its payload is empty; it only means
   "command received". The motor starts afterwards.
2. **`12` is a real state, not garbage.** It is
   `_12_MOTOR_UNLOCK_DOOR_CLOSE` — *bolt pulled back, door still shut* — and the
   firmware reports it through `_11` for the **entire** motor cycle (~8 s here),
   replacing it with `00` only once the door is actually opened. The app's
   `NProtocolEnums.LockState.getLockStateType()` folds both `"00"` and `"12"`
   into `_00_STATE_PERMANENT_UNLOCK`, so `12` **means unlocked**.
   Our client rejected it as "Unexpected lock status payload 12", kept polling,
   and by the time it gave up the auto-lock had fired and `_11` was back to
   `FF` — so it printed "bolt did not move" for an unlock that had worked.

The same applies in the other direction: `_21_MOTOR_LOCK_DOOR_OPEN` (deadbolt
out, door standing open) is a **locked** state, even though "door open" sounds
unlocked.

`YaleSecureClient.set_lock_state()` therefore sends `_10`, waits a `settle`
interval, then polls `_11` until it reports the requested state, treating
`00`/`12` as unlocked and `FF`/`21` as locked. It returns `False` only when the
bolt genuinely never moved (jam, inner force-lock, low battery), so a real
failure is still reported instead of silently passing.

### How the app itself tracks this

`ActionActivity` never polls after a `_10`. It reacts to the lock's own
`_30_ALARM_REPORT`: `_1901_RF_UNLOCK` / `_13_KEYPAD_UNLOCK` / `_1601`…`_1602` set
UNLOCKED, `_1801_RF_LOCK` / `_1B01_AUTO_LOCK_LOCKED` / `_12` set LOCKED, and
`_57_USER_CREDENTIAL_UNLOCK` also sets UNLOCKED. Polling `_11` is our
substitute for that event stream, which is why the mapping above has to be
right.


## 5. Registration mode (fresh phone / our Mac)

Lock advertises `ZERO_MODE_REG_NEW = 12` → `_12_PREAUTH_REGISTRATION_MODE`. `SecurityModel`
is created with **no SKr** → `PT 06/07` frames are plaintext.

**The phone opens with a pre-auth frame here too** (HCI capture, handle 8, Android app):
`000012<phone bdaddr>` → the lock answers `000012<lock bdaddr>3000`, and *then* the
PT_06 pubkey goes out.  We send it to match the app (the lock accepts PT_06 straight
away as well).

```
P→L  0000 12 <phone bdaddr(6)>        # raw pre-auth (registration mode)
L→P  0000 12 <lock bdaddr(6)> 30 00   # plaintext beacon
P→L  PT_06 ×3  PLAINTEXT( our Curve25519 pubkey 32 B )
L→P  PT_07     PLAINTEXT( "01" )                              # lock ACKs our key
L→P  PT_06 ×3  PLAINTEXT( lock ephemeral pubkey )             # firmware sends PT_06, not PT_01
P→L  PT_07     PLAINTEXT( "01" )  → SKc/EKc
L→P  PT_05     EKc( _72 SUB_AUTH challenge )
L→P  PT_05     EKc( _70 SUB_CONNECTION: regCount + lock BD address )   # needs a _74-wrapped ACK
L→P  PT_05     EKc( _34 GET_TIME — bare frame; answer with "yyMMddHHmm" + 02 )
L→P  PT_05     EKc( _77/_78/_79 ids )                                  # need _74-wrapped ACKs
L→P  PT_05     EKc( _73 SUB_PROVISION: counter_keys )  → lock stores SKr ← SKc;
P→L  PT_05     EKc( _74( _73 + "<keyIndex>10" ) )                      # MUST be wrapped
```

`_73` does **not** carry our slot index — it is `00 <counter_keys(7)> 00 00 00`
and the trailing six hex are non-zero only for an already-registered phone
(`FragementReg8` shows the "already registered phone" dialog on that). The index
in the ACK is allocated by the phone, `max(existing) + 1` (or `regCount + 1`),
formatted as `HexInt(index) + "10"` → `04 10` for the fourth phone.

**Verified on hardware (YMI70 fw 48):** the first `PT_05` the lock
sends in registration mode decrypts to

```
74 B0 C8 0B  70  00 02 C0 FF EE 12 34 56 03 00  D7
│            │   │  │  └─ lock BD address (matches the beacon exactly)
│            │   │  └─ bdAddrSource = 02 (_02_PACK_BDADDRESS)
│            │   └─ bridgeProvisioned = 00
│            └─ _70 SUB_CONNECTION_EVENT
└─ _74_IREVO_EVENT wrapper: [74][src][count][len][innerEvent][innerData…][key]
                                                          ▲ no inner length byte
```

Three traps here, all of them silent on the wire:

1. **No inner length byte.** The outer `len` counts the inner event byte *plus*
   its payload (`FrameModel.makeFrameModel` does `length - 1` and takes
   `substring(10)`). Treating the byte after the inner event as a length swallows
   the first payload byte, which shifts `bdAddrSource`/`bdaddr`/`regCount` by one
   and yields a plausible-but-wrong BD address.
2. **The `_70` payload is 10 bytes, not 9 or 12.** `ConnectionDataModel` splits
   20 hex chars: `[bridgeProd][bdAddrSource][bdaddr(6)][regCount][connMode]`.
   Here `regCount = 03`.
3. **Replies to sub events must be `_74`-wrapped too.** Sending a bare
   `70 A1 …` makes the lock go silent and the session times out; the correct
   form is `74 A1 01 08 70 00 <bdaddr(6)> <XOR>`
   (`protocol.wrap_irevo_frame`). `0x10`/`0x11` lock operations are the
   exception — those travel bare.

After the `_70` ACK the lock asks for the clock — `_34_GET_TIME`
(`34 B0 D5 00 51`, bare, **not** `_74`-wrapped) — and expects the bare answer
`34 A1 <count> 0B "yyMMddHHmm" 02` (ten ASCII digits + the mode byte `02`).
Ignoring it stalls the session right there (`ERROR: timed out`), which is exactly
what early live runs did before this was implemented.

Once the clock is answered the lock sends `_77` module unique key, `_78` lock
product ID and `_79` protocol version, each expecting a `_74`-wrapped ACK, and
only then `_73` provision with the new key index.

Note the rule, taken straight from `FrameModel.makeSmartPhoneEventFrameWithEvent`:
**wrapping is decided by the event, never by the payload length.** The switch
enumerates 37 events (`_70 _71 _72 _73 _76 _77 _78 _B1…_BE _A1…_AF _C1 _C2 _C3`)
and every one of them goes inside a `_74` envelope, *even when it carries data* —
`_73` always does (`"0410"`), and it is still wrapped. Only events outside that
list (`_10`, `_11`, `_34`, `_38`) travel bare. `protocol.SUB_EVENTS_WRAPPED` is
that list; gating the envelope on `if not data` is wrong and sends a bare `_73`
ACK, which the lock ignores — the registration then looks finished on our side
while the lock has stored nothing.

**How to verify a registration actually took.** The saved `SKr` proves nothing —
the lock is the one that has to keep the key. Ask it: `_BC_SUB_MODULE_SAVED_BDADDRESSES`
(`yale_unlock.py phones`) makes the lock list its stored slots
(`data[6:]` = `<slot><bdaddr(6)>` repeated, per `CredentialsActivity`). If our
phone address is not in that list, the registration did not take and the lock
must be put back into REGISTRATION mode.

**The slot is keyed by the address in the registration pre-auth.** A registration
that reaches `_73` without first sending `000012<addr>` still leaves a working
slot on the YMI70 (fw 48): tested on hardware, a registration *with* the pre-auth
was followed by the same `0200` as one *without*.  Lookup on normal-mode
connections is strictly by address, though: presenting the Android phone's
address made the lock answer PT_10 NACK `04` (it used the Android slot's SKr
and could not decrypt our Mac-encrypted frame).  Keep the pre-auth — it is what
the app does — but it is not what fixes `0200`.

**SKr is a rolling key.** When the lock answers PT_03 with `0101`, the app
overwrites its stored `SKr` with this session's `SKc`
(`handleSecureModel` case 3 → `storeSKToKeyStore(skc)`), so every successful
authentication rekeys the pair.  A slot that has never authenticated once keeps
the `SKr` it was provisioned with.

The `_72` challenge answer uses the legacy `EncryptionUtil.encodeCounterDataForRegistration`
(the `(chal[i] + key[PERM[i]]) & 0xFF` math already implemented).

Entering reg mode on YMI70: hold the registration button on the lock body until it beeps
(advertises `iRe_PK` with `ZERO_MODE_REG_NEW`), or trigger from the lock's master menu.

## 6. Legacy `_00_OPERATION_PERMANENT_UNLOCK` frame (what the lock needs to open)

From `NProtocolEnums.LockOperation`. Exact `FrameModel` layout in `NProtocol`/`FrameModel`
(see `yalelink/protocol.py`).

## 7. Key storage on the lock

The lock keeps `SKr` per paired phone (keyIndex slot). Normal-mode handshake proves
knowledge of `SKr` via `CRC32(SKc)` and EKr-encrypted frames. Re-registering from the Mac
will add a new slot with `SKr = SKc_mac`; existing phone slot is untouched.

A slot is identified by the **phone BD address**, sent in the normal-mode pre-auth
frame (`000011<addr>31`) and in the `_70` ACK payload (`00<addr>`). macOS does not
expose its controller MAC, so the address is generated once and persisted in
`~/.config/yalelink/phone_address`; it must never change after registration or the
lock will not find our slot. `_BC_SUB_MODULE_SAVED_BDADDRESSES` (`yale_unlock.py phones`)
lists what the lock actually stored — the only reliable proof that a registration
completed.
