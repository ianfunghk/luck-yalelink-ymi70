# QUICKSTART — YMI70 內置藍牙（secure dialect）

一份可以照住打指令嘅逐步指南，由零到可以開門。只針對 **YMI70 內置藍牙模組**（`secure` dialect，藍牙名 `iRe_PK`）。

> 呢份文件只講「點做」。想知「點解」請睇 [README.md](README.md) 同 [BLE_MAIN_PROTOCOL.md](BLE_MAIN_PROTOCOL.md)。

## 開始之前

| 需要嘅嘢 | 說明 |
|---|---|
| 一部 Mac | 要長期擺喺門鎖藍牙範圍內（大約 5–10 米，視乎牆身） |
| macOS 藍牙 | System Settings → Bluetooth **On** |
| YMI70 門鎖 | 內置藍牙模組，`scan` 會見到 `iRe_PK` |
| 門鎖註冊掣 | 步驟 3 要用（實體掣，喺門鎖機身） |

第一次由 terminal 行 BLE 指令，macOS 可能會彈藍牙權限提示，撳 **允許**。

## 步驟 1：安裝

```bash
cd luck-yalelink-ymi70   # 換成你 clone 落嚟嘅位置
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
export PYTHONDONTWRITEBYTECODE=1   # macOS 系統 Python 會將 cache 寫去 workspace 外，呢個 env 可以避免
```

> `PYTHONDONTWRITEBYTECODE=1` 每開一個新 terminal 都要 export。嫌麻煩可以加落 `~/.zshrc`。

## 步驟 2：搵門鎖 UUID

```bash
./.venv/bin/python yale_unlock.py scan
```

預期輸出（重點行）：

```
iRe_PK  address=<UUID>  rssi=-60
  service uuids : 687affe0-ec41-482e-87d9-d05230c28f42
  BLE_Main advt : bd=<MAC> mode=10 (NORMAL) source=00 alarm=0 fw=<version>
```

記低 `address=` 後面嗰串 UUID，然後 export：

```bash
export YALELINK_ADDRESS=<UUID>
```

> UUID 係 macOS CoreBluetooth 派俾門鎖嘅 identifier，同一部 Mac 對同一把門鎖會保持一樣。換 Mac 就要重新 `scan`。

## 步驟 3：一次性註冊呢部 Mac

呢一步會令門鎖當呢部 Mac 係一部「電話」，同 Yale Link app「加入電話」係同一個機制。**只需要做一次。**

1. **先喺 Mac 行 `register-secure`**（佢會連續掃 60 秒，唔使趕）：

```bash
./.venv/bin/python yale_unlock.py register-secure --address <UUID>
```

2. **再去門鎖長按註冊掣直至「嗶」一聲**。門鎖進入註冊模式（`mode=12`）後，Mac 上嘅命令會自動捉到佢並即刻連線。註冊模式有時限（約 60 秒），所以要先起命令、後長按，唔好調轉。
3. 如果命令話 `Lock is not in REGISTRATION mode (mode=10)`，即係門鎖喺連線前已經離開咗註冊模式 —— 再長按多次，再行一次。

預期輸出：

```
Connecting to <UUID> (lock must be in REGISTRATION mode) ...
Still scanning for up to 60 s — if the lock is not in REGISTRATION mode yet,
hold its registration button until it beeps now; this command will pick it up.
Registered as key index 1. Lock BD address XX:XX:XX:XX:XX:XX.
```

如果 60 秒內門鎖都冇出現（或者冇入註冊模式），程式會報錯：

```
ERROR: Scan saw 39 Bluetooth devices but none was the lock. Is the lock awake (touch the keypad) and in range?
```
```
ERROR: Lock is not in REGISTRATION mode (mode=10); it must advertise mode=12. Hold the registration button on the lock until it beeps, then retry.
```

成功後：

* 長期金鑰 SKr 會儲存喺 `~/.config/yalelink/skr`（權限 0600，32 bytes）
* 門鎖會多一個 credential slot 俾呢部 Mac，原有電話繼續用到
* **呢部 Mac 嘅「電話地址」會自動儲存喺 `~/.config/yalelink/phone_address`**

> 最後一項好重要：門鎖係用 pre-auth frame（`000011<電話地址>31`）裡面嘅地址去認你個 credential slot。macOS 唔會公開 Bluetooth MAC，`system_profiler` 有時讀到、有時讀唔到，所以註冊成功後程式會即刻把當時用嘅地址固定寫入檔案。之後每次 unlock 都會用同一個地址。**如果冇咗呢個檔案，就等於換咗部電話，門鎖會認唔到你，要重新 `register-secure`。** 請同 `skr` 一齊備份。

* 如果 `export YALELINK_ADDRESS` 咗，`--address` 可以省略

> SKr 冇咗就要由頭再註冊。請唔好 commit 入 git，亦唔好抄去第二部機。

> **分享 log 之前請注意**：`-v` 同 `--log-file` 會包含成個 session 嘅 frame。加埋 `--diag-secrets`（或 `YALELINK_DIAG_SECRETS=1`）連 session key 都會寫出嚟 —— 有咗佢任何人都可以扮你部機開門。貼上網之前一定要睇清楚。

## 步驟 4：日常解鎖

```bash
export YALELINK_DIALECT=secure

./.venv/bin/python yale_unlock.py status --dialect secure
./.venv/bin/python yale_unlock.py unlock --dialect secure
./.venv/bin/python yale_unlock.py lock   --dialect secure
```

`status` 會輸出 `LOCKED` 或者 `UNLOCKED`。

> 設咗 `YALELINK_DIALECT=secure` 之後 `--dialect` 可以省略。想試又唔想真係郁門鎖，加 `--dry-run`：只會印出 frame，唔會寫入。

### 檢查「電話地址」

門鎖用電話地址配對 credential slot，所以 unlock 之前可以先確認：
```bash
./.venv/bin/python yale_unlock.py phone-address
```

```
Phone address : 0B:AD:CA:FE:12:34
Compact form  : 0BADCAFE1234
Source        : /Users/you/.config/yalelink/phone_address
```

呢個值必須同 `register-secure` 當時印出嘅 `Phone address used for this slot:` 一致。萬一你以前用咗另一個地址註冊（例如程式舊版本冇自動儲存），可以直接指定返：

```bash
./.venv/bin/python yale_unlock.py phone-address 0B:AD:CA:FE:12:34
```

改完再試 `unlock`，唔需要重新註冊。真係唔記得舊地址，就要重新 `register-secure`。

### 確認門鎖真係有存低你（最重要）

`~/.config/yalelink/skr` 存在**唔代表**門鎖認你 —— 個 key 要門鎖自己寫入先算數。要問返門鎖：

```bash
./.venv/bin/python yale_unlock.py phones --dialect secure
```

```
Lock knows 3 phone slot(s) (lock BD C0FFEE123456):
  slot 01  BE:EF:00:AA:BB:CC
  slot 02  BE:EF:00:AA:BB:CC
  slot 03  0B:AD:CA:FE:12:34  <-- this machine
```

如果見到 `This machine (...) is NOT among them`，即係註冊冇成功寫入門鎖，要重新 `register-secure`（需要再長按註冊掣）。呢個指令係唯一可信嘅驗證方法。

## 步驟 5：俾賓客遠端解鎖（server）

> **安全前提：** server 預設只 listen `127.0.0.1`，只可以由本機或 Tailscale 存取。**永遠唔好**將 8787 port 直接暴露上網（port-forward），一定要經 Tailscale 或者有認證嘅 HTTPS tunnel。

### 5.1 產生 token（只做一次，記低佢）

```bash
export YALELINK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
```

### 5.2 先以 dry-run 試行

```bash
export YALELINK_DIALECT=secure
export YALELINK_DRY_RUN=1        # 1 = 只記 log，唔會真係解鎖
./.venv/bin/python yale_server.py  # http://127.0.0.1:8787
```

瀏覽器開 `http://127.0.0.1:8787/?token=<YALELINK_TOKEN>`，見到 **Unlock door** 掣就代表正常。頁面會將 token 放入表單嘅 hidden field，所以撳 **Unlock door** 或者 **Create guest link** 都唔需要再喺 URL 帶 token；reload 之後照樣用得。

> **關於 `?token=` URL：** 呢條 URL 會留喺 browser history，亦會出現喺 screenshot 同埋同步嘅 tab 入面。只喺你信任嘅裝置開呢個頁面；自動化（Shortcuts、script）請改用 `Authorization: Bearer` header。如果呢條 URL 曾經喺你控制唔到嘅裝置出現，請重新產生 `YALELINK_TOKEN`。

確認無誤後 Ctrl-C 停 server，改 `export YALELINK_DRY_RUN=0` 再起過。

### 5.3 開機自啟（launchd）

```bash
cp com.yalelink.server.plist ~/Library/LaunchAgents/
nano ~/Library/LaunchAgents/com.yalelink.server.plist
```

填入 `YALELINK_ADDRESS`（步驟 2 嘅 UUID）同 `YALELINK_TOKEN`，確認 `YALELINK_DRY_RUN` 係 `1`，然後：

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.yalelink.server.plist
```

Log 會寫去 `~/Library/Logs/yalelink.err.log`。要停就：

```bash
launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.yalelink.server.plist
```

### 5.4 賓客連結

* 喺主頁 `Create guest link`（分鐘 + 誰）建立一次性連結，**15 分鐘後失效**，用咗即作廢。
* 將連結（`http://<mac-tailscale-ip>:8787/g/<code>`）經任何方法送俾賓客。
* 賓客撳開連結就會即刻解鎖，唔需要 token。

> 賓客連結只會經 Tailscale IP 存取，所以賓客都 **必須先加入你嘅 Tailscale network**，或者你另開有認證嘅 HTTPS tunnel。

### Endpoint 一覽

| Endpoint | 需要 token | 用途 |
|---|---|---|
| `GET /` | 是 | 網頁：Unlock 掣 + 建立賓客連結 |
| `POST /unlock` | 是 | 解鎖（iOS Shortcuts 用 Bearer header） |
| `POST /guest` | 是 | `ttl=<分鐘>&label=<誰>` → 一次性連結 `/g/<code>` |
| `GET /g/<code>` | 否 | 賓客開連結即解鎖 |
| `GET /status` | 是 | 最近 50 個事件（audit log） |

## 常見問題

### 掃唔到門鎖

* 檢查 macOS 藍牙係咪 On，同埋門鎖喺範圍內。
* 第一次行 BLE 會彈 macOS 藍牙權限提示，撳允許。如果之前拒絕咗，去 System Settings → Privacy & Security → Bluetooth 重新允許。
* 重試 `scan`，有時候門鎖廣播間歇性。
* **門鎖瞓咗就唔廣播。** 觸控鍵盤喚醒門鎖，見到鍵盤亮燈先至好行 `scan`。`register-secure` 搵唔到門鎖時會話 "Scan saw N Bluetooth devices but none was the lock" —— N 大過 0 即係 Mac 藍牙正常，只係門鎖冇廣播。

### `register-secure` 失敗

* **最常見：門鎖根本唔係註冊模式。** 每次 `scan` 都要見到 `mode=12 (REGISTRATION)` 先至好行 `register-secure`。見到 `mode=10 (NORMAL)` 即係門鎖未入註冊模式。
* 點樣入註冊模式：喺門鎖機身搵註冊掣（通常係一個細孔或者 "R" 掣），**長按直至門鎖「嗶」一聲**。唔係撳一下，係長按。
* 註冊模式有時限（約 60 秒，同 Yale Link app 嘅 `REG_TIMEOUT` 一樣），過咗就會自動返回 NORMAL。所以要先起 `register-secure`（佢會掃 60 秒），再去門鎖長按。
* RSSI 太弱（例如 -88）都會令連接失敗。將 Mac 拎近門鎖（-60 以上最好）。
* **`Connection timed out` / `ERROR: could not connect over Bluetooth after retrying`**：呢個係 BLE link 層面失敗，一條 frame 都冇送出去，**唔係**協定問題。macOS CoreBluetooth 對間歇性廣告嘅裝置好易第一次連唔到。程式而家會自動重新 scan 再試（共 3 次，同 Yale Link app 一樣）；如果三次都失敗：
  * 將 Mac 拎近門鎖（-60 dBm 以上），觸控鍵盤喚醒門鎖
  * 確認 `scan` 仍然見到 `mode=12`，否則門鎖已經離開註冊模式，要重新長按
  * 等 2–3 秒再行一次
* **`-v` 見到 `Scan found lock … mode=12 rssi=-88` 之後 `Connect attempt 1/3 failed: TimeoutError`**：門鎖**係**被搵到而且喺註冊模式，但連線 hang 死。`rssi=-88` 或更差係主因 —— 訊號太弱 CoreBluetooth 完成唔到 connection。將 Mac 拎近門鎖至 -70 以上先再試。程式而家一見到門鎖廣告就即刻停止掃描並連線（同 app 一樣），唔會再用過時嘅裝置物件。
* 加 `-v` 睇每個 frame 同每個 scan 決定（**注意 `-v` 要擺喺 subcommand 之前**：`./.venv/bin/python yale_unlock.py -v register-secure --address <UUID>`）。`-v` 會顯示 `Scan found lock bd=… mode=… rssi=…`、`Lock not found yet; still scanning`、`Connect attempt 1/3 failed` 等行 —— 呢啲先係判斷問題嘅關鍵。門鎖拒絕我哋嘅 public key 會見到 `02` 回應異常；解密失敗會見到 `NACK 04`。
* `-v` 唔會再顯示 bleak/CoreBluetooth 嘅 DEBUG 行（之前每個裝置每次廣告印一行，幾百行將重要嘅 INFO 沖走）。真係要睇 Bluetooth 底層先加 `--ble-debug`。

### `unlock` 失敗

* `ERROR: timed out talking to the lock (out of range, busy, or wrong SKr)`：門鎖可能離得太遠，或者有另一部電話緊接駁緊。門鎖一次只接受一個 client。
* `ERROR: lock did not accept authentication`：`~/.config/yalelink/skr` 同門鎖唔夾（例如門鎖 reset 過）。要重新做步驟 3。
* **`Lock is in 3-MINUTE LOCKOUT (beacon mode 1A)`**：門鎖拒絕咗太多次 handshake（每次 auth 失敗都計一次），會唔理你 3 分鐘。**唔好再試** —— 等 3 分鐘先再行 `unlock`。如果 3 分鐘後仍然 `Lock rejected authentication: 0200`，先至係 SKr 真係有問題。
* **`Lock rejected authentication: 0200`** 而 `-v` 入面 `ECDH complete` 只出現**一次**：門鎖 ACK 咗我哋個 public key、送咗佢嘅 ephemeral key、我哋送咗 `CRC32(SKc)`，但門鎖計出嚟嘅 SKc 同我哋嘅唔同 —— 即係本機嘅 `~/.config/yalelink/skr` 同門鎖存住嗰格唔夾。**真正嘅根因已經修好**：PT_03 嘅 proof 一定要送 **4 個 raw bytes**（`bytes.fromhex("d0102ce3")`），唔可以送 8 個 ASCII 字元（`"d0102ce3"` 嘅 `38 36 …`）。送 ASCII 會令長度位變 `08`，門鎖按 `04` 讀 4 bytes 就對唔上，永遠回 `0200`。舊版程式就係錯在呢度。每次失敗會 lockout 3 分鐘。
* **`After : LOCKED  (bolt did not move)`** 而門明明開咗：呢個係第二個已修好嘅 bug。門鎖解鎖期間，`_11` 唔會答 `00`，而係答 **`12`** —— 即 `_12_MOTOR_UNLOCK_DOOR_CLOSE`（門栓已縮、門未開），而且會**成個摩打週期都答 `12`**（實測約 8 秒），直到你真正推開門先變 `00`。舊版程式當 `12` 係「unexpected payload」，於是繼續輪詢，等到 timeout 時門鎖嘅 auto-lock 已經回鎖，`_11` 已經變返 `FF`，所以報「bolt did not move」。**`12` 其實等於已解鎖**（app 嘅 `getLockStateType` 將 `"00"` 同 `"12"` 都歸為 `_00_STATE_PERMANENT_UNLOCK`）。同理 **`_21` 係「已上鎖」**（門栓伸出、門開住）。詳見 `BLE_MAIN_PROTOCOL.md` §4。
* `ERROR: Bluetooth connection closed by the lock` 而且 `-v` 完全冇 frame：正常模式係**手機先開口**。程式會自動先寫 pre-auth（`000011<電話地址>31`），門鎖見到先會回 beacon。如果門鎖即刻斷線，通常係**電話地址同註冊嗰個唔同** —— 用 `phone-address` 核對（見步驟 4）。

### Server 回 401 Unauthorized

* Token 錯。確認 browser URL 嘅 `?token=` 或者 `YALELINK_TOKEN` 同啟動時用嘅一樣。

### 想剷走呢部 Mac 嘅註冊

* 刪除 `~/.config/yalelink/skr`。呢部 Mac 之後唔可以再解鎖，要重新做步驟 3。
* 要徹底由門鎖移除 credential slot，就要喺門鎖上面做 factory reset 或者用 Yale Link app 刪除電話（App 2026 年 12 月 31 日停運前）。
