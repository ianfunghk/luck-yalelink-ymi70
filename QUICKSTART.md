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
| 桌面電腦（macOS／Windows／Linux）+ Chrome 或 Edge | 可選：用 `web-direct/` 網頁 app（`yalelink-web-direct`）直接經藍牙開門（步驟 6）。唔需要 Mac 長期開機；已經 host 咗喺 GitHub Pages，唔使自己 build。**Android 12 或更新版本用唔到**（門鎖唔會喺瀏覽器嘅裝置選擇器出現，詳見步驟 6） |
| 任何手機瀏覽器（iOS Safari、Android Chrome）| 可選：用 `web-bridge/` 網頁 app（`yalelink-web-bridge`）經步驟 5 嘅 server 開門（步驟 7）。Android 12+ 一樣用得。已經 host 咗喺 GitHub Pages，唔使自己 build。 |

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

設定可以寫入 `.env`（推薦，唔使每次 export）：

```bash
cp .env.example .env
nano .env         # 填 YALELINK_TOKEN、YALELINK_ADDRESS、YALELINK_DIALECT=secure、YALELINK_DRY_RUN=1
./.venv/bin/python yale_server.py  # http://127.0.0.1:8787
```

已經 export 咗嘅環境變數會**蓋過** `.env`，所以用 launchd 嘅設定照樣有效。

或者用環境變數：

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
| `GET /api/health` | **否** | bridge app「測試連線」用：`{"ok":true,"server":"yalelink-bridge","version":1,"key_mode":"server"}` |
| `GET /api/status` | 是（只接受 Bearer header） | 門鎖狀態 `{"ok":true,"locked":true/false}` |
| `POST /api/unlock` | 是（只接受 Bearer header） | 解鎖，回 `{"ok":true,"locked":false}` |
| `POST /api/lock` | 是（只接受 Bearer header） | 上鎖，回 `{"ok":true,"locked":true}` |

> `/api/*` 唔接受 `?token=`，token 只可以放喺 `Authorization: Bearer` header。

## 步驟 6：用網頁 app（`web-direct/`，`yalelink-web-direct`）開門

前面步驟 1–5 嘅路徑要一部 Mac 長期擺喺門鎖附近。如果唔想咁做，可以用 `web-direct/` 入面嘅網頁 app：佢同一個 `secure` 協定，但改為由**電腦瀏覽器直接**經藍牙同門鎖講嘢，唔需要 Python、唔需要 server、唔需要帳戶。安裝咗之後由桌面撳一下就開到門。

> **Android 12 或更新版本用唔到呢個網頁 app。** 由 Android 12 開始，Chrome 宣告 `BLUETOOTH_SCAN` 權限時帶 `neverForLocation` 旗標，Android 會將符合 iBeacon／Eddystone 黑名單嘅廣告過濾走 —— 門鎖（`iRe_PK…`）嘅廣告正正被呢個過濾器捉到，所以門鎖**永遠唔會出現喺瀏覽器嘅裝置選擇器**，即使佢喺手機藍牙設定同 nRF Connect 入面都見到。網頁冇辦法繞過呢個限制（Chromium issue [1296054](https://crbug.com/1296054) / [1324831](https://crbug.com/1324831)）。如果要用 Android 12+ 手機開門，請用步驟 5 嘅遠端解鎖 server（Mac／PC 長期擺喺門鎖附近）配搭步驟 7 嘅 bridge 網頁 app。
>
> 網頁 app 同「步驟 5 遠端解鎖 server」係兩樣嘢：server 係部機留喺門鎖旁邊幫你轉發請求；網頁 app 係客戶端本身擺咗喺你用緊嗰部電腦上面。兩樣可以並存，但**唔好同時**用網頁 app 同另一部裝置駁去門鎖 —— 門鎖一次只接受一個 client。

### 6.1 打開 app（已經 host 咗）或者自己 build

**唔使 build 嘅方法：** GitHub Actions 會喺每次 push 到 `main` 時自動 build 同發佈呢個 app。直接用電腦嘅 Chrome／Edge 開：

**<https://ianfunghk.github.io/luck-yalelink-ymi70/web-direct/>**

開得咗就直接跳去 6.3 安裝。想自己 host（例如離線 USB、自己嘅 Tailscale）先要先 build：

`web-direct/dist/` 係 build 產物，**唔喺 git repo 入面**（已經寫入 `.gitignore`），所以一定要自己 build：

```bash
cd web-direct
npm install
npm run build          # 會先做型別檢查，再產生 web-direct/dist/
```

預期輸出（最後幾行）：

```
✓ built in 214ms
PWA v0.21.2
mode      injectManifest
precache  9 entries (63.14 KiB)
files generated
  dist/sw.js
```

### 6.2 放上 HTTPS

Web Bluetooth 只可以喺 **HTTPS 或者 `localhost`** 上面行，直接雙擊 `index.html` 用 `file://` 開係唔會用到嘅。所以要將成個 `web-direct/dist/` 資料夾放去任何一個 static **HTTPS** host（GitHub Pages、`tailscale serve` 一個資料夾、或者任何你控制嘅網頁空間）。Build 用嘅係相對路徑，放喺任何 sub-path 都得，唔使重新 build。**唔好用純 HTTP**，否則瀏覽器會當 Web Bluetooth 唔存在。

只想喺**本機**快速試一試，可以：

```bash
npx vite preview --host 127.0.0.1      # http://127.0.0.1:4173
```

然後喺**同一部電腦**嘅 Chrome 開 `http://127.0.0.1:4173`。`localhost` 都算安全 context，但由第部電腦開就一定要用 HTTPS URL 先至可以安裝。

### 6.3 安裝去電腦

1. 用 Chrome 或者 Edge 開嗰個 HTTPS URL（本機試就開 `http://127.0.0.1:4173`）。
2. 撳頁面上嘅 **Install app**（瀏覽器願意俾你安裝時先會出現），或者去瀏覽器選單揀 **安裝應用程式／Install app**。
3. 之後由桌面或者 launcher 開個 app。Service worker 已經將成個 app 快取咗，離線都用得，執行時唔會下載任何嘢。

### 6.4 設定金鑰 — 兩個方法

**A. 由 app 註冊**（門鎖要先入註冊模式）

1. 同步驟 3 一樣，喺門鎖機身**長按註冊掣直至「嗶」一聲**。註冊模式有時限（約 60 秒）。
2. 喺 app 撳 **Register**，跟住畫面嘅步驟。
3. 瀏覽器會彈出自己嘅裝置選擇器（**唔使**先喺電腦設定度做系統級「配對」）。揀名為 `iRe_PK…` 嘅門鎖。
4. 門鎖會發出一個新嘅金鑰，儲存喺瀏覽器嘅 IndexedDB。原有電話繼續用到。

**B. 由 Python CLI 匯入**（如果步驟 3 已經喺 Mac 註冊咗）

1. 喺 Mac 讀取 `~/.config/yalelink/skr`（64 個 hex 字元）同 `~/.config/yalelink/phone_address`（12 個 hex 字元）。
2. 喺 app 撳 **Import**，貼上兩個值，然後撳 **Save key**。

> 電話地址**一定要**係註冊當時用嗰個 —— 門鎖係用佢嚟搵你嘅 credential slot。用錯咗會連線後即刻被斷開。

### 6.5 日常使用

開 app → 撳 **Connect**（第一次會彈出裝置選擇器，之後會記住）→ **Unlock**／**Lock**／**Refresh status**。

想確認門鎖真係有存低呢個電話地址，去 **Phones** 畫面撳 **Read phones from the lock**：佢會問門鎖記住邊啲電話，並標示你自己嗰格 —— 同 `yale_unlock.py phones` 一樣，係唯一可信嘅驗證方法。

連線會喺 tab 被切去背景、或者門鎖離開藍牙範圍時斷開，再撳 **Connect** 就得。

### 6.6 備份

金鑰只係存喺瀏覽器嘅 IndexedDB，**清咗瀏覽器資料就要重新註冊**。去 **Settings** 撳 **Create encrypted backup**，用你自己揀嘅 passphrase 加密匯出金鑰同電話地址；換機時用 **Restore** 匯入返。

> 同 Python 嗰條路嘅分別：金鑰唔係存喺 `~/.config/yalelink/`，而係存喺瀏覽器嘅 IndexedDB。兩邊嘅 `SKr` 可以一樣（用 Import），但請唔好將 `SKr`、電話地址或者 `-v` log 貼上網。

## 步驟 7：用手機經 bridge 開門（`web-bridge/`，`yalelink-web-bridge`）

步驟 5 嘅 server 已經可以俾賓客開門，但你自己每次都要開 `?token=` 嘅頁面。`web-bridge/` 係一個**手機用**嘅網頁 app：你填一次 server 位址同 token，之後一撳就開門。佢**唔會**自己同門鎖講藍牙 —— 佢只係將指令經網絡傳俾步驟 5 嘅 server，由 Mac／PC 做 Bluetooth。所以 iOS Safari、Android 12+ 都用得（冇 Web Bluetooth 都得）。

> **前提：** 步驟 5 嘅 server 已經起好（`YALELINK_KEY_MODE=server`，即預設）。金鑰 SKr 全程留喺 Mac／PC，手機只會持有 token。

### 7.1 打開 app（已經 host 咗）或者自己 build

**唔使 build 嘅方法：** GitHub Actions 會喺每次 push 到 `main` 時自動 build 同發佈呢個 app。用手機瀏覽器開：

**<https://ianfunghk.github.io/luck-yalelink-ymi70/web-bridge/>**

之後去 7.2，喺 server 嘅 `.env` 允許呢個 origin。想自己 host 先要先 build：

```bash
cd web-bridge
npm install
npm run build          # 型別檢查 + PWA build → web-bridge/dist/
npx vite preview --host 127.0.0.1 --port 4173   # 本機試：http://127.0.0.1:4173
```

### 7.2 允許此頁面呼叫 server（CORS）

瀏覽器只會俾「白名單入面嘅 origin」呼叫你嘅 server。喺 `.env` 加呢一行，然後重新啟動 server：

```
YALELINK_API_CORS_ORIGINS=http://127.0.0.1:4173
```

正式用時換成你 hosting 嘅 HTTPS origin。用 GitHub Pages 嗰份（`https://ianfunghk.github.io/luck-yalelink-ymi70/web-bridge/`）就填 origin，多個用逗號分隔：

```
YALELINK_API_CORS_ORIGINS=https://ianfunghk.github.io
```

自己 host 就換成相應嘅 origin（例如 `https://you.github.io`）。留空 = 冇任何瀏覽器頁面可以呼叫（最安全嘅預設）。`*` 唔接受。

### 7.3 喺手機設定

1. 用手機瀏覽器開 app 嘅 URL（本機試就 `http://127.0.0.1:4173`；正式要 HTTPS）。
2. 撳 **設定 / Settings**。
3. **Bridge endpoint** 填 server 位址，例如 `https://mac.tail1234.ts.net:8787`（冇 `https://` 佢會自動補；`localhost`／`127.0.0.1` 會自動補 `http://`）。
4. **Token** 貼上 `.env` 嘅 `YALELINK_TOKEN`。
5. 撳 **測試連線 / Test connection**。見到「已連線：yalelink-bridge v1，key 模式 server」就代表 URL 同 CORS 都正確。
6. 撳 **儲存 / Save**，然後 **返回 / Back**。
7. 主頁會見到 **解鎖 / Unlock** 同 **上鎖 / Lock** 兩個大掣。撳一下，狀態列會顯示「解鎖中…」→「已解鎖」。server 係 dry-run 時會多一句「Server 而家係 dry-run」。
8. 瀏覽器選單 → **加入主畫面 / Add to Home Screen**，以後一撳圖示就開到，離線都開到 app（API 呼叫仍需網絡）。

> **Token 等於門鎖匙。** 佢以明文存喺手機瀏覽器嘅 `localStorage`。任何人解鎖到你部手機就可以開門。共用電話請用 **忘記此裝置上嘅 endpoint 同 token**；token 外洩請喺 server 重新產生。

### 7.4 睇唔到「已連線」？

| 訊息 | 原因 | 處理 |
|---|---|---|
| 呢個位址有回應，但佢唔係 yalelink bridge | URL 去咗第二個網站 | 檢查 endpoint |
| 連唔到 bridge | 位址錯、server 未起、Tailscale 未連 | 核對 `YALELINK_BIND` 同 port |
| 被瀏覽器攔截（CORS） | server 有回應但冇允許此 origin | 將 app 嘅 origin 加到 `YALELINK_API_CORS_ORIGINS`，重啟 server |
| Token 錯誤 | token 唔夾 | 核對 `YALELINK_TOKEN` |
| 太密 —— 請等 N 秒 | rate limit | 等 N 秒再撳 |
| 門鎖冇回應 | BLE 連不到門鎖 | Mac／PC 是否喺藍牙範圍？門鎖醒咗未？ |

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

### bridge app「測試連線」失敗

* 見步驟 7.4 嘅對照表。

### 網頁 app 開唔到／連唔到門鎖（步驟 6）

* **Android 12+：裝置選擇器入面完全見唔到 `iRe_PK…`**：呢個係預期行為，唔係你做錯咗。Chrome 喺 Android 12+ 嘅藍牙掃描會過濾門鎖嘅廣告（`neverForLocation`），網頁冇辦法繞過。請改用桌面 Chrome／Edge，或者步驟 5 嘅遠端解鎖 server。
* **`This browser does not support Web Bluetooth`**：唔係 Chromium 瀏覽器。要用桌面嘅 Chrome／Edge；iOS Safari 同 Firefox 都冇 Web Bluetooth。另外，個 app 一定要經 **HTTPS 或者 `localhost`** 開啟 —— 用 `file://` 或者純 HTTP 開，瀏覽器會當 Web Bluetooth 唔存在。
* **`Device selection was cancelled`**：你喺瀏覽器嘅裝置選擇器撳咗取消，或者名單入面見唔到 `iRe_PK…`。門鎖瞓咗就唔廣播，先觸控鍵盤喚醒門鎖，再撳 **Connect**。
* **`No key is saved on this device`**：呢個瀏覽器未有金鑰。先做 6.4 嘅 **Register** 或者 **Import**。
* **`Save a key first (Register or Import)`**：去 **Phones** 畫面但未設定金鑰，同上。
* **`Lock is in 3-MINUTE LOCKOUT`**：同 CLI 一樣，門鎖拒絕咗太多次 handshake。**唔好再試**，等 3 分鐘先再撳 **Connect**。
* **`Lock could not decrypt our frames — SKr mismatch`**：匯入嘅 `SKr` 或者電話地址同門鎖存住嗰格唔夾（例如 `phone_address` 貼錯）。刪除 app 入面嘅金鑰（**Settings → Forget key on this device**），重新 **Import**，或者由頭做 **Register**。
* **`Lock rejected authentication`** 而且係用 **Import** 匯入嘅金鑰：先喺 Mac 用 `yale_unlock.py phones` 確認門鎖真係有存低呢個電話地址。
* **連線中途斷開**：電腦離開藍牙範圍、或者另一部裝置同一時間駁住門鎖。門鎖一次只接受一個 client；返去 app 再撳 **Connect** 就得。
* **`Lock beacon mode … is not NORMAL (11)`**：門鎖啱啱先離開註冊模式或者做緊設定，等 20 秒再試。

### 想剷走呢部 Mac 嘅註冊

* 刪除 `~/.config/yalelink/skr`。呢部 Mac 之後唔可以再解鎖，要重新做步驟 3。
* 要徹底由門鎖移除 credential slot，就要喺門鎖上面做 factory reset 或者用 Yale Link app 刪除電話（App 2026 年 12 月 31 日停運前）。
