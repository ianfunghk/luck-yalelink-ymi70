/**
 * UI strings — Traditional Chinese and English.
 *
 * ``t(key)`` returns the string for the current language; ``tn`` is the plural
 * / interpolation helper (``{n}`` placeholders).  The English table is the
 * source of truth: the test suite checks every key exists in both tables.
 */

import type { Locale } from "./settings";

export const en = {
  "app.name": "yalelink-web-bridge",
  "app.tagline": "Open the door through your own bridge.",
  "app.version": "Version {version}",
  "app.update": "Update available — tap to refresh",

  "install.title": "Install app",
  "install.ios.title": "Install on iPhone",
  "install.ios.body": "Tap the Share button, then choose Add to Home Screen.",
  "install.ios.hint": "Then open it from the Home Screen — it works like an app, even offline.",

  "common.back": "Back",
  "common.save": "Save",
  "common.saved": "Saved.",
  "common.loading": "Loading…",
  "common.unknown": "Unknown",
  "common.on": "On",
  "common.off": "Off",

  "home.title": "Door",
  "home.state.locked": "Locked",
  "home.state.unlocked": "Unlocked",
  "home.state.unknown": "Unknown",
  "home.state.moving": "Moving…",
  "home.unlock": "Unlock",
  "home.lock": "Lock",
  "home.refresh": "Refresh status",
  "home.refreshing": "Asking the lock…",
  "home.settings": "Settings",
  "home.not_configured": "Set the bridge endpoint and token first.",
  "home.via": "via {endpoint}",
  "home.last_checked": "Last checked {time}",

  "status.unlocking": "Unlocking…",
  "status.locking": "Locking…",
  "status.unlocked": "Unlocked.",
  "status.locked": "Locked.",
  "status.refreshed": "Status refreshed.",

  "settings.title": "Settings",
  "settings.subtitle": "Where is your bridge, and which token opens the door?",
  "settings.endpoint": "Bridge endpoint",
  "settings.endpoint.hint": "The address of the Mac/PC running yale_server.py, e.g. https://mac.tail1234.ts.net:8787. Use HTTPS or a Tailscale name; the token travels with every request.",
  "settings.endpoint.placeholder": "https://mac.tail1234.ts.net:8787",
  "settings.token": "Token",
  "settings.token.hint": "YALELINK_TOKEN from the server's .env. It opens the door — treat it like a key.",
  "settings.token.placeholder": "Paste the token",
  "settings.language": "Language",
  "settings.language.hint": "中文 / English",
  "settings.test": "Test connection",
  "settings.testing": "Testing…",
  "settings.test.ok": "Connected: {server} v{version}, key mode {mode}.",
  "settings.test.wrong_server": "That address answered, but it is not a yalelink bridge.",
  "settings.test.not_configured": "Enter the endpoint first.",
  "settings.forget": "Forget endpoint and token on this device",
  "settings.forget.confirm": "Remove the endpoint and token from this device? You will need to enter them again.",
  "settings.forbidden.title": "Blocked by the browser (CORS)",
  "settings.forbidden.body": "The server answered, but did not allow this page's origin. Add this page's origin to YALELINK_API_CORS_ORIGINS in the server's .env and restart it.",

  "err.unauthorized": "Wrong token. Check YALELINK_TOKEN on the server.",
  "err.rate": "Too soon — wait {n} s and try again.",
  "err.rate.unknown": "Too soon — wait a moment and try again.",
  "err.lock": "The lock did not respond. Is the bridge within Bluetooth range, and is the lock awake?",
  "err.jam": "The lock received the command, but the bolt did not move. It may be jammed — check the door, then try again.",
  "err.timeout": "No answer in time. The bridge may be off or unreachable.",
  "err.network": "Could not reach the bridge. Check the endpoint and your connection (Tailscale on?).",
  "err.server": "The bridge reported an error: {msg}",
  "err.not_configured": "Set the bridge endpoint and token first.",
  "err.bad_endpoint": "That does not look like a valid URL.",
  "err.dry_run": "Dry-run on the server: nothing was sent to the lock.",
} as const;

export type MessageKey = keyof typeof en;

export const zh: Record<MessageKey, string> = {
  "app.name": "yalelink-web-bridge",
  "app.tagline": "經你自己的 bridge 開門。",
  "app.version": "版本 {version}",
  "app.update": "有新版本 —— 撳一下重新載入",

  "install.title": "安裝應用程式",
  "install.ios.title": "喺 iPhone 上安裝",
  "install.ios.body": "撳 Share 按鈕，然後揀「加入主畫面」。",
  "install.ios.hint": "之後由主畫面開啟 —— 佢會好似 app 咁運作，離線都用到。",

  "common.back": "返回",
  "common.save": "儲存",
  "common.saved": "已儲存。",
  "common.loading": "載入中…",
  "common.unknown": "未知",
  "common.on": "開",
  "common.off": "關",

  "home.title": "門鎖",
  "home.state.locked": "已上鎖",
  "home.state.unlocked": "已解鎖",
  "home.state.unknown": "未知",
  "home.state.moving": "轉動中…",
  "home.unlock": "解鎖",
  "home.lock": "上鎖",
  "home.refresh": "重新讀取狀態",
  "home.refreshing": "正在詢問門鎖…",
  "home.settings": "設定",
  "home.not_configured": "請先設定 bridge endpoint 同 token。",
  "home.via": "經 {endpoint}",
  "home.last_checked": "最後檢查 {time}",

  "status.unlocking": "解鎖中…",
  "status.locking": "上鎖中…",
  "status.unlocked": "已解鎖。",
  "status.locked": "已上鎖。",
  "status.refreshed": "狀態已更新。",

  "settings.title": "設定",
  "settings.subtitle": "你嘅 bridge 喺邊度？用邊個 token 開門？",
  "settings.endpoint": "Bridge endpoint",
  "settings.endpoint.hint": "行緊 yale_server.py 嘅 Mac／PC 位址，例如 https://mac.tail1234.ts.net:8787。請用 HTTPS 或者 Tailscale 名稱；每個 request 都會帶住 token。",
  "settings.endpoint.placeholder": "https://mac.tail1234.ts.net:8787",
  "settings.token": "Token",
  "settings.token.hint": "Server .env 入面嘅 YALELINK_TOKEN。佢可以開門 —— 當佢係一條門鎖匙咁保管。",
  "settings.token.placeholder": "貼上 token",
  "settings.language": "語言",
  "settings.language.hint": "中文 / English",
  "settings.test": "測試連線",
  "settings.testing": "測試中…",
  "settings.test.ok": "已連線：{server} v{version}，key 模式 {mode}。",
  "settings.test.wrong_server": "呢個位址有回應，但佢唔係 yalelink bridge。",
  "settings.test.not_configured": "請先輸入 endpoint。",
  "settings.forget": "忘記此裝置上嘅 endpoint 同 token",
  "settings.forget.confirm": "移除此裝置上嘅 endpoint 同 token？之後需要重新輸入。",
  "settings.forbidden.title": "被瀏覽器攔截（CORS）",
  "settings.forbidden.body": "Server 有回應，但冇允許此頁面嘅 origin。請將此頁面嘅 origin 加到 server .env 嘅 YALELINK_API_CORS_ORIGINS，然後重新啟動 server。",

  "err.unauthorized": "Token 錯誤。請檢查 server 上嘅 YALELINK_TOKEN。",
  "err.rate": "太密 —— 請等 {n} 秒再試。",
  "err.rate.unknown": "太密 —— 請等一陣再試。",
  "err.lock": "門鎖冇回應。Bridge 係唔係喺藍牙範圍內？門鎖醒咗未？",
  "err.jam": "門鎖收到指令，但門栓冇移動。可能卡住咗 —— 請檢查門，然後再試。",
  "err.timeout": "逾時冇回應。Bridge 可能未開機或者連唔到。",
  "err.network": "連唔到 bridge。請檢查 endpoint 同網絡連線（Tailscale 開咗未？）。",
  "err.server": "Bridge 回報錯誤：{msg}",
  "err.not_configured": "請先設定 bridge endpoint 同 token。",
  "err.bad_endpoint": "呢個唔似一個有效嘅 URL。",
  "err.dry_run": "Server 而家係 dry-run：冇嘢送出去門鎖。",
};

export type Messages = Record<MessageKey, string>;

export function messages(locale: Locale): Messages {
  return locale === "zh-Hant" ? zh : en;
}

/** Look up a string and fill ``{name}`` placeholders from ``params``. */
export function t(locale: Locale, key: MessageKey, params: Record<string, string | number> = {}): string {
  const template = messages(locale)[key];
  return template.replace(/\{(\w+)\}/g, (m, name: string) => (name in params ? String(params[name]) : m));
}
