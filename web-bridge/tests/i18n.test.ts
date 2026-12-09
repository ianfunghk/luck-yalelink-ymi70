/**
 * ``src/i18n.ts`` — every key exists in both languages, placeholders match,
 * and ``t()`` fills them.
 */
import { describe, expect, it } from "vitest";
import { en, messages, t, zh, type MessageKey } from "../src/i18n";

const enKeys = Object.keys(en) as MessageKey[];
const zhKeys = Object.keys(zh) as MessageKey[];

describe("translations", () => {
  it("the two tables have exactly the same keys", () => {
    expect(new Set(zhKeys)).toEqual(new Set(enKeys));
    expect(zhKeys.length).toBe(enKeys.length);
  });

  it("no string is empty", () => {
    for (const k of enKeys) {
      expect(en[k].length, k).toBeGreaterThan(0);
      expect(zh[k].length, k).toBeGreaterThan(0);
    }
  });

  it("every {placeholder} in English also appears in Chinese", () => {
    const placeholders = (s: string) => Array.from(s.matchAll(/\{(\w+)\}/g), (m) => m[1]).sort();
    for (const k of enKeys) {
      expect(placeholders(zh[k]), k).toEqual(placeholders(en[k]));
    }
  });

  it("zh-Hant is really Traditional Chinese (no simplified-only characters)", () => {
    // A few characters that differ between the scripts; their simplified forms
    // must not appear in the Traditional table.
    const simplifiedOnly = ["设", "锁", "门", "开", "这", "个", "连", "钮", "态", "错", "误", "网", "络", "过", "请", "记", "忆"];
    const joined = zhKeys.map((k) => zh[k]).join("");
    for (const ch of simplifiedOnly) {
      expect(joined.includes(ch), `simplified ${ch} in zh table`).toBe(false);
    }
  });
});

describe("t()", () => {
  it("returns the string for the locale", () => {
    expect(t("en", "home.unlock")).toBe("Unlock");
    expect(t("zh-Hant", "home.unlock")).toBe("解鎖");
  });

  it("fills placeholders", () => {
    expect(t("en", "err.rate", { n: 14 })).toBe("Too soon — wait 14 s and try again.");
    expect(t("zh-Hant", "err.rate", { n: 14 })).toBe("太密 —— 請等 14 秒再試。");
    expect(t("en", "settings.test.ok", { server: "yalelink-bridge", version: 1, mode: "server" })).toBe(
      "Connected: yalelink-bridge v1, key mode server.",
    );
  });

  it("leaves an unknown placeholder untouched", () => {
    expect(t("en", "err.server", {})).toBe("The bridge reported an error: {msg}");
  });

  it("messages() returns the full table", () => {
    expect(messages("en")).toBe(en);
    expect(messages("zh-Hant")).toBe(zh);
  });
});
