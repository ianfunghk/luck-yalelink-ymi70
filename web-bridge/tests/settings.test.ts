/**
 * ``src/settings.ts`` — endpoint normalisation and the localStorage round trip.
 */
import { describe, expect, it } from "vitest";
import {
  clearSettings,
  detectLocale,
  isConfigured,
  loadSettings,
  normalizeEndpoint,
  saveSettings,
  shortEndpoint,
} from "../src/settings";

/** Minimal in-memory Storage, so the tests never touch a real profile. */
function memoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear: () => map.clear(),
    getItem: (k: string) => map.get(k) ?? null,
    key: (i: number) => Array.from(map.keys())[i] ?? null,
    removeItem: (k: string) => void map.delete(k),
    setItem: (k: string, v: string) => void map.set(k, v),
  };
}

describe("normalizeEndpoint", () => {
  it("leaves a full https URL alone and drops trailing slashes / paths", () => {
    expect(normalizeEndpoint("https://mac.example.ts.net:8787")).toBe("https://mac.example.ts.net:8787");
    expect(normalizeEndpoint("https://mac.example.ts.net:8787/")).toBe("https://mac.example.ts.net:8787");
    expect(normalizeEndpoint("https://mac.example.ts.net:8787/api/status")).toBe("https://mac.example.ts.net:8787");
    expect(normalizeEndpoint("  https://mac.example.ts.net  ")).toBe("https://mac.example.ts.net");
  });

  it("adds https:// when the scheme is missing", () => {
    expect(normalizeEndpoint("mac.tail1234.ts.net:8787")).toBe("https://mac.tail1234.ts.net:8787");
    expect(normalizeEndpoint("192.168.1.20:8787")).toBe("https://192.168.1.20:8787");
  });

  it("adds http:// for loopback hosts only", () => {
    expect(normalizeEndpoint("localhost:8787")).toBe("http://localhost:8787");
    expect(normalizeEndpoint("127.0.0.1:8787")).toBe("http://127.0.0.1:8787");
    expect(normalizeEndpoint("[::1]:8787")).toBe("http://[::1]:8787");
  });

  it("keeps an explicit http:// (the user asked for it)", () => {
    expect(normalizeEndpoint("http://mac.example:8787")).toBe("http://mac.example:8787");
  });

  it("rejects other schemes and garbage", () => {
    expect(() => normalizeEndpoint("ftp://x")).toThrow();
    expect(() => normalizeEndpoint("javascript:alert(1)")).toThrow();
  });

  it("returns an empty string for blank input", () => {
    expect(normalizeEndpoint("")).toBe("");
    expect(normalizeEndpoint("   ")).toBe("");
  });
});

describe("shortEndpoint", () => {
  it("shows only the host", () => {
    expect(shortEndpoint("https://mac.example.ts.net:8787")).toBe("mac.example.ts.net:8787");
    expect(shortEndpoint("")).toBe("");
  });
});

describe("load / save / clear", () => {
  it("starts with the defaults when nothing is stored", () => {
    const s = memoryStorage();
    expect(loadSettings(s)).toEqual({ endpoint: "", token: "", locale: "en" });
  });

  it("round-trips the three fields", () => {
    const s = memoryStorage();
    saveSettings({ endpoint: "https://b.example", token: "tok", locale: "zh-Hant" }, s);
    expect(loadSettings(s)).toEqual({ endpoint: "https://b.example", token: "tok", locale: "zh-Hant" });
  });

  it("clear removes it", () => {
    const s = memoryStorage();
    saveSettings({ endpoint: "https://b.example", token: "tok", locale: "en" }, s);
    clearSettings(s);
    expect(loadSettings(s).token).toBe("");
  });

  it("corrupt storage falls back to defaults instead of throwing", () => {
    const s = memoryStorage();
    s.setItem("yalelink-web-bridge.settings.v1", "{not json");
    expect(loadSettings(s)).toEqual({ endpoint: "", token: "", locale: "en" });
  });

  it("a wrong-shaped record is sanitised field by field", () => {
    const s = memoryStorage();
    s.setItem(
      "yalelink-web-bridge.settings.v1",
      JSON.stringify({ endpoint: 42, token: "tok", locale: "xx" }),
    );
    expect(loadSettings(s)).toEqual({ endpoint: "", token: "tok", locale: "en" });
  });
});

describe("detectLocale", () => {
  it("prefers the saved choice", () => {
    const s = memoryStorage();
    saveSettings({ endpoint: "", token: "", locale: "zh-Hant" }, s);
    expect(detectLocale(s, ["en-US"])).toBe("zh-Hant");
  });

  it("falls back to the browser language, then English", () => {
    expect(detectLocale(memoryStorage(), ["zh-Hant-HK", "en"])).toBe("zh-Hant");
    expect(detectLocale(memoryStorage(), ["zh-CN"])).toBe("zh-Hant");
    expect(detectLocale(memoryStorage(), ["en-GB"])).toBe("en");
    expect(detectLocale(memoryStorage(), [])).toBe("en");
  });
});

describe("isConfigured", () => {
  it("needs both an endpoint and a non-blank token", () => {
    expect(isConfigured({ endpoint: "https://b", token: "", locale: "en" })).toBe(false);
    expect(isConfigured({ endpoint: "https://b", token: "   ", locale: "en" })).toBe(false);
    expect(isConfigured({ endpoint: "", token: "tok", locale: "en" })).toBe(false);
    expect(isConfigured({ endpoint: "https://b", token: "tok", locale: "en" })).toBe(true);
  });
});
