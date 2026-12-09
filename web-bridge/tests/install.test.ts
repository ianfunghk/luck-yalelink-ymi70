/**
 * ``src/ui/common.ts`` → ``installState`` — which install UI each platform gets.
 *
 * The bug this guards against: iOS Safari never fires ``beforeinstallprompt``,
 * so an install button whose click handler is only attached inside that event
 * does nothing on an iPhone.  On iOS we must show instructions instead.
 */
import { describe, expect, it } from "vitest";
import { installState, type InstallEnvironment } from "../src/ui/common";

const iphone: InstallEnvironment = {
  // Real iOS 17 Safari UA.  (Kept on one line on purpose: it is a test fixture.)
  // eslint-disable-next-line max-len
  userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
  platform: "iPhone",
  maxTouchPoints: 5,
  standalone: false,
  standaloneDisplay: false,
  canPrompt: false,
};

describe("installState()", () => {
  it("iOS Safari, not installed, no prompt event → instructions (ios)", () => {
    expect(installState(iphone)).toBe("ios");
  });

  it("iPadOS, which reports itself as a Mac with touch points → ios", () => {
    expect(installState({
      ...iphone,
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
      platform: "MacIntel",
      maxTouchPoints: 5,
    })).toBe("ios");
  });

  it("launched from the iOS Home Screen (navigator.standalone) → installed", () => {
    expect(installState({ ...iphone, standalone: true })).toBe("installed");
  });

  it("standalone display mode (installed PWA on Android/desktop) → installed", () => {
    expect(installState({ ...iphone, standaloneDisplay: true })).toBe("installed");
  });

  it("installed wins even if a prompt event is somehow pending", () => {
    expect(installState({ ...iphone, standalone: true, canPrompt: true })).toBe("installed");
  });

  it("Chromium fired beforeinstallprompt → a button can trigger it (chrome)", () => {
    expect(installState({
      ...iphone,
      userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
      platform: "Linux armv8l",
      canPrompt: true,
    })).toBe("chrome");
  });

  it("a browser with no install prompt and not iOS (desktop Safari/Firefox) → none", () => {
    expect(installState({
      ...iphone,
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
      platform: "MacIntel",
      maxTouchPoints: 0,
    })).toBe("none");
  });

  it("Chrome on an iPhone is still iOS: every iOS browser is WebKit and gets no prompt event", () => {
    expect(installState({
      ...iphone,
      userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/125.0.6422.80 Mobile/15E148 Safari/604.1",
    })).toBe("ios");
  });
});
