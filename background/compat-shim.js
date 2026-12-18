// ─── PhishGuard · Firefox MV2 Compatibility Shim ────────────────────────────
// Firefox supports both `browser` (promise-based) and `chrome` (callback-based)
// APIs. This shim ensures our callback-style chrome.* calls work in Firefox too.
// Load this script FIRST in the background scripts array.

if (typeof globalThis.chrome === 'undefined' && typeof globalThis.browser !== 'undefined') {
  globalThis.chrome = globalThis.browser;
}

// Polyfill chrome.action → chrome.browserAction for MV2
if (typeof chrome !== 'undefined' && !chrome.action && chrome.browserAction) {
  chrome.action = {
    setBadgeText: (d) => chrome.browserAction.setBadgeText(d),
    setBadgeBackgroundColor: (d) => chrome.browserAction.setBadgeBackgroundColor(d),
    setIcon: (d) => chrome.browserAction.setIcon(d),
  };
}
