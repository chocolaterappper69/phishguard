// Minimal in-memory stand-in for the chrome.* / browser.* APIs the
// background script uses. Records listeners so tests can fire events.
export function createMockBrowser({ manifestVersion = 3, feeds = {} } = {}) {
  const listeners = {};
  const on = (name) => ({ addListener: (fn) => { (listeners[name] ||= []).push(fn); } });
  const fire = (name, ...args) => (listeners[name] || []).map(fn => fn(...args));

  const makeArea = (areaName) => {
    const data = {};
    return {
      data,
      async get(keys) {
        if (keys == null) return structuredClone(data);
        const list = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys);
        const out = {};
        for (const k of list) if (k in data) out[k] = structuredClone(data[k]);
        return out;
      },
      async set(obj) {
        const changes = {};
        for (const [k, v] of Object.entries(obj)) {
          changes[k] = { oldValue: data[k], newValue: v };
          data[k] = structuredClone(v);
        }
        fire('storage.onChanged', changes, areaName);
      },
      async remove(keys) { for (const k of [].concat(keys)) delete data[k]; },
    };
  };

  const badges = new Map();
  const notifications = [];
  const tabUpdates = [];
  const sentToTabs = [];
  const tabs = new Map();
  const fetches = [];

  const api = {
    runtime: {
      getManifest: () => ({ manifest_version: manifestVersion }),
      getURL: (p) => `chrome-extension://test-id/${p}`,
      onMessage: on('runtime.onMessage'),
      onInstalled: on('runtime.onInstalled'),
      onStartup: on('runtime.onStartup'),
    },
    storage: { local: makeArea('local'), session: makeArea('session'), onChanged: on('storage.onChanged') },
    alarms: { create: () => {}, onAlarm: on('alarms.onAlarm') },
    action: {
      setBadgeText: async ({ tabId, text }) => { badges.set(tabId, text); },
      setBadgeBackgroundColor: async () => {},
    },
    notifications: { create: async (id, opts) => { notifications.push(opts); } },
    tabs: {
      sendMessage: async (tabId, msg) => { sentToTabs.push({ tabId, msg }); },
      update: async (tabId, props) => { tabUpdates.push({ tabId, ...props }); },
      get: async (tabId) => tabs.get(tabId) || { id: tabId, url: '' },
      query: async () => [...tabs.values()],
      onRemoved: on('tabs.onRemoved'),
    },
    webNavigation: { onBeforeNavigate: on('webNavigation.onBeforeNavigate'), onCommitted: on('webNavigation.onCommitted') },
    webRequest: { onBeforeRequest: on('webRequest.onBeforeRequest') },
  };
  if (manifestVersion === 2) { api.browserAction = api.action; delete api.action; }

  const fetchMock = async (url, opts = {}) => {
    fetches.push({ url, opts });
    const body = Object.entries(feeds).find(([k]) => url.includes(k))?.[1];
    const empty = { text: async () => '', arrayBuffer: async () => new ArrayBuffer(0) };
    if (body == null) return { ok: false, status: 404, headers: { get: () => null }, ...empty };
    const etag = '"v1"';
    if (opts.headers?.['If-None-Match'] === etag) return { ok: false, status: 304, headers: { get: () => etag }, ...empty };
    // body: a string, or bytes (e.g. a gzip file)
    const bytes = typeof body === 'string' ? new TextEncoder().encode(body) : new Uint8Array(body);
    return { ok: true, status: 200, headers: { get: (h) => (h.toLowerCase() === 'etag' ? etag : null) },
      text: async () => new TextDecoder().decode(bytes),
      arrayBuffer: async () => bytes.slice().buffer };
  };

  // Send a runtime message the way a content script / popup would
  const sendMessage = (msg, sender = {}) => new Promise((resolve) => {
    let replied = false;
    const results = fire('runtime.onMessage', msg, sender, (r) => { replied = true; resolve(r); });
    if (!results.includes(true) && !replied) resolve(undefined);
  });

  return { api, listeners, fire, badges, notifications, tabUpdates, sentToTabs, tabs, fetches, fetchMock, sendMessage };
}

export const tick = (ms = 10) => new Promise(r => setTimeout(r, ms));
