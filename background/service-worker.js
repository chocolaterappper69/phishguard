// ─── PhishGuard · Background Service Worker ──────────────────────────────────
// Chrome (MV3) entry point. service-worker-mv2.js is generated from this file
// for Firefox, so keep every chrome.* call promise-based (no callbacks).
import {
  analyseDomain, getRiskLevel, isTrustedHost, extractBaseDomain, checkBrandClaims, checkSeedPhraseRequest,
  buildFeedIndex, matchFeed, parsePhishTankCsv,
} from './detection-engine.js';

const IS_MV2 = chrome.runtime.getManifest().manifest_version === 2;

// ── Settings (kept in memory so blocking decisions can be synchronous) ───────
const DEFAULT_SETTINGS = {
  notificationsEnabled: true,
  feedEnabled: true,            // OpenPhish community feed + PhishTank
  extendedFeedEnabled: false,   // Phishing.Database (large, a few false positives)
  blockingEnabled: true,        // warning page before dangerous sites load
  allowlist: [],                // registrable domains the user chose to trust
};
const settings = { ...DEFAULT_SETTINGS };

// ── Per-tab state ─────────────────────────────────────────────────────────────
// Mirrored into chrome.storage.session so it survives Chrome stopping the
// service worker after ~30 s idle (the popup used to show "Not analysed" and
// cross-site POST checks silently stopped).
const tabCache = new Map();        // tabId → analysis result
const redirectChains = new Map();  // tabId → [urls]
const sessionStore = chrome.storage.session || null;

function saveTab(tabId) {
  if (!sessionStore) return;
  sessionStore.set({ [`tab:${tabId}`]: {
    analysis: tabCache.get(tabId) || null,
    chain: redirectChains.get(tabId) || null,
  } }).catch(() => {});
}

function forgetTab(tabId) {
  tabCache.delete(tabId);
  redirectChains.delete(tabId);
  sessionStore?.remove(`tab:${tabId}`).catch(() => {});
}

// ── Phishing feeds ────────────────────────────────────────────────────────────
// Downloaded lists only — no browsing data is ever sent anywhere.
// GitHub mirrors are used because they support ETags (cheap hourly checks).
export const FEEDS = [
  { id: 'openphish', setting: 'feedEnabled', kind: 'urls',
    name: 'OpenPhish community feed',
    url: 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt' },
  // PhishTank allows ~75 downloads per 3 days per IP without an API key, so it
  // is checked every 6 hours and "Update feeds now" can't hammer it.
  { id: 'phishtank', setting: 'feedEnabled', kind: 'urls', format: 'phishtank-csv',
    name: 'PhishTank', refreshMinutes: 360, minForcedMinutes: 60,
    url: 'https://data.phishtank.com/data/online-valid.csv.gz' },
  { id: 'phishingdb', setting: 'extendedFeedEnabled', kind: 'domains',
    name: 'Phishing.Database (active domains)',
    url: 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt' },
];
const FEED_ALARM = 'phishguard-feed-refresh';
const FEED_REFRESH_MINUTES = 60;

let feedIndex = { hosts: new Map(), prefixes: new Map() };
let popularDomains = null;

// Popular sites are never blocked as a whole because of one reported link
async function loadPopularDomains() {
  if (popularDomains) return popularDomains;
  try {
    const res = await fetch(chrome.runtime.getURL('rules/popular-domains.txt'), { credentials: 'omit' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    popularDomains = new Set(text.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')));
  } catch {
    return new Set();                            // retried on the next rebuild
  }
  return popularDomains;
}

async function rebuildFeedIndex() {
  const keys = FEEDS.map(f => `feed:${f.id}`);
  const stored = await chrome.storage.local.get(keys);
  const popular = await loadPopularDomains();
  feedIndex = buildFeedIndex(FEEDS
    .filter(feed => settings[feed.setting] && stored[`feed:${feed.id}`]?.entries)
    .map(feed => ({ name: feed.name, kind: feed.kind, entries: stored[`feed:${feed.id}`].entries })),
  { popular });
}

// Feed body → list of entries. Handles .gz files served as application/gzip.
async function readFeedEntries(feed, res) {
  let bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    bytes = new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const text = new TextDecoder().decode(bytes);
  if (feed.format === 'phishtank-csv') return parsePhishTankCsv(text);
  return text.split('\n').map(l => l.trim()).filter(Boolean);
}

export async function refreshFeeds({ force = false } = {}) {
  const status = {};
  for (const feed of FEEDS) {
    const key = `feed:${feed.id}`;
    if (!settings[feed.setting]) { status[feed.id] = 'disabled'; continue; }
    const { [key]: old = {} } = await chrome.storage.local.get(key);
    const minutes = force ? (feed.minForcedMinutes || 0) : (feed.refreshMinutes || FEED_REFRESH_MINUTES) - 1;
    if (old.checked && Date.now() - old.checked < minutes * 60000) {
      status[feed.id] = 'fresh';
      continue;
    }
    try {
      const headers = (!force && old.etag && old.entries) ? { 'If-None-Match': old.etag } : {};
      const res = await fetch(feed.url, { headers, cache: 'no-cache', credentials: 'omit' });
      if (res.status === 304) {
        await chrome.storage.local.set({ [key]: { ...old, checked: Date.now(), error: null } });
        status[feed.id] = 'unchanged';
        continue;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const entries = await readFeedEntries(feed, res);
      if (entries.length === 0) throw new Error('empty feed');
      await chrome.storage.local.set({ [key]: {
        entries, etag: res.headers.get('etag') || null,
        updated: Date.now(), checked: Date.now(), count: entries.length, error: null,
      } });
      status[feed.id] = `updated (${entries.length})`;
    } catch (e) {
      await chrome.storage.local.set({ [key]: { ...old, checked: Date.now(), error: String(e.message || e) } });
      status[feed.id] = `error: ${e.message || e}`;
    }
  }
  await rebuildFeedIndex();
  return status;
}

function checkFeed(urlStr) {
  return matchFeed(feedIndex, urlStr);
}

// ── Startup: restore settings, tab state and feeds ───────────────────────────
const ready = (async () => {
  try {
    Object.assign(settings, await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS)));
  } catch {}
  if (sessionStore) {
    try {
      const all = await sessionStore.get(null);
      for (const [key, value] of Object.entries(all)) {
        if (!key.startsWith('tab:')) continue;
        const tabId = Number(key.slice(4));
        if (value.analysis) tabCache.set(tabId, value.analysis);
        if (value.chain) redirectChains.set(tabId, value.chain);
      }
    } catch {}
  }
  try { await rebuildFeedIndex(); } catch {}
})();

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;
  let feedsChanged = false;
  for (const key of Object.keys(DEFAULT_SETTINGS)) {
    if (!(key in changes)) continue;
    settings[key] = changes[key].newValue ?? DEFAULT_SETTINGS[key];
    if (key === 'feedEnabled' || key === 'extendedFeedEnabled') feedsChanged = true;
  }
  if (feedsChanged) refreshFeeds().catch(() => {});
});

chrome.alarms?.create(FEED_ALARM, { periodInMinutes: FEED_REFRESH_MINUTES, delayInMinutes: 1 });
chrome.alarms?.onAlarm.addListener((alarm) => {
  if (alarm.name === FEED_ALARM) ready.then(() => refreshFeeds()).catch(() => {});
});

// Download the feed straight away on install/startup, and analyse tabs that
// were already open (they used to stay badge-less until reloaded).
async function onBrowserStart() {
  await ready;
  refreshFeeds().catch(() => {});
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs)
    if (tab.id != null && /^https?:/.test(tab.url || '') && !tabCache.has(tab.id))
      analyseAndCache(tab.id, tab.url);
}
chrome.runtime.onInstalled.addListener(() => { onBrowserStart().catch(() => {}); });
chrome.runtime.onStartup?.addListener(() => { onBrowserStart().catch(() => {}); });

// ── Helpers ───────────────────────────────────────────────────────────────────

// Add a finding once per page. FIX: the content script re-sent the same form
// findings on every DOM mutation and each copy was added to the score again,
// so any page with a login form crept up to 100/100.
function addFinding(analysis, finding) {
  if (analysis.findings.some(f => f.type === finding.type)) return false;
  analysis.findings.push(finding);
  analysis.riskScore = Math.min(analysis.riskScore + finding.weight, 100);
  analysis.riskLevel = getRiskLevel(analysis.riskScore);
  return true;
}

function isAllowlisted(hostname) {
  return settings.allowlist.includes(extractBaseDomain(hostname));
}

// Domain heuristics + feeds + the user's allowlist. Synchronous, so it can be
// used to block a navigation before the page loads.
function verdictFor(url) {
  const analysis = analyseDomain(url);
  if (!analysis) return null;
  if (isAllowlisted(analysis.hostname)) {
    return { ...analysis, riskScore: 0, riskLevel: 'safe', findings: [], userAllowed: true };
  }
  // Trusted hosts (docs.google.com…) only count when the exact listed URL matches
  const hit = checkFeed(url);
  if (hit && (hit.byUrl || !analysis.isTrusted)) {
    addFinding(analysis, { type: 'known_phishing', detail: `Listed as an active phishing site by ${hit.feed}`, weight: 100 });
  }
  return analysis;
}

function setBadge(tabId, riskLevel) {
  const configs = {
    safe:    { text: '✓',  color: '#22c55e' },
    low:     { text: '!',  color: '#f59e0b' },
    warning: { text: '⚠',  color: '#f97316' },
    danger:  { text: '✕',  color: '#ef4444' },
    unknown: { text: '?',  color: '#6b7280' },
  };
  const cfg = configs[riskLevel] || configs.unknown;
  Promise.resolve(chrome.action.setBadgeText({ tabId, text: cfg.text })).catch(() => {});
  Promise.resolve(chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color })).catch(() => {});
}

async function persistFinding(finding) {
  const { findings = [] } = await chrome.storage.local.get('findings');
  findings.unshift({ ...finding, ts: Date.now() });
  await chrome.storage.local.set({ findings: findings.slice(0, 200) }); // keep last 200
}

async function notifyUser(tabId, analysis, extraDetail) {
  if (analysis.riskLevel !== 'danger' && analysis.riskLevel !== 'warning') return;
  if (!settings.notificationsEnabled) return;

  const topFinding = analysis.findings[0];
  Promise.resolve(chrome.notifications.create(`phishguard-${tabId}-${Date.now()}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon48.png'),
    title: analysis.riskLevel === 'danger' ? '🚨 PhishGuard: Danger!' : '⚠️ PhishGuard: Warning',
    message: extraDetail || (topFinding ? topFinding.detail : 'Suspicious page detected'),
    priority: analysis.riskLevel === 'danger' ? 2 : 1,
  })).catch(() => {});
}

function pushToTab(tabId, analysis) {
  Promise.resolve(chrome.tabs.sendMessage(tabId, { type: 'ANALYSIS_RESULT', analysis }))
    .catch(() => { /* content script not ready yet — it will request on load */ });
}

// Record a finding reported after load (forms, page content, POSTs)
function recordFinding(tabId, tabUrl, finding) {
  const cached = tabCache.get(tabId) || verdictFor(tabUrl || '') ||
    { hostname: '', riskScore: 0, riskLevel: 'safe', findings: [] };
  if (cached.userAllowed) return;
  if (!addFinding(cached, finding)) return;
  tabCache.set(tabId, cached);
  saveTab(tabId);
  setBadge(tabId, cached.riskLevel);
  notifyUser(tabId, cached, finding.detail);
  pushToTab(tabId, cached);
}

// ── Analyse a URL and cache the result ───────────────────────────────────────
async function analyseAndCache(tabId, url) {
  const analysis = verdictFor(url);
  if (!analysis) return;

  // Attach redirect chain info if present
  const chain = redirectChains.get(tabId);
  if (chain && chain.length > 1 && !analysis.userAllowed) {
    analysis.redirectChain = [...chain];
    // Only boosts a destination that is already suspicious on its own and is
    // on a different site (google.com → www.google.com used to trigger it).
    try {
      const originHost = new URL(chain[0]).hostname;
      if (!analysis.isTrusted && analysis.riskScore > 0 && isTrustedHost(originHost) &&
          extractBaseDomain(originHost) !== analysis.baseDomain) {
        addFinding(analysis, {
          type: 'redirect_from_trusted',
          detail: `Redirected from trusted domain "${originHost}" to this suspicious site`,
          weight: 30,
        });
      }
    } catch {}

    // Long redirect chains (> 3 hops) to an untrusted destination
    if (chain.length > 4 && !analysis.isTrusted) {
      const hops = chain.map(u => { try { return new URL(u).hostname; } catch { return u; } });
      addFinding(analysis, {
        type: 'redirect_chain',
        detail: `Long redirect chain detected (${chain.length} hops): ${hops.join(' → ')}`,
        weight: 20,
      });
    }
  }

  tabCache.set(tabId, analysis);
  saveTab(tabId);
  setBadge(tabId, analysis.riskLevel);

  if (analysis.riskLevel === 'danger' || analysis.riskLevel === 'warning') {
    await persistFinding({ url, ...analysis });
    await notifyUser(tabId, analysis);
  }

  pushToTab(tabId, analysis);
  return analysis;
}

// ── Warning page before a dangerous site loads ────────────────────────────────
function warningPageUrl(url) {
  return chrome.runtime.getURL(`warning/warning.html?url=${encodeURIComponent(url)}`);
}

function shouldBlock(url) {
  if (!settings.blockingEnabled) return null;
  const v = verdictFor(url);
  return v && v.riskLevel === 'danger' ? v : null;
}

if (IS_MV2) {
  // Firefox: true pre-load blocking — the request is never sent.
  chrome.webRequest.onBeforeRequest.addListener(
    ({ url, tabId }) => {
      const v = shouldBlock(url);
      if (!v) return {};
      if (tabId >= 0) setBadge(tabId, 'danger');
      persistFinding({ url, ...v, blocked: true }).catch(() => {});
      return { redirectUrl: warningPageUrl(url) };
    },
    { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] },
    ['blocking']
  );
}

// ── webNavigation listeners ───────────────────────────────────────────────────

// Single onBeforeNavigate listener: clear stale analysis AND start fresh chain.
chrome.webNavigation.onBeforeNavigate.addListener(async ({ tabId, url, frameId }) => {
  if (frameId !== 0) return;
  await ready;
  tabCache.delete(tabId);               // clear stale analysis from previous page
  redirectChains.set(tabId, [url]);     // start fresh chain with the origin URL
  saveTab(tabId);

  // Chrome (MV3) can't hold a request open, so swap the tab to the warning
  // page before the dangerous page gets a chance to render.
  if (!IS_MV2) {
    const v = shouldBlock(url);
    if (v) {
      setBadge(tabId, 'danger');
      persistFinding({ url, ...v, blocked: true }).catch(() => {});
      chrome.tabs.update(tabId, { url: warningPageUrl(url) }).catch(() => {});
    }
  }
});

// Track each redirect hop
chrome.webNavigation.onCommitted.addListener(async ({ tabId, url, frameId, transitionQualifiers }) => {
  if (frameId !== 0) return;
  await ready;

  // Record redirect chains
  if (transitionQualifiers && (transitionQualifiers.includes('server_redirect') || transitionQualifiers.includes('client_redirect'))) {
    const chain = redirectChains.get(tabId) || [];
    chain.push(url);
    redirectChains.set(tabId, chain);

    // A redirect can land on a dangerous site the first check didn't see
    if (!IS_MV2) {
      const v = shouldBlock(url);
      if (v) {
        persistFinding({ url, ...v, blocked: true }).catch(() => {});
        chrome.tabs.update(tabId, { url: warningPageUrl(url) }).catch(() => {});
        return;
      }
    }
  }

  analyseAndCache(tabId, url);
});

// Clean up on tab close
chrome.tabs.onRemoved.addListener((tabId) => forgetTab(tabId));

// ── webRequest: catch credentials being POSTed to another site ───────────────
// Only requests whose body carries a password-like field count, the comparison
// is by registrable domain, and trusted targets are ignored.
const CREDENTIAL_FIELD_RE = /(^|[^a-z])(pass(word|wd)?|pwd|passcode|pin|cvv|cvc|ssn|otp)([^a-z]|$)/i;

function bodyHasCredentials(requestBody) {
  if (!requestBody) return false;
  if (requestBody.formData)
    return Object.keys(requestBody.formData).some(k => CREDENTIAL_FIELD_RE.test(k));
  if (requestBody.raw && requestBody.raw[0]?.bytes) {
    try {
      const text = new TextDecoder().decode(requestBody.raw[0].bytes.slice(0, 8192));
      return /["'&?]?(password|passwd|pwd|passcode)["']?\s*[:=]/i.test(text);
    } catch { return false; }
  }
  return false;
}

chrome.webRequest.onBeforeRequest.addListener(
  ({ tabId, url, method, requestBody }) => {
    if (method !== 'POST' || tabId < 0) return;
    if (!bodyHasCredentials(requestBody)) return;   // cheap check first

    ready.then(() => {
      const cached = tabCache.get(tabId);
      if (!cached || !cached.baseDomain || cached.isTrusted || cached.userAllowed) return;
      const postHost = new URL(url).hostname;
      if (extractBaseDomain(postHost) === cached.baseDomain || isTrustedHost(postHost)) return;
      recordFinding(tabId, null, {
        type: 'cross_domain_post',
        detail: `Credentials being submitted to "${postHost}" from "${cached.baseDomain}" — possible credential exfiltration`,
        weight: 65,
      });
    }).catch(() => {});
  },
  { urls: ['<all_urls>'], types: ['xmlhttprequest', 'main_frame', 'sub_frame'] },
  ['requestBody']
);

// ── Message broker (popup, content scripts and warning page) ─────────────────
async function handleMessage(msg, sender) {
  await ready;
  const senderTabId = sender.tab?.id;

  switch (msg.type) {
    case 'GET_ANALYSIS': {
      // Popup sends a real tabId; content script sends null — fall back to sender.tab.id
      const tabId = (msg.tabId != null && msg.tabId >= 0) ? msg.tabId : senderTabId;
      let cached = tabId != null ? tabCache.get(tabId) : null;
      // Not analysed yet (e.g. tab opened before the extension started)
      if (!cached && tabId != null) {
        const tab = await chrome.tabs.get(tabId).catch(() => null);
        if (tab && /^https?:/.test(tab.url || '')) cached = await analyseAndCache(tabId, tab.url);
      }
      return { analysis: cached || null };
    }

    case 'FORM_FINDING': {
      if (!senderTabId) return { ok: false };
      // A form posting to a trusted site (e.g. a "Sign in with Google" form) is fine
      if (msg.finding.targetHost && isTrustedHost(msg.finding.targetHost)) return { ok: true, ignored: true };
      recordFinding(senderTabId, sender.tab?.url, msg.finding);
      return { ok: true };
    }

    case 'PAGE_CLAIMS': {
      // Page title/logo claims a brand and the page asks for a password, card,
      // sign-in email or wallet recovery phrase
      if (!senderTabId) return { ok: false };
      const pageUrl = sender.tab?.url || sender.url || '';
      const found = [checkBrandClaims(pageUrl, msg.claims), checkSeedPhraseRequest(pageUrl, msg.claims)].filter(Boolean);
      for (const finding of found) recordFinding(senderTabId, sender.tab?.url, finding);
      return { ok: true, flagged: found.length > 0 };
    }

    case 'GET_VERDICT':   // warning page asks why a URL was blocked
      if (senderTabId != null) setBadge(senderTabId, 'danger');
      return { analysis: msg.url ? verdictFor(msg.url) : null };

    case 'ALLOW_SITE': {  // "Proceed anyway" / "Trust this site"
      let host;
      try { host = new URL(msg.url).hostname; } catch { return { ok: false }; }
      const domain = extractBaseDomain(host);
      const allowlist = [...new Set([...settings.allowlist, domain])];
      settings.allowlist = allowlist;
      await chrome.storage.local.set({ allowlist });
      for (const [tabId, a] of tabCache) {
        if (!a.hostname || extractBaseDomain(a.hostname) !== domain) continue;
        const fresh = verdictFor(`https://${a.hostname}/`);
        tabCache.set(tabId, fresh); saveTab(tabId); setBadge(tabId, fresh.riskLevel); pushToTab(tabId, fresh);
      }
      return { ok: true, domain };
    }

    case 'CLEAR_ALLOWLIST':
      settings.allowlist = [];
      await chrome.storage.local.set({ allowlist: [] });
      return { ok: true };

    case 'GET_FEED_STATUS': {
      const keys = FEEDS.map(f => `feed:${f.id}`);
      const stored = await chrome.storage.local.get(keys);
      return { feeds: FEEDS.map(f => {
        const d = stored[`feed:${f.id}`] || {};
        return { id: f.id, name: f.name, enabled: !!settings[f.setting],
                 count: d.count || 0, updated: d.updated || null, error: d.error || null };
      }), allowlist: settings.allowlist };
    }

    case 'REFRESH_FEEDS':
      return { status: await refreshFeeds({ force: true }) };

    case 'GET_HISTORY': {
      const { findings } = await chrome.storage.local.get('findings');
      return { findings: findings || [] };
    }

    case 'CLEAR_HISTORY':
      await chrome.storage.local.set({ findings: [] });
      return { ok: true };
  }
  return undefined;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender).then(sendResponse, (e) => sendResponse({ error: String(e) }));
  return true;
});
