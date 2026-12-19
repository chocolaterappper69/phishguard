// PhishGuard — background service worker tests (Chrome MV3, mocked chrome.*).
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { createMockBrowser, tick } from './helpers/mock-browser.mjs';
import { gzipSync } from 'node:zlib';

const OPENPHISH_FEED = [
  'https://evil-feed-site.com/login',
  'https://docs.google.com/forms/d/e/abc123/viewform',
  'http://random-words-here.shop/',
].join('\n');

const PHISHTANK_CSV = [
  'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target',
  '9578083,https://allegro-oferta-911.example/,http://www.phishtank.com/phish_detail.php?phish_id=9578083,2026-12-18T21:00:18+00:00,yes,2026-12-18T21:11:59+00:00,yes,Allegro',
  '9578084,https://qrco.de/beDprM?ikanikan,http://www.phishtank.com/phish_detail.php?phish_id=9578084,2026-12-18T21:00:18+00:00,yes,2026-12-18T21:11:59+00:00,yes,Other',
  '9578085,https://kakaku.com/,http://www.phishtank.com/phish_detail.php?phish_id=9578085,2026-12-18T21:00:18+00:00,yes,2026-12-18T21:11:59+00:00,yes,Other',
].join('\n');

let m;
before(async () => {
  m = createMockBrowser({ manifestVersion: 3, feeds: {
    'openphish/public_feed': OPENPHISH_FEED, 'data.phishtank.com': gzipSync(PHISHTANK_CSV),
    'rules/popular-domains.txt': '# test list\nkakaku.com\n' } });
  globalThis.chrome = m.api;
  globalThis.fetch = m.fetchMock;
  await import('../background/service-worker.js');
  await tick();
});

let nextTab = 1;
async function navigate(urls, { tabId = nextTab++ } = {}) {
  m.fire('webNavigation.onBeforeNavigate', { tabId, url: urls[0], frameId: 0 });
  await tick();
  for (let i = 0; i < urls.length; i++) {
    m.fire('webNavigation.onCommitted', { tabId, url: urls[i], frameId: 0,
      transitionQualifiers: i > 0 ? ['server_redirect'] : [] });
    await tick();
  }
  return tabId;
}
const getAnalysis = async (tabId) => (await m.sendMessage({ type: 'GET_ANALYSIS', tabId })).analysis;
const blockedTabs = () => m.tabUpdates.filter(u => u.url.includes('warning/warning.html')).map(u => u.tabId);

// ── Existing behaviour ────────────────────────────────────────────────────────
test('google.com → www.google.com redirect stays safe', async () => {
  const tab = await navigate(['https://google.com/', 'https://www.google.com/']);
  const a = await getAnalysis(tab);
  assert.equal(a.riskLevel, 'safe');
  assert.equal(a.findings.length, 0);
  assert.equal(m.badges.get(tab), '✓');
});

test('ordinary site with analytics beacons stays safe', async () => {
  const tab = await navigate(['https://news.ycombinator.com/item?id=1']);
  for (const target of ['https://www.google-analytics.com/g/collect', 'https://sentry.io/api/1/envelope/'])
    m.fire('webRequest.onBeforeRequest', { tabId: tab, url: target, method: 'POST',
      requestBody: { raw: [{ bytes: new TextEncoder().encode('{"event":"page_view"}').buffer }] } });
  await tick();
  assert.equal((await getAnalysis(tab)).riskScore, 0);
});

test('credentials POSTed to another site are flagged once', async () => {
  const tab = await navigate(['https://some-shop.example/']);
  const req = { tabId: tab, url: 'https://collector.evil.xyz/save', method: 'POST',
    requestBody: { formData: { email: ['a@b.c'], password: ['hunter2'] } } };
  m.fire('webRequest.onBeforeRequest', req);
  m.fire('webRequest.onBeforeRequest', req);
  await tick();
  const a = await getAnalysis(tab);
  assert.deepEqual(a.findings.map(f => f.type), ['cross_domain_post']);
  assert.equal(a.riskLevel, 'danger');
});

test('repeated form findings are counted once (no creep to 100)', async () => {
  const url = 'https://some-shop.example/login';
  const tab = await navigate([url]);
  for (let i = 0; i < 20; i++)
    await m.sendMessage({ type: 'FORM_FINDING', finding: { type: 'autocomplete_disabled', detail: 'x', weight: 15 } },
      { tab: { id: tab, url } });
  assert.equal((await getAnalysis(tab)).riskScore, 15);
});

test('form posting to a trusted provider is ignored', async () => {
  const url = 'https://some-shop.example/login';
  const tab = await navigate([url]);
  await m.sendMessage({ type: 'FORM_FINDING', finding: { type: 'form_external_action', detail: 'x', weight: 70, targetHost: 'accounts.google.com' } },
    { tab: { id: tab, url } });
  assert.equal((await getAnalysis(tab)).riskScore, 0);
});

test('trusted → ordinary site redirect adds nothing', async () => {
  const tab = await navigate(['https://www.google.com/url?q=x', 'https://www.wikipedia.org/']);
  assert.equal((await getAnalysis(tab)).riskScore, 0);
});

// ── 5. Warning page before load ───────────────────────────────────────────────
test('lookalike domain is sent to the warning page before it loads', async () => {
  const tab = await navigate(['https://paypa1.com/signin']);
  assert.ok(blockedTabs().includes(tab));
  const upd = m.tabUpdates.find(u => u.tabId === tab);
  assert.equal(new URL(upd.url).searchParams.get('url'), 'https://paypa1.com/signin');
  assert.equal(m.badges.get(tab), '✕');
});

test('legitimate sites and low/warning sites are not blocked', async () => {
  const tabs = [];
  for (const u of ['https://github.com/login', 'https://www.wikipedia.org/', 'https://secure-login-update.com/',
                   'https://someone.github.io/', 'http://185.220.101.1/'])
    tabs.push(await navigate([u]));
  assert.deepEqual(blockedTabs().filter(t => tabs.includes(t)), []);
});

test('warning page gets the reasons for the block', async () => {
  const r = await m.sendMessage({ type: 'GET_VERDICT', url: 'https://paypa1.com/' }, { tab: { id: 999 } });
  assert.equal(r.analysis.riskLevel, 'danger');
  assert.ok(r.analysis.findings.some(f => f.type === 'lookalike_domain'));
});

test('"Block dangerous sites" off → banner only, no warning page', async () => {
  await m.api.storage.local.set({ blockingEnabled: false });
  const tab = await navigate(['https://g00gle.com/']);
  await m.api.storage.local.set({ blockingEnabled: true });
  assert.ok(!blockedTabs().includes(tab));
  assert.equal((await getAnalysis(tab)).riskLevel, 'danger');
});

test('"Proceed anyway" trusts the site from then on', async () => {
  await m.sendMessage({ type: 'ALLOW_SITE', url: 'https://faceb00k.com/x' });
  const tab = await navigate(['https://faceb00k.com/x']);
  assert.ok(!blockedTabs().includes(tab));
  const a = await getAnalysis(tab);
  assert.equal(a.riskLevel, 'safe');
  assert.equal(a.userAllowed, true);
  await m.sendMessage({ type: 'CLEAR_ALLOWLIST' });
  const tab2 = await navigate(['https://faceb00k.com/x']);
  assert.ok(blockedTabs().includes(tab2));
});

// ── 1. Phishing feed ──────────────────────────────────────────────────────────
test('feed downloads on demand; extended feed stays off by default', async () => {
  const r = await m.sendMessage({ type: 'REFRESH_FEEDS' });
  assert.match(r.status.openphish, /updated \(3\)/);
  assert.equal(r.status.phishingdb, 'disabled');
  assert.ok(m.fetches.every(f => f.opts.credentials === 'omit'));
  assert.ok(!m.fetches.some(f => f.url.includes('Phishing.Database')));
  const status = await m.sendMessage({ type: 'GET_FEED_STATUS' });
  assert.equal(status.feeds.find(f => f.id === 'openphish').count, 3);
});

test('site on the feed is blocked even though its name looks harmless', async () => {
  const tab = await navigate(['https://evil-feed-site.com/login']);
  assert.ok(blockedTabs().includes(tab));
  const v = (await m.sendMessage({ type: 'GET_VERDICT', url: 'http://random-words-here.shop/' })).analysis;
  assert.ok(v.findings.some(f => f.type === 'known_phishing'));
});

test('feed entries on trusted hosts match by exact URL only', async () => {
  const hit = await navigate(['https://docs.google.com/forms/d/e/abc123/viewform']);
  const miss = await navigate(['https://docs.google.com/document/d/other/edit']);
  assert.ok(blockedTabs().includes(hit));
  assert.ok(!blockedTabs().includes(miss));
});

test('hourly refresh sends the ETag and handles 304 Not Modified', async () => {
  const { 'feed:openphish': before } = await m.api.storage.local.get('feed:openphish');
  await m.api.storage.local.set({ 'feed:openphish': { ...before, checked: 0 } }); // pretend an hour passed
  m.fetches.length = 0;
  m.fire('alarms.onAlarm', { name: 'phishguard-feed-refresh' });
  await tick(30);
  assert.equal(m.fetches[0].opts.headers['If-None-Match'], '"v1"');
  const { 'feed:openphish': after } = await m.api.storage.local.get('feed:openphish');
  assert.equal(after.count, 3);
});

test('PhishTank gzip CSV is downloaded and used, shared short links by exact URL', async () => {
  const status = await m.sendMessage({ type: 'GET_FEED_STATUS' });
  assert.equal(status.feeds.find(f => f.id === 'phishtank').count, 3);
  const tab = await navigate(['https://allegro-oferta-911.example/oferta/123']);
  assert.ok(blockedTabs().includes(tab));
  const short = await navigate(['https://qrco.de/beDprM']);
  const other = await navigate(['https://qrco.de/someone-elses-menu']);
  assert.ok(blockedTabs().includes(short));
  assert.ok(!blockedTabs().includes(other));
});

test('a popular site listed by mistake is not blocked as a whole', async () => {
  const tab = await navigate(['https://kakaku.com/']);
  assert.ok(!blockedTabs().includes(tab));
});

test('"Update feeds now" does not re-download PhishTank within an hour', async () => {
  m.fetches.length = 0;
  const r = await m.sendMessage({ type: 'REFRESH_FEEDS' });
  assert.equal(r.status.phishtank, 'fresh');
  assert.ok(!m.fetches.some(f => f.url.includes('phishtank')));
  assert.ok(m.fetches.some(f => f.url.includes('openphish')));
});

// ── 2. Brand on free hosting ──────────────────────────────────────────────────
test('brand name on free hosting is blocked', async () => {
  const tab = await navigate(['https://homepage-ledger-live.webflow.io/']);
  assert.ok(blockedTabs().includes(tab));
});

// ── 4. Page content brand check ───────────────────────────────────────────────
test('page titled "PayPal" asking for a password on another domain is flagged', async () => {
  const url = 'https://account-center-7731.example/';
  const tab = await navigate([url]);
  const r = await m.sendMessage({ type: 'PAGE_CLAIMS', claims: { hasPassword: true, title: 'PayPal: Log in to your account', logos: [] } },
    { tab: { id: tab, url } });
  assert.equal(r.flagged, true);
  const a = await getAnalysis(tab);
  assert.ok(a.findings.some(f => f.type === 'brand_impersonation'));
  assert.equal(a.riskLevel, 'danger');
});

test('brand claims on the brand\'s own or unrelated sites are fine', async () => {
  for (const [url, claims] of [
    ['https://www.paypal.com/signin', { hasPassword: true, title: 'Log in to your PayPal account' }],
    ['https://www.paypal.de/signin', { hasPassword: true, title: 'PayPal' }],
    ['https://news.ycombinator.com/login', { hasPassword: true, title: 'Login | Hacker News', logos: ['y18.svg'] }],
    ['https://medium.com/m/signin', { hasPassword: true, title: 'Sign in – Medium', logos: [] }],
    ['https://some-blog.example/', { hasPassword: false, title: 'How to set up PayPal on your store' }],
  ]) {
    const tab = await navigate([url]);
    const r = await m.sendMessage({ type: 'PAGE_CLAIMS', claims }, { tab: { id: tab, url } });
    assert.equal(r.flagged, false, url);
  }
});

test('page asking for a wallet recovery phrase under a brand name is dangerous', async () => {
  const url = 'https://wallet-sync-4410.example/';
  const tab = await navigate([url]);
  const r = await m.sendMessage({ type: 'PAGE_CLAIMS', claims: { hasPassword: false, fields: ['seed'], title: 'MetaMask – Restore', logos: [] } },
    { tab: { id: tab, url } });
  assert.equal(r.flagged, true);
  const a = await getAnalysis(tab);
  assert.ok(a.findings.some(f => f.type === 'seed_phrase_request'));
  assert.equal(a.riskLevel, 'danger');
});

test('sign-in email step under a brand name warns but does not block', async () => {
  const url = 'https://portal-access-88.example/';
  const tab = await navigate([url]);
  await m.sendMessage({ type: 'PAGE_CLAIMS', claims: { fields: ['email_signin'], title: 'Sign in to your Microsoft account', logos: [] } },
    { tab: { id: tab, url } });
  assert.equal((await getAnalysis(tab)).riskLevel, 'warning');
});

// ── 3. Results survive the service worker being stopped ───────────────────────
test('tab results survive a service worker restart', async () => {
  const tab = await navigate(['https://paypal-login.tk/']);
  const before = await getAnalysis(tab);
  await tick(30);

  // Start a fresh copy of the service worker with the same session storage
  const m2 = createMockBrowser({ manifestVersion: 3 });
  Object.assign(m2.api.storage.session.data, structuredClone(m.api.storage.session.data));
  Object.assign(m2.api.storage.local.data, structuredClone(m.api.storage.local.data));
  globalThis.chrome = m2.api;
  await import('../background/service-worker.js?restart=1');
  await tick();
  const after = (await m2.sendMessage({ type: 'GET_ANALYSIS', tabId: tab })).analysis;
  assert.deepEqual(after, before);
  globalThis.chrome = m.api;
});

test('tab opened before the extension started is analysed on request', async () => {
  m.tabs.set(4242, { id: 4242, url: 'https://paypall.com/' });
  const a = await getAnalysis(4242);
  assert.equal(a?.riskLevel, 'danger');
});
