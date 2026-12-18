// PhishGuard — Firefox (MV2) background script, run in its own sandbox with a
// mocked `browser.*` API. Checks the generated file works and blocks pre-load.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { createMockBrowser, tick } from './helpers/mock-browser.mjs';

let m;
before(async () => {
  m = createMockBrowser({ manifestVersion: 2, feeds: { 'openphish/public_feed': 'https://evil-feed-site.com/login' } });
  const ctx = vm.createContext({ browser: m.api, fetch: m.fetchMock, URL, TextDecoder, setTimeout, structuredClone, console });
  for (const f of ['compat-shim.js', 'detection-engine-mv2.js', 'service-worker-mv2.js'])
    vm.runInContext(readFileSync(new URL(`../background/${f}`, import.meta.url), 'utf8'), ctx, { filename: f });
  await tick();
});

// The blocking main_frame listener is the one registered with ['blocking']
const blockingListener = () => m.listeners['webRequest.onBeforeRequest'][0];

test('MV2 blocks dangerous sites before the request is sent', () => {
  const r = blockingListener()({ url: 'https://paypa1.com/login', tabId: 1, type: 'main_frame' });
  assert.match(r.redirectUrl, /warning\/warning\.html\?url=https%3A%2F%2Fpaypa1\.com%2Flogin/);
});

test('MV2 lets legitimate sites through', () => {
  for (const url of ['https://github.com/', 'https://www.wikipedia.org/', 'https://someone.github.io/'])
    assert.equal(blockingListener()({ url, tabId: 1, type: 'main_frame' }).redirectUrl, undefined, url);
});

test('MV2 feed refresh + block of a listed site', async () => {
  const r = await m.sendMessage({ type: 'REFRESH_FEEDS' });
  assert.match(r.status.openphish, /updated \(1\)/);
  const res = blockingListener()({ url: 'https://evil-feed-site.com/login', tabId: 2, type: 'main_frame' });
  assert.ok(res.redirectUrl);
});

test('MV2 badge uses browserAction and messages get answers', async () => {
  m.fire('webNavigation.onBeforeNavigate', { tabId: 3, url: 'https://paypall.com/', frameId: 0 });
  await tick();
  m.fire('webNavigation.onCommitted', { tabId: 3, url: 'https://paypall.com/', frameId: 0, transitionQualifiers: [] });
  await tick();
  assert.equal(m.badges.get(3), '✕');
  const a = (await m.sendMessage({ type: 'GET_ANALYSIS', tabId: 3 })).analysis;
  assert.equal(a.riskLevel, 'danger');
});
