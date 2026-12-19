// Measures PhishGuard's detection rate on live phishing URLs and its false
// alarms on popular sites, so a change that makes detection worse shows up.
//
//   node tools/measure-detection.mjs [--sample 500] [--out results.json]
//
// Downloads PhishTank's verified, still-online URLs (no key needed, but limited
// to ~75 downloads per 3 days per IP) and the OpenPhish community feed. Runs
// the real detection engine on:
//   • 500 random PhishTank URLs (one per host) and the 500 newest, by address alone
//     (what protects you on a phishing site nobody has reported yet)
//   • the OpenPhish feed, by address alone (a second, independent source)
//   • 2,000 popular sites from rules/popular-domains.txt: address-check false alarms,
//     and home pages the feeds would block (both should stay near 0)
// Writes a Markdown summary to stdout (and to $GITHUB_STEP_SUMMARY in Actions).
// Exits with code 1 if false alarms go over the limits below.
import { readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {
  analyseDomain, buildFeedIndex, matchFeed, parsePhishTankCsv,
} from '../background/detection-engine.js';

const PHISHTANK_URL = 'https://data.phishtank.com/data/online-valid.csv.gz';
const OPENPHISH_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';
const MAX_ADDRESS_FALSE_ALARMS = 0.005;   // 0.5% of popular sites flagged Warning/Danger
const MAX_FEED_FALSE_ALARMS = 0.001;      // 0.1% of popular home pages blocked by the feeds

const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : fallback; };
const SAMPLE = Number(opt('sample', 500));
const OUT = opt('out', null);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function download(url) {
  const res = await fetch(url, { headers: { 'User-Agent': 'phishguard-detection-check' } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

// Small seeded PRNG so a run is reproducible for the same feed snapshot
function shuffle(list, seed = 20261219) {
  const a = [...list];
  let s = seed >>> 0;
  const rnd = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32);
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}
function onePerHost(urls, n) {
  const seen = new Set(); const out = [];
  for (const u of urls) {
    let host; try { host = new URL(u).hostname; } catch { continue; }
    if (seen.has(host)) continue;
    seen.add(host); out.push(u);
    if (out.length === n) break;
  }
  return out;
}
const caught = (u) => { const a = analyseDomain(u); return !!a && (a.riskLevel === 'warning' || a.riskLevel === 'danger'); };
const blocked = (u) => analyseDomain(u)?.riskLevel === 'danger';
const pct = (n, d) => d ? `${(100 * n / d).toFixed(1)}%` : 'n/a';

const phishtankCsv = gunzipSync(await download(PHISHTANK_URL)).toString('utf8');
// CSV rows are newest first: phish_id,url,…,submission_time,…
const phishtank = parsePhishTankCsv(phishtankCsv).map(u => u.replace(/&amp;(amp;)*/g, "&"));
const openphish = (await download(OPENPHISH_URL)).toString('utf8').split('\n').map(l => l.trim()).filter(Boolean);
const popular = readFileSync(path.join(root, 'rules/popular-domains.txt'), 'utf8')
  .split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));

const randomSample = onePerHost(shuffle(phishtank), SAMPLE);
const newestSample = onePerHost(phishtank, SAMPLE);
const popularSample = shuffle(popular).slice(0, 2000);

const index = buildFeedIndex([
  { name: 'OpenPhish', kind: 'urls', entries: openphish },
  { name: 'PhishTank', kind: 'urls', entries: phishtank },
], { popular: new Set(popular) });

const rows = [
  ['PhishTank, 500 random URLs: warned or blocked by address alone', randomSample.filter(caught).length, randomSample.length],
  ['PhishTank, 500 random URLs: blocked before load by address alone', randomSample.filter(blocked).length, randomSample.length],
  ['PhishTank, 500 newest URLs: warned or blocked by address alone', newestSample.filter(caught).length, newestSample.length],
  ['OpenPhish feed: warned or blocked by address alone', openphish.filter(caught).length, openphish.length],
  ['PhishTank, 500 random URLs: matched by the feeds', randomSample.filter(u => matchFeed(index, u)).length, randomSample.length],
];
const addressFalse = popularSample.filter(d => caught(`https://${d}/`) || caught(`https://www.${d}/`));
const feedFalse = popularSample.filter(d => [`https://${d}/`, `https://www.${d}/`].some(u => {
  const hit = matchFeed(index, u);
  return hit && (hit.byUrl || !analyseDomain(u)?.isTrusted);
}));

const lines = [
  `## PhishGuard detection check (${new Date().toISOString().slice(0, 10)})`,
  '',
  `PhishTank: ${phishtank.length} live URLs · OpenPhish: ${openphish.length} URLs`,
  '',
  '| Check | Result |',
  '|---|---|',
  ...rows.map(([label, n, d]) => `| ${label} | ${n}/${d} (${pct(n, d)}) |`),
  `| Popular sites (${popularSample.length}) flagged by address | ${addressFalse.length} (${pct(addressFalse.length, popularSample.length)}) |`,
  `| Popular home pages (${popularSample.length}) blocked by the feeds | ${feedFalse.length} (${pct(feedFalse.length, popularSample.length)}) |`,
  '',
];
if (addressFalse.length) lines.push(`Flagged popular sites: ${addressFalse.slice(0, 30).join(', ')}`, '');
if (feedFalse.length) lines.push(`Popular home pages on the feeds: ${feedFalse.slice(0, 30).join(', ')}`, '');

const failures = [];
if (addressFalse.length / popularSample.length > MAX_ADDRESS_FALSE_ALARMS)
  failures.push(`address-check false alarms above ${MAX_ADDRESS_FALSE_ALARMS * 100}%`);
if (feedFalse.length / popularSample.length > MAX_FEED_FALSE_ALARMS)
  failures.push(`feed false alarms above ${MAX_FEED_FALSE_ALARMS * 100}%`);
lines.push(failures.length ? `**Failed:** ${failures.join('; ')}` : 'False alarms are within limits.');

const summary = lines.join('\n') + '\n';
process.stdout.write(summary);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
if (OUT) writeFileSync(OUT, JSON.stringify({
  date: new Date().toISOString(), phishtank: phishtank.length, openphish: openphish.length,
  rows: rows.map(([label, n, d]) => ({ label, caught: n, total: d })),
  addressFalseAlarms: addressFalse, feedFalseAlarms: feedFalse,
  missedRandom: randomSample.filter(u => !caught(u)),
}, null, 1));
process.exit(failures.length ? 1 : 0);
