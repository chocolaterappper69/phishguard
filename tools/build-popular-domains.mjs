// Regenerates rules/popular-domains.txt: the most-visited registrable domains,
// used so a phishing feed never blocks a whole popular site because one
// redirect link on it was reported (PhishTank lists links on google.it,
// kakaku.com, bk.mufg.jp…). Listed links on those sites are still blocked.
//
// Source: Cisco Umbrella top 1 million (free), http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip
//   curl -O http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip && unzip top-1m.csv.zip
//   node tools/build-popular-domains.mjs top-1m.csv [count=50000]
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { extractBaseDomain, FREE_HOSTING } from '../background/detection-engine.js';

const [csv, count = '50000'] = process.argv.slice(2);
if (!csv) { console.error('usage: node tools/build-popular-domains.mjs top-1m.csv [count]'); process.exit(1); }
const N = Number(count);
const seen = new Set();
const out = [];
for (const line of readFileSync(csv, 'utf8').split('\n')) {
  const host = line.split(',')[1]?.trim().toLowerCase();
  if (!host || !host.includes('.') || /^\d+(\.\d+){3}$/.test(host)) continue;
  const base = extractBaseDomain(host);
  const platform = base.split('.').slice(-2).join('.');
  if (FREE_HOSTING.has(platform) && base !== platform) continue;  // user sites are never "popular"
  if (seen.has(base)) continue;
  seen.add(base);
  out.push(base);
  if (out.length === N) break;
}
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const date = new Date().toISOString().slice(0, 10);
writeFileSync(path.join(root, 'rules/popular-domains.txt'),
  `# Top ${out.length} registrable domains, Cisco Umbrella top-1m, generated ${date} by tools/build-popular-domains.mjs\n` +
  out.sort().join('\n') + '\n');
console.log(`wrote rules/popular-domains.txt (${out.length} domains)`);
