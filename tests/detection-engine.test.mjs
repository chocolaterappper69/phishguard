// PhishGuard — detection engine tests.  Run:  node --test tests/*.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import * as engine from '../background/detection-engine.js';

// Load the Firefox (MV2) copy of the engine so both builds are tested
const mv2Ctx = { URL };  // browser globals the engine uses
vm.createContext(mv2Ctx);
vm.runInContext(
  readFileSync(new URL('../background/detection-engine-mv2.js', import.meta.url), 'utf8') + '\nthis.PhishGuard = PhishGuard;',
  mv2Ctx
);
const ENGINES = { mv3: engine, mv2: mv2Ctx.PhishGuard };

// ── Legitimate sites: must be "safe" (score 0) ──────────────────────────────
const LEGIT = [
  // Trusted list
  'https://google.com', 'https://www.google.com/search?q=paypal+login', 'https://mail.google.com/mail/u/0/',
  'https://accounts.google.com/signin', 'https://github.com/login', 'https://www.linkedin.com',
  'https://hdfcbank.com', 'https://netbanking.hdfcbank.com', 'https://www.chase.com', 'https://secure.chase.com',
  'https://www.bankofamerica.com', 'https://www.paypal.com/signin', 'https://www.amazon.co.uk',
  'https://www.amazon.in', 'https://www.hmrc.gov.uk', 'https://www.gov.uk', 'https://onlinesbi.sbi.co.in',
  'https://login.live.com', 'https://outlook.office.com', 'https://x.com/home', 'https://www.td.com',
  'https://www.ing.nl', 'https://www.commbank.com.au', 'https://www.netflix.com/login',
  // Popular sites NOT on the trusted list (these were the false positives)
  'https://news.ycombinator.com', 'https://www.wikipedia.org', 'https://en.wikipedia.org/wiki/Phishing',
  'https://stackoverflow.com/questions', 'https://www.nytimes.com', 'https://www.bbc.co.uk/news',
  'https://www.theguardian.com', 'https://www.example.com', 'https://docs.python.org/3/',
  'https://developer.mozilla.org', 'https://www.mozilla.org', 'https://medium.com', 'https://www.bing.com',
  'https://duckduckgo.com', 'https://www.cnn.com', 'https://www.espn.com', 'https://www.imdb.com',
  'https://www.quora.com', 'https://www.w3schools.com', 'https://openai.com', 'https://www.anthropic.com',
  'https://www.cloudflare.com', 'https://vercel.com', 'https://www.npmjs.com', 'https://pypi.org',
  'https://www.office-depot.com', 'https://www.walgreens.com', 'https://www.costco.com', 'https://www.ikea.com',
  'https://www.indeed.com', 'https://www.glassdoor.com', 'https://www.coursera.org', 'https://www.khanacademy.org',
  'https://www.udemy.com', 'https://www.weather.com', 'https://www.accuweather.com', 'https://www.bbc.com',
  'https://www.reuters.com', 'https://www.bloomberg.com', 'https://www.forbes.com', 'https://www.wsj.com',
  'https://www.microsoftonline.com', 'https://login.microsoftonline.com', 'https://www.yelp.com',
  'https://www.zillow.com', 'https://www.craigslist.org', 'https://www.nih.gov', 'https://www.cdc.gov',
  'https://www.harvard.edu', 'https://web.mit.edu', 'https://www.ox.ac.uk', 'https://www.ndtv.com',
  'https://timesofindia.indiatimes.com', 'https://www.hindustantimes.com', 'https://www.bigbasket.com',
  'https://www.jio.com', 'https://www.airtel.in', 'https://www.firstpost.com', 'https://www.syntax.fm',
  'https://www.authorhouse.com', 'https://www.gitlab.com', 'https://bitbucket.org', 'https://www.heroku.com',
  'https://someone.github.io/project', 'https://my-app.vercel.app', 'https://mycompany.atlassian.net',
  'https://mycompany.slack.com', 'https://www.mailchimp.com', 'https://www.livejournal.com',
  'https://www.target.com.au', 'https://www.google.de', 'https://www.google.co.in', 'https://www.amazon.es',
  'https://www.paypal.me', 'https://www.ebay.de', 'https://www.squarespace.com', 'https://www.mailbox.org',
  'https://www.youtube.com/watch?v=abc', 'https://web.whatsapp.com', 'https://discord.gg',
  'http://localhost:3000/login', 'http://127.0.0.1:8080', 'http://192.168.1.1', 'https://intranet.local',
  // Free hosting that is not impersonating anyone
  'https://microsoft.github.io/vscode-docs', 'https://google.github.io/styleguide', 'https://netflix-clone.netlify.app',
  'https://spotify-clone-demo.vercel.app', 'https://my-portfolio.pages.dev', 'https://cool-blog.webflow.io',
  'https://myhomeserver.duckdns.org', 'https://weather-app.web.app', 'https://appleseed.weebly.com',
  'https://github-serendipity.github.io', 'https://discord-ifttt.vercel.app', 'https://googlemaps.github.io', 'https://whatsapp-clone-web.netlify.app',
  // Newly trusted brands
  'https://metamask.io', 'https://www.ledger.com', 'https://trezor.io', 'https://www.dhl.com', 'https://login.microsoftonline.com',
];

// ── Phishing patterns: must be flagged at the given minimum level ───────────
const LEVELS = ['safe', 'low', 'warning', 'danger'];
const PHISH = [
  ['https://paypall.com', 'danger', 'lookalike_domain'],
  ['https://paypa1.com', 'danger', 'lookalike_domain'],
  ['https://paypai.com', 'danger', 'lookalike_domain'],
  ['https://g00gle.com', 'danger', 'lookalike_domain'],
  ['https://gooogle.com', 'danger', 'lookalike_domain'],
  ['https://micros0ft.com', 'danger', 'lookalike_domain'],
  ['https://rnicrosoft.com', 'danger', 'lookalike_domain'],
  ['https://arnazon.com', 'danger', 'lookalike_domain'],
  ['https://amazom.com', 'danger', 'lookalike_domain'],
  ['https://faceb00k.com', 'danger', 'lookalike_domain'],
  ['https://linkedln.com', 'danger', 'lookalike_domain'],
  ['https://netfiix.com', 'danger', 'lookalike_domain'],
  ['https://coinbsae.com', 'danger', 'lookalike_domain'],
  ['https://hdfcbanc.com', 'danger', 'lookalike_domain'],
  ['https://app1e.com', 'danger', 'lookalike_domain'],
  ['https://paypal.com.evil-site.xyz', 'danger', 'brand_in_subdomain'],
  ['https://www.paypal.com.secure-check.info', 'warning', 'brand_in_subdomain'],
  ['https://paypal.account-verify.com', 'warning', 'brand_in_subdomain'],
  ['https://paypal-login.com', 'warning', 'brand_in_subdomain'],
  ['https://amazon-security-update.net', 'warning', 'brand_in_subdomain'],
  ['https://x.com.login.tk', 'danger', 'brand_in_subdomain'],
  ['https://paypal.xyz', 'danger', 'brand_in_subdomain'],
  ['http://185.220.101.1/login', 'warning', 'ip_address'],
  ['https://xn--pypal-4ve.com', 'danger', 'homoglyph'],
  ['https://xn--pple-43d.com', 'danger', 'homoglyph'],          // Cyrillic "а" in apple
  ['https://login.verify.secure.account.badsite.com', 'warning', 'deep_subdomain'],
  ['https://login.verify.secure.account.badsite.com', 'warning', 'credential_keywords'],
  ['https://somenewsite.tk', 'low', 'suspicious_tld'],
  ['https://secure-login-update.com', 'low', 'credential_keywords'],
  ['https://verify-account-billing-information-update-center-now.com', 'low', 'long_domain'],
  // Brand on free hosting (real patterns from public phishing feeds)
  ['https://homepage-ledger-llive.webflow.io', 'danger', 'brand_on_free_hosting'],
  ['https://page-trezor-start.webflow.io', 'danger', 'brand_on_free_hosting'],
  ['https://help-ledger-live-loginwallet-suppor.vercel.app', 'danger', 'brand_on_free_hosting'],
  ['https://ew-uniswap.vercel.app', 'danger', 'brand_on_free_hosting'],
  ['https://1onedrivemicros.ddns.net', 'danger', 'brand_on_free_hosting'],
  ['https://metamask-wallet-restore.pages.dev', 'danger', 'brand_on_free_hosting'],
  ['https://paypal-resolution-center.000webhostapp.com', 'danger', 'brand_on_free_hosting'],
  ['https://netflix-clone-billing-update.netlify.app', 'danger', 'brand_on_free_hosting'],
  ['https://metamask.io-1s2r12.alternativa3d.com.br', 'warning', 'brand_in_subdomain'],
];

for (const [name, eng] of Object.entries(ENGINES)) {
  test(`[${name}] legitimate sites are not flagged`, () => {
    const flagged = [];
    for (const url of LEGIT) {
      const r = eng.analyseDomain(url);
      assert.ok(r, `no result for ${url}`);
      if (r.riskScore !== 0) flagged.push(`${url} → ${r.riskLevel} ${r.riskScore} [${r.findings.map(f => f.type)}]`);
    }
    assert.deepEqual(flagged, [], `False positives:\n  ${flagged.join('\n  ')}`);
  });

  for (const [url, minLevel, type] of PHISH) {
    test(`[${name}] flags ${url} (≥ ${minLevel}, ${type})`, () => {
      const r = eng.analyseDomain(url);
      assert.ok(LEVELS.indexOf(r.riskLevel) >= LEVELS.indexOf(minLevel),
        `${url} was ${r.riskLevel} (${r.riskScore}) [${r.findings.map(f => f.type)}]`);
      assert.ok(r.findings.some(f => f.type === type), `missing ${type}: ${r.findings.map(f => f.type)}`);
    });
  }

  test(`[${name}] each finding type is counted at most once`, () => {
    for (const url of [...LEGIT, ...PHISH.map(p => p[0])]) {
      const types = eng.analyseDomain(url).findings.map(f => f.type);
      assert.equal(new Set(types).size, types.length, `${url}: ${types}`);
    }
  });

  test(`[${name}] non-web URLs are ignored`, () => {
    for (const url of ['chrome://extensions', 'about:blank', 'file:///etc/hosts', 'chrome-extension://abc/popup.html'])
      assert.equal(eng.analyseDomain(url), null, url);
  });

  test(`[${name}] helpers`, () => {
    assert.equal(eng.extractBaseDomain('www.amazon.co.uk'), 'amazon.co.uk');
    assert.equal(eng.extractBaseDomain('login.paypal.com'), 'paypal.com');
    assert.equal(eng.extractBaseDomain('someone.github.io'), 'someone.github.io');
    assert.equal(eng.normaliseHomoglyphs('wikipedia.org'), 'wikipedia.org');   // ASCII untouched
    assert.equal(eng.normaliseHomoglyphs('раypal'), 'paypal');                 // Cyrillic р, а
    assert.equal(eng.punycodeToUnicode('xn--pypal-4ve.com'), 'pаypal.com');
    assert.equal(eng.isTrustedHost('accounts.google.com'), true);
    assert.equal(eng.isTrustedHost('google.com.evil.xyz'), false);
    assert.equal(eng.isTrustedHost('notgoogle.com'), false);
  });
}

for (const [name, eng] of Object.entries(ENGINES)) {
  test(`[${name}] brand claims in page text`, () => {
    assert.deepEqual([...eng.brandsInText('Log in to your PayPal account')], ['paypal']);
    assert.deepEqual([...eng.brandsInText('Sign in – Microsoft 365')], ['microsoft']);
    assert.deepEqual([...eng.brandsInText('Apple pie recipes · Login')], []);           // generic word
    assert.deepEqual([...eng.brandsInText('Sign in to your Apple ID')], ['apple']);       // alias
    assert.deepEqual([...eng.brandsInText('Hacker News login')], []);
    assert.equal(eng.checkBrandClaims('https://evil.example/', { hasPassword: true, title: 'PayPal: Log In' })?.type, 'brand_impersonation');
    assert.equal(eng.checkBrandClaims('https://www.paypal.com/', { hasPassword: true, title: 'PayPal: Log In' }), null);
    assert.equal(eng.checkBrandClaims('https://www.paypal.de/', { hasPassword: true, title: 'PayPal' }), null);
    assert.equal(eng.checkBrandClaims('https://evil.example/', { hasPassword: false, title: 'PayPal' }), null);
  });
}

test('MV2 and MV3 engines give identical results', () => {
  for (const url of [...LEGIT, ...PHISH.map(p => p[0])])
    assert.deepEqual(JSON.parse(JSON.stringify(ENGINES.mv2.analyseDomain(url))),
                     JSON.parse(JSON.stringify(engine.analyseDomain(url))), url);
});
