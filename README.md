# 🛡️ PhishGuard

[![Tests](https://github.com/chocolaterappper69/phishguard/actions/workflows/tests.yml/badge.svg)](https://github.com/chocolaterappper69/phishguard/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Chrome MV3](https://img.shields.io/badge/Chrome-MV3-4285F4)
![Firefox MV2](https://img.shields.io/badge/Firefox-MV2-FF7139)

A phishing detector browser extension for Chrome and Firefox. It checks the address of every page you open, stops dangerous sites with a warning page before they load, inspects login forms, and checks sites against a live phishing feed. Everything runs locally in the browser.

> **This is a learning project, not a replacement for real protection.** From the address alone it catches about 1 in 10 phishing sites (see [Limitations](#limitations)). Keep your browser's built-in protection (Google Safe Browsing / Microsoft SmartScreen) turned on.

<p align="center">
  <img src="docs/screenshots/popup.png" alt="PhishGuard popup flagging secure.paypal.com.account-verify.xyz with a risk score of 90/100" width="300">
  &nbsp;&nbsp;
  <img src="docs/screenshots/warning-page.png" alt="PhishGuard warning page that stopped paypall.com/login before it loaded" width="520">
</p>
<p align="center"><em>Left: the popup on a fake PayPal address. Right: the warning page shown instead of a lookalike site.</em></p>

---

## How it works

Each page you visit goes through up to four checks. Every finding adds points to a 0 to 100 risk score (see [Risk Scoring](#risk-scoring)).

1. **The address, before the page loads.** As soon as the browser starts navigating, the background script scores the URL:
   lookalike spellings of 301 trusted domains (edit distance, homoglyphs such as Cyrillic `а`, punycode), brand names used on someone else's domain (`paypal.com.account-verify.xyz`), brand names on free hosting (`metamask-restore.pages.dev`), raw IP addresses, commonly abused TLDs and login-style keywords.
2. **Phishing feeds.** [PhishTank](https://phishtank.org)'s list of verified, still-online phishing URLs (~40k) is downloaded every 6 hours, and the [OpenPhish community feed](https://github.com/openphish/public_feed) every hour. Any site on them scores 100. A much larger list ([Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database), ~400k domains) can be turned on in Settings.
3. **Blocking.** If the address alone scores 60 or more, or the site is on a feed, the tab is sent to a full-page warning instead. Firefox cancels the request before it is sent. Chrome switches the tab as navigation starts, so the page never renders. "Open it anyway" adds the site to your trusted list.
4. **The page, after it loads.** A content script looks at login forms: forms that post to another domain, HTTP forms on HTTPS pages, and pages whose title or logo claims to be a brand (for example "PayPal") while asking for a password, a card number, a sign-in email ("Next" step) or a crypto wallet recovery phrase on a different domain. Any page asking for a recovery phrase is flagged, since real wallets never do that on a website. It also watches for credentials sent to another site with `fetch`/XHR, and for fake full-screen "security warning" overlays. These findings show a banner at the top of the page and update the popup.

The popup shows the score, each finding in plain words, the redirect chain and a history of flagged sites.

Trusted domains, `localhost` and private network addresses always score 0. Each finding type counts once per page, so ordinary sites don't creep up to a high score.

### Results

Run `node tools/measure-detection.mjs` to repeat the live-phishing and false-alarm checks (GitHub Actions also runs it weekly; see [Detection check](#detection-check)). Other rows were measured with scripts used during development:

| Check | Result |
|---|---|
| Top 10,000 websites flagged as Warning or Danger | 2 (0.02%), down from 65% before the false-positive fix |
| 1,496 real developer sites on github.io, vercel.app, netlify.app, pages.dev marked Danger | 2 (0.13%) |
| 500 random live PhishTank URLs, default settings | 96.8% (the feed lists them; see below) |
| 500 random live PhishTank URLs, by address alone (fresh holdout sample) | 10.6% |
| 500 newest PhishTank URLs, by address alone | 25.6% |
| OpenPhish URLs (300) flagged by address alone | 12% |
| Phishing.Database sample (5,000 domains) flagged by address alone | 9.8% (5.4% blocked before load) |
| Top 10,000 home pages matched by the PhishTank + OpenPhish feeds | 0 |
| Automated tests | 172, all passing |

The PhishTank numbers with the feed on are high because the test URLs come from the same list. They show the feed is wired up and matched correctly, not how fast new phishing is caught: PhishTank verifies a report in about 10 minutes (median), and PhishGuard picks it up at the next 6-hourly download. The "address alone" rows are the honest number for a site that is on no list yet.

---

## Limitations

Be clear about what this extension can and can't do:

- **Address checks miss most phishing.** About 90% of phishing sites use random, newly registered or hacked domains that look perfectly normal, such as a parcel-tracking name or a page hidden inside a hacked small-business website. Nothing in the address gives them away.
- **The feeds lag and have gaps.** PhishTank (~40k URLs) and OpenPhish (~300) only list what volunteers have reported and verified, and PhishGuard downloads PhishTank every 6 hours (its free download is limited to about one per hour per IP). Google Safe Browsing and commercial products track millions of sites, get new ones within minutes, and share data across many users. PhishGuard can't do that.
- **PhishTank has some wrong entries.** It lists a few real home pages (for example kakaku.com and a bank's home page) because a redirect on them was abused once. Sites in the bundled list of the 50,000 most-visited domains, and shared services such as link shorteners, are therefore only blocked for the exact listed link, never as a whole.
- **The page check only runs after the page loads**, and needs the page to name a brand in its title, site name or logo. A phishing page with a generic title ("Sign in", "Verify your account") isn't caught by it.
- **The trusted-domain list is hand-written.** A lookalike of a brand that isn't on the list is only caught by the other checks.
- **Some false positives remain**, for example real sites whose names are one letter away from a big brand. "This is a site I trust" in the popup fixes them one by one.
- **Chrome can't cancel the request.** In Chrome (MV3) the request to a blocked site may already have been sent when the warning page appears. The page never renders, but the server sees the visit.
- **Not on the Chrome Web Store or Firefox Add-ons.** You load it as an unpacked/temporary extension.

For comparison: Safe Browsing (built into Chrome, Firefox, Safari and Edge), Microsoft SmartScreen, Malwarebytes Browser Guard and Netcraft's extension all use large, constantly updated threat databases. Use one of them as your real protection, and PhishGuard as a second opinion or something to learn from.

---

## Features

| Detection Layer | What It Catches |
|---|---|
| **Domain analysis** | Typosquats (paypa**I**.com), homoglyphs (раypal.com), punycode IDNs |
| **Levenshtein fuzzy matching** | Domains within edit-distance 2 of 277 trusted domains |
| **Suspicious TLDs** | `.tk .ml .ga .cf .xyz .click .download` and 15 more |
| **Brand-in-subdomain** | `paypal.com.evil.xyz` tricks |
| **Redirect chain tracking** | Flags chains > 3 hops; detects redirects away from trusted domains |
| **Form inspection** | Credential forms posting to external domains, HTTP forms on HTTPS pages, autocomplete-off clones |
| **Cross-domain POST** | Detects XHR/fetch credential exfiltration mid-page |
| **Page heuristics** | Fullscreen fake "security warning" overlays, focus-hijack attacks |
| **Declarative block rules** | Network-level blocks for known typosquat patterns |
| **Phishing feeds** | Verified live phishing URLs from PhishTank (every 6 hours) and OpenPhish (hourly); optional: Phishing.Database, ~400k domains |
| **Brand on free hosting** | `ledger-live-support.webflow.io`, `metamask-restore.pages.dev` — brand names on sites anyone can create |
| **Page brand check** | A page whose title, site name or logo says "PayPal" and asks for a password on a non-PayPal domain |
| **Warning page** | Dangerous sites (score 60+) are stopped with a full-page warning *before* they load; "open anyway" trusts the site |
| **Trusted-site list** | "This is a site I trust" in the popup stops PhishGuard flagging a site; clear it in Settings |

---

## Installation

Clone or download this repository first:

```bash
git clone https://github.com/chocolaterappper69/phishguard.git
```

### Chrome / Edge / Brave (Manifest V3)

1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked**
4. Select the `phishguard` folder you cloned (the one containing `manifest.json`)

### Firefox (Manifest V2)

1. Rename `manifest-firefox.json` → `manifest.json` (back up the original first)
2. Open `about:debugging#/runtime/this-firefox`
3. Click **Load Temporary Add-on**
4. Select any file inside the `phishguard` folder

For permanent Firefox install, package as `.xpi` and submit to AMO.

---

## Project Structure

```
phishguard/
├── manifest.json                  # Chrome MV3
├── manifest-firefox.json          # Firefox MV2
│
├── background/
│   ├── service-worker.js          # Chrome: navigation, redirect & request monitoring
│   ├── detection-engine.js        # ES module: all scoring & analysis logic
│   ├── compat-shim.js             # Firefox: chrome.* → browser.* polyfill
│   ├── detection-engine-mv2.js    # Firefox: GENERATED from detection-engine.js
│   └── service-worker-mv2.js      # Firefox: GENERATED from service-worker.js
│
├── content/
│   ├── content.js                 # Chrome: DOM inspection, form analysis, banner
│   └── content-mv2.js             # Firefox: GENERATED from content.js
│
├── popup/
│   ├── popup.html                 # Badge popup UI
│   └── popup.js                   # Findings, history, settings
│
├── warning/
│   ├── warning.html               # Full-page warning shown before a dangerous site loads
│   └── warning.js
│
├── rules/
│   ├── blocklist.json             # Declarative net request rules (Chrome MV3)
│   └── popular-domains.txt        # Top 50,000 domains: never blocked as a whole by a feed
│
├── tools/
│   ├── build-mv2.mjs              # Regenerates the three Firefox files from the Chrome ones
│   ├── build-popular-domains.mjs  # Regenerates rules/popular-domains.txt
│   └── measure-detection.mjs      # Detection rate on live PhishTank/OpenPhish URLs + false alarms
│
├── tests/                         # node --test suites (not loaded by the browser)
├── test-pages/                    # index.html: manual test guide to open after loading the extension
├── docs/screenshots/              # Images used in this README
├── .github/workflows/tests.yml    # Runs the tests on every push and pull request
├── .github/workflows/detection.yml # Weekly detection check (tools/measure-detection.mjs)
│
└── icons/
    ├── icon16.png
    ├── icon48.png
    └── icon128.png
```

---

## Risk Scoring

Each detection adds a weighted penalty to a 0–100 risk score:

| Signal | Score |
|---|---|
| Listed in a phishing feed | +100 |
| Lookalike domain (≤2 edits from trusted brand) | +70 |
| Brand name on a free hosting site | +60 |
| Page claims a brand (title/logo) and asks for a password or wallet recovery phrase on another domain | +60 |
| Page claims a brand and asks for card details or a sign-in email on another domain | +45 |
| Page asks for a wallet recovery phrase (any site that isn't trusted) | +45 |
| Cross-domain credential POST | +65 |
| Brand name in subdomain of different domain | +50 |
| Homoglyph characters in domain | +45 |
| Raw IP address | +40 |
| Punycode / IDN domain mixing Latin with other scripts | +35 (+10 if fully non-Latin) |
| Redirect from trusted → suspicious domain | +30 |
| Suspicious TLD | +25 |
| External form action | +70 |
| Mixed-content form (HTTP on HTTPS) | +50 |
| Insecure HTTP credential form | +40 |
| Fake security overlay detected | +55 |
| Deep subdomain chain | +20 |
| Credential keywords in domain name | +15 |
| Long redirect chain (> 3 hops) to an untrusted site | +20 |

**Risk levels:** Safe (0–9) · Low (10–29) · Warning (30–59) · Danger (60+, gets the warning page before loading when the domain alone scores that high)

Each finding type counts at most once per page. Trusted domains (and their subdomains), `localhost` and private-network addresses always score 0.

---

## Extending the Extension

### Add trusted domains

Edit `TRUSTED_DOMAINS` in `background/detection-engine.js`, then run `node tools/build-mv2.mjs` to update the Firefox copy.

### Firefox build

`detection-engine-mv2.js`, `service-worker-mv2.js` and `content-mv2.js` are generated. After changing any of the Chrome files, run:

```bash
node tools/build-mv2.mjs
```

### Add block rules

Add entries to `rules/blocklist.json` following the [Declarative Net Request schema](https://developer.chrome.com/docs/extensions/reference/declarativeNetRequest/).

### Phishing feeds

Feeds are listed in `FEEDS` at the top of `background/service-worker.js`. Each one is downloaded on install/startup and then on its own schedule (`chrome.alarms` checks hourly), using the ETag so unchanged lists cost a single 304 response. Entries are kept in `chrome.storage.local`.

- **PhishTank** (on by default, part of "Phishing Feed"): ~40k verified, still-online phishing URLs from `data.phishtank.com/data/online-valid.csv.gz` (1.5 MB gzip, unpacked with `DecompressionStream`). Without an API key PhishTank allows about 75 downloads per 3 days per IP, so it is fetched every 6 hours and "Update feeds now" won't fetch it again within an hour.

- **OpenPhish community feed** (on by default): ~300 currently-live phishing URLs, via OpenPhish's official GitHub mirror.
- **Phishing.Database active domains** (off by default, "Extended Feed" in Settings): ~400k domains, ~11 MB. Larger, but it lists a few legitimate sites (e.g. gravatar.com, pastebin.com), so trusted, shared and popular domains are always skipped.

How URL feeds are matched (`buildFeedIndex` / `matchFeed` in `background/detection-engine.js`):

- A host is blocked as a whole when the feed lists its home page, or when it is throwaway (a raw IP, or a user site on a free hosting platform such as `x.weebly.com`).
- Everything else matches by link: the listed path and anything below it. This covers trusted domains (a phishing form on docs.google.com), shared services in `SHARED_SERVICE_DOMAINS` (bit.ly, qrco.de, jotform.com, dropbox, Mailchimp…), hosts with 5 or more different listed links, government/university sites (hacked, not malicious), and the 50,000 most-visited domains in `rules/popular-domains.txt`.
- On redirect endpoints (`/url`, `/away.php`, `/l`…) the query string is part of the link; tracking parameters (`utm_*`, `fbclid`…) are ignored.

`rules/popular-domains.txt` is generated from the free Cisco Umbrella top-1m list with `node tools/build-popular-domains.mjs top-1m.csv`.

---

## Running the Tests

```bash
cd tests
npm install          # only needed for the content-script tests (installs jsdom)
npm test             # or, from the extension folder: node --test tests/*.test.mjs
```

| File | Covers |
|---|---|
| `tests/detection-engine.test.mjs` | ~100 legitimate sites must score 0; typosquats, homoglyphs, brand-in-subdomain, IPs etc. must be flagged; MV2 and MV3 engines must agree |
| `tests/service-worker.test.mjs` | Feeds, warning page, allowlist, brand claims, restart persistence, redirects, POSTs (mocked `chrome.*`) |
| `tests/service-worker-mv2.test.mjs` | The generated Firefox background script, including pre-load blocking |
| `tests/content.test.mjs` | Form inspection on simulated pages (jsdom), for both content scripts |

`detection-engine-mv2.js` is the MV3 engine wrapped in a `PhishGuard` global, and `content-mv2.js` is `content.js` using `browser`/`chrome` fallbacks. If you change the MV3 file, copy the change across; the MV2 test run will fail if the engines disagree.

Remove `tests/node_modules` before packaging the extension for a store.

GitHub Actions runs the same tests on Node 22 and 24 for every push and pull request. It also regenerates the Firefox files and fails if they differ from the committed ones, so run `node tools/build-mv2.mjs` before committing a change to the Chrome files.

### Detection check

```bash
node tools/measure-detection.mjs [--sample 500] [--out results.json]
```

Downloads PhishTank's live phishing URLs and the OpenPhish feed, then reports how many the address check catches (500 random and 500 newest PhishTank URLs, plus OpenPhish), how many the feeds match, and false alarms on 2,000 popular sites. It fails if more than 0.5% of popular sites are flagged by address or more than 0.1% of popular home pages would be blocked by the feeds. The **Detection check** workflow runs it every Monday and on demand (Actions tab → Detection check → Run workflow); the numbers are in the run's summary and the full results, including missed URLs, in its `detection-results` artifact. PhishTank allows about 75 key-less downloads per 3 days per IP, so don't run it in a loop.

---

## Permissions Explained

| Permission | Why |
|---|---|
| `webNavigation` | Track page loads and redirect chains |
| `webRequest` | Intercept POST requests to catch credential exfiltration |
| `tabs` | Read the active tab's URL for popup display |
| `storage` | Persist threat history and settings |
| `notifications` | Desktop alerts when a dangerous site is visited |
| `declarativeNetRequest` | Block known bad URLs at the network level |
| `scripting` | Inject content scripts programmatically when needed |
| `alarms` | Refresh the phishing feeds (hourly check) |
| `unlimitedStorage` | Room for the optional ~11 MB extended feed |
| `webRequestBlocking` (Firefox) | Stop a dangerous page before the request is sent |

---

## Privacy

PhishGuard runs **entirely locally**. No URLs, domains, or page content are ever sent to any server. All analysis happens in the browser using the bundled detection engine. The only network requests the extension makes are downloads of the public phishing feeds from raw.githubusercontent.com and data.phishtank.com (no cookies, nothing about your browsing included).

In Chrome, the warning page replaces the tab as navigation starts, so the request to the dangerous site may already have been sent, but the page never renders. Firefox cancels the request entirely.

---

## License

[MIT](LICENSE). Version history is in [CHANGES.md](CHANGES.md).
