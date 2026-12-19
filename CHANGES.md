# PhishGuard 1.2.0: PhishTank feed, more brands

Tested on 500 random live phishing URLs from PhishTank (2026-12-19), 1.1.0 caught only 1.4% of them with default settings. This release adds PhishTank as a feed and new rules based on what it missed.

## New

1. **PhishTank feed.** Downloads PhishTank's verified, still-online phishing URLs (about 41,000, 1.5 MB gzip) every 6 hours, as part of the "Phishing Feed" setting. PhishTank allows about 75 key-less downloads per 3 days per IP, so "Update feeds now" won't fetch it again within an hour.
2. **Safer feed matching** (applies to OpenPhish too). PhishTank lists many links on shared services (qrco.de, bit.ly, jotform, dropbox, Mailchimp…) and a few wrong entries on real sites (kakaku.com, a bank's home page). A host is now blocked as a whole only when its home page is listed or it is throwaway (raw IP, free hosting user site). Otherwise only the listed links match. Popular sites (`rules/popular-domains.txt`, top 50,000 domains from Cisco Umbrella, regenerated with `tools/build-popular-domains.mjs`) and shared services are never blocked as a whole. Prefix matching now stops at a path boundary, so `bit.ly/abc` no longer matches `bit.ly/abcdef`. The extended domain feed skips popular sites too (fixes the gravatar.com false positive).
3. **More brands.** Allegro and Allegro Lokalnie (the top named target on PhishTank), OLX, Vinted, InPost, Xfinity/Comcast, Optus, Telstra, Bradesco, Itaú, Nubank, Caixa, SMBC, Interactive Brokers, WeTransfer, Poste Italiane, La Banque Postale, Société Générale (socgen), Mercari, Capitec, Ameli.
4. **Page check covers more than passwords.** The brand check now also runs when a page asks for a card number, a wallet recovery phrase, or a sign-in email on its own ("Next" step), which is how many phishing pages start. A brand claim plus a password or recovery phrase still scores +60 (`brand_impersonation`); plus a card number or sign-in email it scores +45 (`brand_impersonation_form`, a warning, since shops and resellers do that too). Any untrusted page asking for a recovery phrase gets +45 (`seed_phrase_request`). Comment, search and newsletter boxes don't count.
5. **Detection check.** `tools/measure-detection.mjs` repeats the PhishTank / OpenPhish test and a false-alarm check on popular sites. A new GitHub Actions workflow runs it every Monday and on demand, and fails if false alarms go up.
6. **More abused TLDs and hosting.** `.sbs .cfd .lat .pics .cyou .surf .buzz .casa .icu .bond .rest .mom .autos .boats .quest` count as abused TLDs, and free subdomain services (`eu.cc`, `us.kg`, `dpdns.org`, `qzz.io`…) like one. Site builders seen in PhishTank (start.page, bolt.host, lovable.app, myportfolio.com, r2.dev, wixstudio.com…) are covered by the brand-on-free-hosting check.

## Results

| Check | 1.1.0 | 1.2.0 |
|---|---|---|
| 500 random live PhishTank URLs, default settings | 1.4% | 96.8% |
| 500 newest PhishTank URLs, default settings | 3.4% | 97.6% |
| 500 random PhishTank URLs (holdout, not used for tuning), address alone | 1.4% | 10.6% |
| 500 newest PhishTank URLs, address alone | 3.0% | 25.6% |
| OpenPhish URLs (300), address alone | 9.3% | 12.0% |
| Top 10,000 websites, Warning/Danger by address | 2 | 2 (unchanged) |
| Top 10,000 home pages matched by the feeds | n/a | 0 |
| Automated tests | 133 | 172, all passing |

The default-settings numbers are high because the test URLs come from the same PhishTank list the feed downloads; they show the feed works, not how quickly new phishing is caught. The rest of the 3% are links that went offline between downloads, URLs on popular sites that are deliberately not blocked as a whole, and the wrong entries mentioned above.

# PhishGuard 1.1.0: feeds, free-hosting check, warning page

## New

1. **Phishing feed.** Downloads OpenPhish's community feed (about 300 live phishing URLs) on install, on browser start and every hour after that. It uses the ETag, so an unchanged list costs a single 304 response. "Extended Feed" in Settings adds Phishing.Database (about 400k domains, 11 MB). It's off by default because it lists a few real sites, such as gravatar.com and pastebin.com. Trusted domains are never matched by host. A feed entry on a shared host (for example a form on docs.google.com) only matches that exact URL. Matches score +100 (`known_phishing`). The feeds are listed in `FEEDS` in `background/service-worker.js`. PhishTank isn't included because its download needs a registered key.
2. **Brand names on free hosting.** Flags brands on sites anyone can create: `ledger-live.webflow.io`, `metamask-restore.pages.dev`, `onedrive…ddns.net` (+60, `brand_on_free_hosting`). The rule is stricter on developer platforms (github.io, vercel.app, netlify.app, pages.dev…), where names like "youtube-clone" are normal. There a brand only counts next to a lure word (login, support, restore, wallet…), unless it's a bank, payment or crypto brand. Organisation pages such as microsoft.github.io are fine. Added about 30 commonly phished brands to the trusted list: crypto wallets, Microsoft login domains, DHL/FedEx/UPS, DocuSign, Steam, Roblox and others.
3. **Tab results survive the service worker sleeping.** Per-tab results and redirect chains are mirrored to `chrome.storage.session` and restored on wake-up. Tabs that were open before the extension started are analysed on startup, or when the popup asks.
4. **Page-content brand check.** Once a page has a password field, the content script sends the page title, `og:site_name` and logo images. Logos inside "Sign in with Google"-style buttons are ignored. If they name a brand and the domain isn't that brand's, the page gets +60 (`brand_impersonation`) and the danger banner.
5. **Warning page before load.** Sites that score 60+ from the address alone, or that are on a feed, are replaced by `warning/warning.html` with the reasons. "Go back to safety" is the main button. "Open it anyway" adds the site to a trusted list. In Firefox the request is cancelled before it is sent (`webRequestBlocking`). In Chrome the tab is switched as navigation starts, so the page never renders.

Also:
- The popup has new toggles (Block Dangerous Sites, Phishing Feed, Extended Feed), a feed status line, "Update feeds now" and "Clear trusted sites".
- Flagged sites get a "This is a site I trust" button in the popup.
- The Firefox manifest now has `data_collection_permissions` and a minimum version of 140.
- `tools/build-mv2.mjs` generates all three Firefox files from the Chrome ones.

## Results

| Check | 1.0 (first fix) | 1.1.0 |
|---|---|---|
| Top 10,000 websites, Warning/Danger | 2 | 2 (unchanged) |
| 1,496 real developer sites on github.io/vercel/netlify/pages.dev, Danger | n/a | 2 (0.13%) |
| Phishing.Database sample (5,000), flagged by address alone | 5.5% | 9.8% |
| …blocked before load (Danger) by address alone | 0.6% | 5.4% |
| OpenPhish hosts (272), flagged by address alone | 1.5% | 11% |
| Sites on the enabled feeds | not checked | blocked |
| Automated tests | 93 | 133, all passing |

Rules that only read the address still miss most phishing, which sits on random or hacked domains. The feeds cover what they list. The page-content check catches pages after they load.

---

# PhishGuard 1.0.1: false-positive fix

## What was wrong

Most sites were flagged because several bugs stacked on top of each other:

1. **Homoglyph normaliser rewrote normal letters** (`detection-engine.js`). The map turned `o` into `0` and `l`/`i` into `1`, so any domain with an `l` or `i` (wikipedia, stackoverflow, nytimes) "contained deceptive characters" and got +45. It also hid real typosquats: `paypa1.com` normalised to the same string as `paypal.com` and scored 0.
2. **Brand check used substring matching, with no `break`**. Every trusted domain's first label was checked with `hostname.includes(...)`. That covered `x` (x.com), `ing`, `td`, `aa`, `mail` and others, so nearly every hostname matched, often several times at +50 each.
3. **Base domain was always the last two labels**. `www.amazon.co.uk` became `co.uk`, so it wasn't trusted and was compared against brands. `anyone.github.io` became `github.io`, a "lookalike" of github.com.
4. **The lookalike check compared full `name.tld` strings**. For example, `bing.com` was 1 edit from `ing.com`.
5. **Form findings looped** (`content.js`). The MutationObserver re-ran form inspection on every DOM change, including the red label the script inserts itself. The same findings were re-sent over and over, and the background script added each copy to the score. Any page with a login form, or any app that updates its DOM, crept up to 100.
6. **Every cross-site POST counted as "credential exfiltration"** (+65). This included analytics beacons, error reporting and ad pixels, which most sites send.
7. **Smaller issues:**
   - `google.com → www.google.com` triggered "redirected from trusted domain".
   - Rails/Django CSRF tokens (`authenticity_token`) counted as "suspicious hidden fields".
   - `autocomplete="new-password"` on sign-up forms counted as suspicious.
   - Forms posting to another subdomain of the same site counted as "external".
   - Any large positioned element containing the word "warning" counted as a tech-support-scam overlay.
   - `localhost` and router pages over http were flagged.
   - `chrome://` and `about:` pages were analysed.
   - The popup's Banner and Form-inspection toggles were saved but never read.
   - Blocklist rule 5 (`paypa|.*`) was an invalid filter, and the domain rules also matched search-query text.

## What changed

The structure, scoring weights and finding types are unchanged.

- `background/detection-engine.js`
  - The homoglyph map only maps non-ASCII look-alikes (Cyrillic, Greek, accented letters) to ASCII.
  - Digit tricks (`0→o`, `1→l`, `rn→m`) are only used when comparing a domain against a brand.
  - Added a punycode decoder, so IDN homographs are actually inspected.
  - Registrable-domain extraction now handles `co.uk`, `com.au`, `com.eg` and similar suffixes, plus hosting platforms (`github.io`, `vercel.app`, …).
  - Added `isTrustedHost()`, so subdomains of trusted sites are trusted.
  - The brand check matches whole labels/tokens and counts once. Very short or generic brand words (`x`, `ing`, `mail`, `target`, …) are only matched as full `brand.com.` strings.
  - The lookalike check compares the registrable name only, counts swapped letters as one edit, and requires the same first letter. The thresholds were tuned against the top 10,000 sites.
  - Short credential keywords (`tax`, `auth`, `irs`) must be whole words, so `syntax.fm`, `author…` and `first…` no longer match.
  - Non-http(s) URLs, `localhost` and private IPs are skipped.
- `background/service-worker.js`
  - Findings are de-duplicated per page.
  - Cross-site POSTs only count when the body carries a password-like field and the target is on an untrusted, different site.
  - The redirect-from-trusted check only boosts a destination that is already suspicious.
  - The long-redirect-chain finding is folded into the normal analysis.
- `content/content.js`
  - Each form is inspected once, and each finding type is reported once.
  - The MutationObserver is debounced.
  - "External" compares sites, not origins.
  - CSRF tokens and `new-password` are allowed.
  - The scam-overlay check needs a fixed full-screen overlay with scam wording.
  - The Banner and Form-inspection toggles are respected.
- **Firefox copies.**
  - `detection-engine-mv2.js` is now the MV3 engine wrapped in the `PhishGuard` global, so the two can't drift.
  - `content-mv2.js` mirrors `content.js`.
  - `service-worker-mv2.js` got the same fixes as the MV3 service worker, and now receives `requestBody`.
- `rules/blocklist.json`: domain rules are anchored with `||`, and rule 5 is fixed (`||paypai.`).
- `phishguard-test-pages/index.html`
  - The raw-IP card now says Warning; a score of 40 was always Warning under the README's own thresholds.
  - The punycode card now expects 100, because the lookalike check fires too.
- New `tests/` folder (93 tests) and a testing section in the README.

## Results

| Check | Before | After |
|---|---|---|
| Top 10,000 websites flagged Warning/Danger | **6,491 (65%)** | **2 (0.02%)** |
| Real Chrome, 8 legit sites with a login form | all ✕ red, banner shown | all ✓ green |
| Phishing samples (typosquats, homoglyph IDN, brand-in-subdomain, digit swaps) | `paypa1.com` missed | all caught |
| Unit tests | none | 93 passing |

Remaining known edge cases:
- `telegraf.rs` and `telegraf.com.ua` (news sites) are flagged as lookalikes of telegram.org, because they are one letter away.
- About 35 of the 10k sites get **Low** (yellow `!`, no banner, no notification) for keywords like `login` or `secure` in the name, or a `.top`/`.xyz` TLD. That matches the expectations on your own test page.
