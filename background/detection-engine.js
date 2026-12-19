// ─── PhishGuard Detection Engine ─────────────────────────────────────────────
// Shared logic used by both background service worker and content scripts

export const TRUSTED_DOMAINS = new Set([
  // ── Banking & Finance (Global) ───────────────────────────────────────────
  // US
  "paypal.com","chase.com","bankofamerica.com","wellsfargo.com","citibank.com",
  "tdbank.com","usbank.com","capitalone.com","pnc.com","ally.com",
  // UK
  "hsbc.com","barclays.com","lloydsbank.com","santander.com","natwest.com",
  "rbs.co.uk","monzo.com","starlingbank.com","revolutapp.com",
  // India
  "sbi.co.in","hdfcbank.com","icicibank.com","axisbank.com","kotak.com",
  "pnbindia.in","bankofbaroda.in","canarabank.in","unionbankofindia.co.in",
  "paytm.com","phonepe.com","gpay.app",
  // Australia
  "commbank.com.au","anz.com.au","nab.com.au","westpac.com.au","bankwest.com.au",
  // Canada
  "td.com","rbc.com","scotiabank.com","bmo.com","cibc.com",
  // Europe
  "ing.com","bnpparibas.com","ing.nl","deutschebank.com","sparkasse.de",
  "ing.be","kbc.be","belfius.be","rabobank.nl","abnamro.nl",
  "credit-agricole.fr","societegenerale.com","lcl.fr",
  "bancosantander.es","caixabank.com","bbva.com",
  "unicredit.eu","intesasanpaolo.com",
  // Singapore / SE Asia
  "dbs.com.sg","ocbc.com","uob.com.sg","maybank.com",
  // Middle East / Africa
  "emiratesnbd.com","adcb.com","standardbank.co.za","fnb.co.za","absa.co.za",

  // ── Email Providers ──────────────────────────────────────────────────────
  "gmail.com","outlook.com","yahoo.com","hotmail.com","protonmail.com",
  "icloud.com","zoho.com","tutanota.com","fastmail.com","aol.com",
  "mail.com","yandex.com","gmx.com",

  // ── Social Media ─────────────────────────────────────────────────────────
  "facebook.com","instagram.com","twitter.com","x.com","linkedin.com",
  "tiktok.com","reddit.com","discord.com","telegram.org","whatsapp.com",
  "snapchat.com","pinterest.com","tumblr.com","twitch.tv","youtube.com",
  "threads.net","mastodon.social","bluesky.social",

  // ── Shopping & E-Commerce ────────────────────────────────────────────────
  "amazon.com","amazon.co.uk","amazon.in","amazon.de","amazon.fr",
  "amazon.co.jp","amazon.ca","amazon.com.au",
  "ebay.com","ebay.co.uk","etsy.com","walmart.com","target.com",
  "bestbuy.com","shopify.com","alibaba.com","aliexpress.com",
  "flipkart.com","myntra.com","meesho.com",
  "lazada.com","shopee.com","tokopedia.com",
  "rakuten.com","zalando.com","otto.de","asos.com",

  // ── Cloud & Tech ─────────────────────────────────────────────────────────
  "google.com","microsoft.com","apple.com","github.com","dropbox.com",
  "office.com","live.com","accounts.google.com","signin.aws.amazon.com",
  "aws.amazon.com","azure.microsoft.com","cloud.google.com",
  "salesforce.com","slack.com","atlassian.com","jira.com","confluence.com",
  "notion.so","figma.com","adobe.com","canva.com",
  "zoom.us","teams.microsoft.com","webex.com","meet.google.com",

  // ── Crypto Exchanges ─────────────────────────────────────────────────────
  "coinbase.com","binance.com","kraken.com","blockchain.com",
  "crypto.com","kucoin.com","bybit.com","okx.com","gate.io",
  "bitfinex.com","gemini.com","bitstamp.net","huobi.com",

  // ── Government / Public Services ─────────────────────────────────────────
  // US
  "irs.gov","ssa.gov","medicare.gov","usa.gov","state.gov","dhs.gov",
  "dmv.org","usps.com","fdic.gov","sec.gov",
  // UK
  "gov.uk","hmrc.gov.uk","nhs.uk","dvla.gov.uk","dwp.gov.uk",
  // India
  "india.gov.in","incometax.gov.in","irctc.co.in","uidai.gov.in",
  "epfindia.gov.in","digilocker.gov.in","cowin.gov.in",
  // Australia
  "australia.gov.au","ato.gov.au","mygovid.gov.au","servicesaustralia.gov.au",
  // Canada
  "canada.ca","cra-arc.gc.ca","service.canada.ca",
  // EU
  "ec.europa.eu","europa.eu",

  // ── Travel & Transport ───────────────────────────────────────────────────
  "booking.com","airbnb.com","expedia.com","tripadvisor.com","hotels.com",
  "kayak.com","skyscanner.com","agoda.com","makemytrip.com","goibibo.com",
  "united.com","delta.com","aa.com","britishairways.com","airfrance.com",
  "lufthansa.com","emirates.com","singaporeair.com","qatarairways.com",

  // ── Food Delivery ────────────────────────────────────────────────────────
  "ubereats.com","doordash.com","grubhub.com","deliveroo.com",
  "swiggy.com","zomato.com","talabat.com","foodpanda.com",

  // ── Ride Hailing ─────────────────────────────────────────────────────────
  "uber.com","lyft.com","ola.com","grab.com","gojek.com","bolt.eu",

  // ── Streaming ────────────────────────────────────────────────────────────
  "netflix.com","spotify.com","primevideo.com","disneyplus.com",
  "hulu.com","hbomax.com","appletv.com","crunchyroll.com","hotstar.com",

  // ── Payment Processors ───────────────────────────────────────────────────
  "stripe.com","square.com","braintreepayments.com","adyen.com",
  "razorpay.com","payu.com","billdesk.com","ccavenue.com",

  // ── Official alternate domains of brands above ──────────────────────────
  "deutsche-bank.de","db.com","microsoftonline.com","microsoftonline-p.com","sharepoint.com","onedrive.com",
  "office365.com","americanexpress.com","venmo.com","cash.app","robinhood.com","wise.com",

  // ── Crypto wallets & DeFi (heavily phished) ──────────────────────────────
  "metamask.io","trezor.io","ledger.com","trustwallet.com","phantom.app","exodus.com",
  "opensea.io","uniswap.org","pancakeswap.finance","blockfi.com","coinmarketcap.com",

  // ── Parcel delivery, e-signature, gaming (common lures) ─────────────────
  "dhl.com","fedex.com","ups.com","docusign.com","docusign.net",
  "roblox.com","steampowered.com","steamcommunity.com","epicgames.com","att.com",
  // ── Frequent PhishTank targets (measured on 41k live phishing URLs) ─────
  "allegro.pl","allegrolokalnie.pl","olx.pl","vinted.com","vinted.pl","inpost.pl",
  "xfinity.com","comcast.com","comcast.net","optus.com.au","telstra.com.au",
  "bradesco.com.br","itau.com.br","nubank.com.br","caixa.gov.br","smbc.co.jp",
  "interactivebrokers.com","wetransfer.com","poste.it","labanquepostale.fr","socgen.com",
  "mercari.com","capitecbank.co.za","ameli.fr",
]);

// ── Homoglyph / confusable character map ─────────────────────────────────────
// Maps look-alike NON-ASCII characters → the ASCII letter they imitate.
// FIX: the old map also rewrote plain ASCII letters (o→0, l/i→1), so almost
// every real domain ("wikipedia", "stackoverflow") "differed from its
// normalised form" and got a +45 homoglyph penalty. Real ASCII letters are
// never treated as homoglyphs now.
const HOMOGLYPHS = {
  'a': ['а','α','ɑ','à','á','â','ã','ä','å'],
  'c': ['с','ϲ','ç'],
  'd': ['ԁ'],
  'e': ['е','ε','è','é','ê','ë'],
  'g': ['ɡ'],
  'h': ['һ'],
  'i': ['ı','і','ι','ì','í','î','ï'],
  'j': ['ј'],
  'k': ['κ'],
  'l': ['ӏ'],
  'n': ['ń','ñ','ո'],
  'o': ['о','ο','ό','ò','ó','ô','õ','ö'],
  'p': ['р','ρ'],
  'q': ['ԛ'],
  's': ['ѕ'],
  't': ['τ'],
  'u': ['υ','ü','ù','ú','û'],
  'v': ['ν'],
  'w': ['ԝ'],
  'x': ['х'],
  'y': ['у','ý','ÿ'],
};

// ASCII tricks (paypa1, g00gle, rn→m) — used ONLY when comparing a domain
// against a brand, never as evidence on their own (plenty of real domains
// contain digits).
const ASCII_LOOKALIKES = [['rn','m'],['vv','w'],['0','o'],['1','l'],['3','e'],['5','s']];

// ── Common TLD tricks attackers use ──────────────────────────────────────────
const SUSPICIOUS_TLDS = new Set([
  '.tk','.ml','.ga','.cf','.gq','.pw','.top','.xyz','.click',
  '.download','.loan','.work','.party','.review','.gdn','.men',
  '.accountant','.science','.racing','.date','.faith','.bid',
  // Cheap gTLDs that dominate current PhishTank / Interisle abuse statistics
  '.sbs','.cfd','.lat','.pics','.cyou','.surf','.buzz','.casa','.icu','.bond',
  '.rest','.mom','.autos','.boats','.quest',
]);

// Free subdomain services: anyone gets "name.eu.cc" in a minute, at no cost.
// Treated like an abused TLD (they are on the Public Suffix List).
const FREE_SUBDOMAIN_SERVICES = new Set([
  'eu.cc','us.kg','dpdns.org','qzz.io','ggff.net','ccwu.cc','xx.kg',
]);

// ── Multi-label public suffixes ──────────────────────────────────────────────
// FIX: the old extractBaseDomain() always took the last two labels, so
// "www.amazon.co.uk" became "co.uk" and "anyone.github.io" became "github.io".
// This is a compact subset of the Public Suffix List covering the countries
// and hosting platforms in TRUSTED_DOMAINS.
const MULTI_PART_SUFFIXES = new Set([
  'co.uk','org.uk','ac.uk','gov.uk','me.uk','ltd.uk','plc.uk','net.uk',
  'com.au','net.au','org.au','gov.au','edu.au',
  'co.in','net.in','org.in','gov.in','ac.in','firm.in','gen.in','ind.in',
  'co.jp','ne.jp','or.jp','ac.jp','go.jp',
  'co.nz','org.nz','govt.nz','co.za','org.za','gov.za',
  'com.sg','gov.sg','edu.sg','org.sg','com.my','com.ph','com.pk','com.ng',
  'com.br','com.mx','com.ar','com.tr','com.cn','com.hk','com.tw','co.kr',
  'co.il','co.id','gc.ca','com.es','com.pl',
  // Hosting platforms where every subdomain belongs to a different owner
  'github.io','gitlab.io','herokuapp.com','vercel.app','netlify.app','pages.dev',
  'web.app','firebaseapp.com','appspot.com','blogspot.com','azurewebsites.net',
  'cloudfront.net','workers.dev','glitch.me','repl.co','onrender.com',
  'webflow.io','weebly.com','weeblysite.com','000webhostapp.com','godaddysites.com',
  'gitbook.io','square.site','wixsite.com','framer.app','framer.website','replit.app',
  'replit.dev','duckdns.org','ddns.net','no-ip.org','dweb.link','ipfs.io','myshopify.com',
  'surge.sh','fly.dev','railway.app','netlify.com','carrd.co','wordpress.com','jimdosite.com',
  'site123.me','yolasite.com','mystrikingly.com',
  // Added after the PhishTank test (platforms phishing kits use most)
  'start.page','bolt.host','lovable.app','myportfolio.com','w3spaces.com','webwave.dev',
  'wixstudio.com','teemill.com','ghost.io','craftum.io','typedream.app','webcindario.com',
  'iceiy.com','hstn.me','ukit.me','pory.app','r2.dev','kimi.page','systeme.io',
  'eu.cc','us.kg','dpdns.org','qzz.io','ggff.net','ccwu.cc','xx.kg',
]);

// Free hosting / dynamic-DNS platforms: anyone can pick the subdomain name,
// so a brand name there is a strong phishing signal (most live phishing in
// public feeds sits on these). Subset of MULTI_PART_SUFFIXES.
export const FREE_HOSTING = new Set([
  'github.io','gitlab.io','herokuapp.com','vercel.app','netlify.app','pages.dev',
  'web.app','firebaseapp.com','appspot.com','blogspot.com','azurewebsites.net',
  'workers.dev','glitch.me','repl.co','onrender.com','webflow.io','weebly.com',
  'weeblysite.com','000webhostapp.com','godaddysites.com','gitbook.io','square.site',
  'wixsite.com','framer.app','framer.website','replit.app','replit.dev','duckdns.org',
  'ddns.net','no-ip.org','dweb.link','ipfs.io','myshopify.com','surge.sh','fly.dev',
  'railway.app','netlify.com','carrd.co','wordpress.com','jimdosite.com','site123.me',
  'yolasite.com','mystrikingly.com',
  'start.page','bolt.host','lovable.app','myportfolio.com','w3spaces.com','webwave.dev',
  'wixstudio.com','teemill.com','ghost.io','craftum.io','typedream.app','webcindario.com',
  'iceiy.com','hstn.me','ukit.me','pory.app','r2.dev','kimi.page','systeme.io',
  'eu.cc','us.kg','dpdns.org','qzz.io','ggff.net','ccwu.cc','xx.kg',
]);

// Developer platforms: people put brand names in project names all the time
// ("youtube-clone", "discord-bot"), so a brand there only counts with a lure
// word, unless it's a high-value phishing target (banks, payments, crypto).
// Site builders / dynamic DNS (webflow, weebly, duckdns…) get no such slack.
const DEV_PLATFORMS = new Set([
  'github.io','gitlab.io','herokuapp.com','vercel.app','netlify.app','pages.dev','web.app',
  'firebaseapp.com','appspot.com','azurewebsites.net','workers.dev','glitch.me','repl.co',
  'onrender.com','replit.app','replit.dev','surge.sh','fly.dev','railway.app','netlify.com',
]);
// The platform's own brand on its own platform is expected (github-x.github.io)
const PLATFORM_OWNERS = {
  'github.io': ['github', 'microsoft'], 'vercel.app': ['vercel'], 'netlify.app': ['netlify'],
  'pages.dev': ['cloudflare'], 'workers.dev': ['cloudflare'], 'web.app': ['google', 'firebase'],
  'firebaseapp.com': ['google', 'firebase'], 'appspot.com': ['google'], 'azurewebsites.net': ['microsoft', 'azure'],
};
const HIGH_VALUE_BRANDS = new Set([
  'paypal','metamask','trezor','ledger','trustwallet','phantom','exodus','coinbase','binance',
  'kraken','blockchain','kucoin','bybit','uniswap','pancakeswap','opensea','blockfi','bitfinex',
  'chase','wellsfargo','bankofamerica','citibank','hsbc','barclays','santander','natwest',
  'hdfcbank','icicibank','axisbank','americanexpress','venmo','robinhood','capitalone',
  'commbank','westpac','scotiabank','revolut','monzo','docusign',
  'allegro','allegrolokalnie','bradesco','itau','nubank','smbc','interactivebrokers',
]);

// Words phishing kits put next to a brand ("ledger-live-support", "metamask-restore").
const LURE_WORDS = [
  'support','help','recover','recovery','restore','unlock','claim','airdrop','connect','sync',
  'validate','reward','rewards','bonus','gift','refund','suspend','suspended','alert','official',
  'homepage','portal','sso','wallet','verify','verification','login','signin','logon','secure',
  'security','account','update','auth','billing','payment','desk','live','unblock','appeal',
];

// Brand names that are also everyday words / very short. Matching these as
// substrings (the old behaviour) flagged e.g. every host containing "x"
// (x.com), "ing" (ing.com), "mail" (mail.com) or "td" (td.com). They are still
// protected by exact "paypal.com."-style matching and by homoglyph lookalikes.
const GENERIC_BRAND_WORDS = new Set([
  'mail','live','office','target','square','booking','delta','united','grab',
  'bolt','gate','crypto','gemini','notion','zoom','slack','apple','hotels',
  'kayak','chase','canva','figma','ally','threads','canada','india','australia',
  'europa','service','accounts','signin','cloud','teams','meet','azure','sparkasse',
  'uber','otto','state','usa','emirates','kotak','payu','gojek','zoho','proton',
  'ledger','phantom','exodus','wise','cash','venmo','steam','epic','trust',
  'poste',
]);

// Brands one letter away from big unrelated sites (optus/optum,
// inpost/ilpost, wetransfer/wmtransfer): no edit-distance lookalike check.
const NO_TYPO_CHECK = new Set(['optus','inpost','wetransfer']);

// ── Keywords that signal credential harvesting pages ──────────────────────────
// NOTE: brand names (paypal, ebay, amazon) are intentionally removed here —
// they are already caught by the brand_in_subdomain check.
export const CREDENTIAL_KEYWORDS = [
  'login','signin','sign-in','log-in','account','password','passwd','pwd',
  'credential','auth','authenticate','verify','verification','secure',
  'confirm','update','banking','payment','billing','wallet','crypto',
  'ssn','social-security','tax','irs','medicare',
];
// Short keywords only count as a whole word ("auth-check.com" yes,
// "author.com" / "syntax.dev" / "first.com" no).
const SHORT_KEYWORD_MAX = 4;

// ── Levenshtein distance with transpositions (memoised) ──────────────────────
const _levenshteinCache = new Map();

export function levenshtein(a, b) {
  const key = `${a}\x00${b}`;
  if (_levenshteinCache.has(key)) return _levenshteinCache.get(key);

  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i-1] === b[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
      // Swapped neighbours ("coinbsae") count as one edit
      if (i > 1 && j > 1 && a[i-1] === b[j-2] && a[i-2] === b[j-1])
        dp[i][j] = Math.min(dp[i][j], dp[i-2][j-2] + 1);
    }

  const dist = dp[m][n];
  // Simple bounded eviction — keep cache from growing unboundedly
  if (_levenshteinCache.size > 5000) _levenshteinCache.clear();
  _levenshteinCache.set(key, dist);
  return dist;
}

// ── Punycode (RFC 3492) decoder so "xn--pypal-4ve" can be inspected ─────────
export function punycodeToUnicode(hostname) {
  return hostname.split('.').map(label => {
    if (!label.startsWith('xn--')) return label;
    try { return decodePunycodeLabel(label.slice(4)); } catch { return label; }
  }).join('.');
}

function decodePunycodeLabel(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const adapt = (delta, numPoints, firstTime) => {
    delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
    return Math.floor(k + (base - tMin + 1) * delta / (delta + skew));
  };
  const output = [];
  let i = 0, n = 128, bias = 72;
  const basic = Math.max(input.lastIndexOf('-'), 0);
  for (let j = 0; j < basic; j++) output.push(input.charCodeAt(j));
  for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (index >= input.length) throw new Error('bad punycode');
      const c = input.charCodeAt(index++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      if (digit >= base) throw new Error('bad punycode');
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const out = output.length + 1;
    bias = adapt(i - oldi, out, oldi === 0);
    n += Math.floor(i / out);
    i %= out;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

// ── Normalise homoglyphs so "раypal.com" → "paypal.com" ──────────────────────
export function normaliseHomoglyphs(str) {
  let result = str.toLowerCase();
  for (const [canonical, variants] of Object.entries(HOMOGLYPHS))
    for (const v of variants)
      result = result.split(v).join(canonical);
  return result;
}

// "Skeleton" used for brand comparison: homoglyphs + ASCII digit tricks folded.
export function skeleton(str) {
  let result = normaliseHomoglyphs(str);
  for (const [from, to] of ASCII_LOOKALIKES) result = result.split(from).join(to);
  return result;
}

// ── Extract registrable domain (e.g. "login.paypal.com" → "paypal.com") ──────
// Generic country second-level suffixes: com.eg, co.th, org.br, gov.in, ac.jp…
const CC_SECOND_LEVEL = /^(com|co|net|org|gov|edu|ac|ne|or|go|gob|gv|mil|ltd|plc)\.[a-z]{2}$/;

export function extractBaseDomain(hostname) {
  const parts = hostname.toLowerCase().replace(/^www\./, '').split('.');
  const lastTwo = parts.slice(-2).join('.');
  if (parts.length >= 3 && (MULTI_PART_SUFFIXES.has(lastTwo) || CC_SECOND_LEVEL.test(lastTwo)))
    return parts.slice(-3).join('.');
  return parts.length >= 2 ? parts.slice(-2).join('.') : hostname;
}

// ── Is this hostname a trusted domain or a subdomain of one? ─────────────────
// FIX: the old check only compared the last two labels, so "amazon.co.uk",
// "www.hmrc.gov.uk" etc. never matched their own trusted entries.
export function isTrustedHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  for (const trusted of TRUSTED_DOMAINS)
    if (host === trusted || host.endsWith('.' + trusted)) return true;
  return false;
}

// Brand label for each trusted domain ("amazon.co.uk" → "amazon").
const BRANDS = new Map(); // label → example trusted domain
for (const trusted of TRUSTED_DOMAINS) {
  const label = extractBaseDomain(trusted).split('.')[0];
  if (!BRANDS.has(label)) BRANDS.set(label, trusted);
}

function isLocalOrPrivate(hostname) {
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) return true;
  if (hostname === '[::1]') return true;
  const m = hostname.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}

// ── Brand on free hosting ─────────────────────────────────────────────────────
// Words that mark a developer project rather than a lure ("netflix-clone").
const NEUTRAL_WORDS = [
  'clone','demo','tutorial','project','portfolio','docs','blog','sdk','api','apis','example',
  'sample','fan','fans','wiki','status','react','vue','angular','svelte','next','nextjs','vite',
  'typescript','bot','landing','tracker','deploy','mini','maps','books','ui','analytics','stats',
];

export function brandOnFreeHosting(hostname, baseDomain = extractBaseDomain(hostname)) {
  const platform = baseDomain.split('.').slice(-2).join('.');
  if (!FREE_HOSTING.has(platform) || hostname === platform) return null;
  const userPart = hostname.slice(0, -(platform.length + 1));          // "homepage-ledger-llive"
  const ownerLabel = baseDomain.split('.')[0];                         // "microsoft" in microsoft.github.io
  const skel = skeleton(userPart);
  const tokens = skel.split(/[^a-z]+/).filter(Boolean);
  const lure = (brand) => tokens.some(t => t !== brand && LURE_WORDS.includes(t)) ||
    CREDENTIAL_KEYWORDS.some(kw => kw.length > SHORT_KEYWORD_MAX && !brand.includes(kw) && skel.includes(kw));
  const neutral = tokens.some(t => NEUTRAL_WORDS.includes(t));

  const devPlatform = DEV_PLATFORMS.has(platform);
  const hits = [];
  for (const [brand, trusted] of BRANDS) {
    if (brand.length < 4) continue;
    // Organisation pages are owned by the brand (microsoft.github.io)
    if ((platform === 'github.io' || platform === 'gitlab.io') && ownerLabel === brand) continue;
    if ((PLATFORM_OWNERS[platform] || []).includes(brand)) continue;
    const generic = GENERIC_BRAND_WORDS.has(brand);
    const highValue = HIGH_VALUE_BRANDS.has(brand);
    if (generic && LURE_WORDS.includes(brand)) continue;     // "live"… is a lure word itself
    const tokenHit = tokens.includes(brand);
    const looseHit = tokenHit || (!generic && brand.length >= 5 && (
      skel.includes(brand) ||
      tokens.some(t => t[0] === brand[0] && levenshtein(t, brand) === 1)));
    if (!looseHit) continue;
    let hit;
    if (generic && !highValue) hit = tokenHit && lure(brand);
    else if (devPlatform && !highValue) hit = lure(brand);
    else hit = !neutral || lure(brand);
    if (hit) hits.push({ brand, trusted, platform, generic });
  }
  // Most specific brand wins: distinctive names first, then the longest
  hits.sort((a, b) => (a.generic - b.generic) || (b.brand.length - a.brand.length));
  return hits[0] || null;
}

// ── Brand claims in page content (title, site name, logo) ────────────────────
// Display names for brands whose domain label is not how people write them,
// and the only way generic-word brands are matched in text.
const BRAND_ALIASES = {
  bankofamerica: ['bank of america'], wellsfargo: ['wells fargo'], americanexpress: ['american express', 'amex'],
  microsoft: ['microsoft', 'office 365', 'microsoft 365', 'outlook', 'onedrive', 'sharepoint'],
  apple: ['apple id', 'apple account', 'icloud'], chase: ['chase online', 'chase bank'],
  office: ['office 365'], live: ['windows live'], ledger: ['ledger live'], trustwallet: ['trust wallet'],
  phantom: ['phantom wallet'], exodus: ['exodus wallet'], steampowered: ['steam'], steamcommunity: ['steam'],
  epicgames: ['epic games'], docusign: ['docusign'], usps: ['usps', 'postal service'],
  hmrc: ['hmrc'], irs: ['internal revenue service'], netflix: ['netflix'], paypal: ['paypal'],
  coinbase: ['coinbase'], metamask: ['metamask'], gemini: ['gemini exchange'], booking: ['booking.com'],
};

export function brandsInText(text) {
  const lower = ` ${String(text || '').toLowerCase()} `;
  const found = new Set();
  const has = (phrase) => new RegExp(`[^a-z0-9]${phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[^a-z0-9]`).test(lower);
  for (const [brand] of BRANDS) {
    const aliases = BRAND_ALIASES[brand] || [];
    const canUseLabel = brand.length >= 4 && !GENERIC_BRAND_WORDS.has(brand);
    if ((canUseLabel && has(brand)) || aliases.some(has)) found.add(brand);
  }
  return [...found];
}

// What a page asks for, from the content script: password and wallet recovery
// phrase are what phishing is after; a card number or a sign-in email step on
// a page claiming to be a brand is suspicious but also happens on shops and
// resellers, so it only warns.
const FIELD_NAMES = {
  password: 'a password', seed: 'a wallet recovery phrase', card: 'card details', email_signin: 'a sign-in email',
};
function claimFields(claims) {
  const fields = new Set(claims?.fields || []);
  if (claims?.hasPassword) fields.add('password');
  return [...fields].filter(f => f in FIELD_NAMES);
}

// Page claims to be a brand (title/logo) and asks for something sensitive, but
// the domain is not that brand's. Returns a finding or null.
export function checkBrandClaims(urlStr, claims) {
  let url;
  try { url = new URL(urlStr); } catch { return null; }
  const fields = claimFields(claims);
  if (fields.length === 0) return null;
  const hostname = url.hostname.toLowerCase();
  if (isTrustedHost(hostname)) return null;
  const tokens = extractBaseDomain(hostname).split(/[^a-z0-9]+/);
  const claimed = brandsInText([claims.title, claims.siteName, ...(claims.logos || [])].join(' | '))
    .filter(b => !tokens.includes(b));
  if (claimed.length === 0) return null;
  const brand = claimed[0];
  const strong = fields.find(f => f === 'password' || f === 'seed');
  const asks = FIELD_NAMES[strong || fields[0]];
  return {
    type: strong ? 'brand_impersonation' : 'brand_impersonation_form',
    detail: `Page presents itself as ${brand} and asks for ${asks}, but ${hostname} is not a ${brand} domain`,
    weight: strong ? 60 : 45,
  };
}

// Real wallets never ask for the recovery phrase on a website.
export function checkSeedPhraseRequest(urlStr, claims) {
  let url;
  try { url = new URL(urlStr); } catch { return null; }
  if (!claimFields(claims).includes('seed') || isTrustedHost(url.hostname.toLowerCase())) return null;
  return {
    type: 'seed_phrase_request',
    detail: 'Page asks for a wallet recovery phrase. Real wallets never ask for it on a website',
    weight: 45,
  };
}

// ── Risk level from numeric score ─────────────────────────────────────────────
export function getRiskLevel(score) {
  if (score >= 60) return 'danger';
  if (score >= 30) return 'warning';
  if (score >= 10) return 'low';
  return 'safe';
}

// ── Main domain analysis ──────────────────────────────────────────────────────
export function analyseDomain(urlStr) {
  let url;
  try { url = new URL(urlStr); } catch { return null; }

  // FIX: only web pages are analysed (chrome://, about:, file:, extension
  // pages used to be scored as if their scheme-specific part were a domain).
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;

  const hostname   = url.hostname.toLowerCase().replace(/\.$/, '');
  const baseDomain = extractBaseDomain(hostname);
  const safeResult = (extra) => ({
    hostname, baseDomain, riskScore: 0, isTrusted: true,
    findings: [], riskLevel: 'safe', ...extra,
  });

  // Trusted-domain early return BEFORE any scoring
  if (isTrustedHost(hostname)) return safeResult();

  // Local development servers / router admin pages are not phishing sites
  if (isLocalOrPrivate(hostname)) return safeResult({ isTrusted: false, isLocal: true });

  const tld          = '.' + hostname.split('.').slice(-1)[0];
  const unicodeHost  = punycodeToUnicode(hostname);
  const unicodeBase  = punycodeToUnicode(baseDomain);
  const regLabel     = unicodeBase.split('.')[0];            // "paypal" in paypal.co.uk
  const regSkeleton  = skeleton(regLabel);
  const isIp         = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.startsWith('[');

  const findings = [];
  let riskScore = 0;
  const add = (finding) => { findings.push(finding); riskScore += finding.weight; };

  // 1. Suspicious TLD
  if (SUSPICIOUS_TLDS.has(tld)) {
    add({ type: 'suspicious_tld', detail: `TLD "${tld}" is commonly abused`, weight: 25 });
  }

  // 1b. Free subdomain service (name.eu.cc)
  const suffix2 = hostname.split('.').slice(-2).join('.');
  if (FREE_SUBDOMAIN_SERVICES.has(suffix2) && hostname !== suffix2) {
    add({ type: 'suspicious_tld', detail: `Free subdomain service "${suffix2}" is commonly abused`, weight: 25 });
  }

  // 2. IP address instead of hostname
  if (isIp) {
    add({ type: 'ip_address', detail: 'Site uses a raw IP address instead of a domain name', weight: 40 });
  }

  // 3. Excessive subdomains (a.b.c.d.evil.com) — counted above the registrable domain
  const subCount = isIp ? 0 : hostname.split('.').length - baseDomain.split('.').length;
  if (subCount > 3) {
    add({ type: 'deep_subdomain', detail: `Unusually deep subdomain chain (${subCount} levels)`, weight: 20 });
  }

  // 4. Trusted brand used on a domain the brand doesn't own
  // FIX: was `hostname.includes(firstLabel)` for EVERY trusted domain, with no
  // break — "x" (x.com), "ing", "td", "aa", "mail"… matched nearly every host,
  // adding +50 several times over. Now matches whole labels/tokens only, once.
  if (!isIp) {
    const subLabels = unicodeHost.split('.').slice(0, -baseDomain.split('.').length);
    const subTokens = subLabels.flatMap(l => l.split('-')).map(skeleton);
    const regTokens = regLabel.split('-').map(skeleton);
    let brandHit = null;

    const subPart = `.${subLabels.join('.')}.`;
    for (const trusted of TRUSTED_DOMAINS) {
      // paypal.com.evil.xyz, metamask.io-1s2r12.evil.com.br
      if (subPart.includes(`.${trusted}.`) || subPart.includes(`.${trusted}-`)) { brandHit = trusted; break; }
    }
    if (!brandHit) {
      for (const [brand, trusted] of BRANDS) {
        if (brand.length < 4 || GENERIC_BRAND_WORDS.has(brand)) continue;
        const inSub = subTokens.includes(brand);                       // paypal.evil.com
        // paypal-login.com — but only with a credential word alongside, since
        // brands use hyphenated domains themselves (ebay-kleinanzeigen.de,
        // images-amazon.com, rakuten-card.co.jp).
        const inReg = regTokens.length > 1 && regTokens.includes(brand) &&
          CREDENTIAL_KEYWORDS.some(kw => regTokens.some(t => t !== brand && t.includes(kw)));
        const onBadTld = regSkeleton === brand && SUSPICIOUS_TLDS.has(tld); // paypal.xyz
        if (inSub || inReg || onBadTld) { brandHit = trusted; break; }
      }
    }
    if (brandHit) {
      const brand = extractBaseDomain(brandHit).split('.')[0];
      add({ type: 'brand_in_subdomain', detail: `"${brand}" brand name used on a domain it doesn't own (${baseDomain})`, weight: 50 });
    }
  }

  // 4b. Brand name on a free-hosting / dynamic-DNS site (ledger-live.webflow.io)
  const freeHit = !isIp && brandOnFreeHosting(unicodeHost, baseDomain);
  if (freeHit) {
    add({
      type: 'brand_on_free_hosting',
      detail: `"${freeHit.brand}" brand name on a free hosting site (${freeHit.platform}) — the real ${freeHit.trusted} isn't hosted there`,
      weight: 60,
    });
  }

  // 5. Lookalike / typosquat detection on the registrable label only
  // FIX: compared full "name.tld" strings (so "user.github.io" ~ "github.com",
  // "bing.com" ~ "ing.com") and the broken normaliser hid "paypa1.com".
  // Thresholds tuned against the top-10,000 sites: typosquats keep the first
  // letter (paypall, amazom, netfiix) — "pcloud" vs "icloud" or "mail" vs
  // "gmail" are different names, not typos.
  if (!isIp && !BRANDS.has(regLabel)) {           // a brand's own name on any TLD (google.de) is fine
    for (const [brand, trusted] of BRANDS) {
      const brandSkel = skeleton(brand);
      let dist = levenshtein(regSkeleton, brandSkel);
      let hit = dist === 0 && brand.length >= 3;  // paypa1, g00gle, аpple (Cyrillic)
      if (!hit && !GENERIC_BRAND_WORDS.has(brand) && !NO_TYPO_CHECK.has(brand) && regSkeleton[0] === brandSkel[0]) {
        hit = (dist === 1 && brand.length >= 5) || (dist === 2 && brand.length >= 10);
      }
      if (hit) {
        if (dist === 0) dist = levenshtein(regLabel, brand);
        add({
          type: 'lookalike_domain',
          detail: `Very similar to "${trusted}" (edit distance ${dist})`,
          lookalikOf: trusted,
          weight: 70,
        });
        break;
      }
    }
  }

  // 6. Homoglyph substitution detected (non-ASCII look-alike characters)
  if (normaliseHomoglyphs(unicodeHost) !== unicodeHost.toLowerCase()) {
    add({ type: 'homoglyph', detail: 'Domain contains visually deceptive characters', weight: 45 });
  }

  // 7. Credential keywords in domain name. Subdomains like "login." or
  // "secure." are normal on real sites, so they only count when the
  // subdomain chain is already suspiciously deep (login.verify.secure.x.com).
  const keywordScope = subCount > 3 ? hostname : baseDomain;
  const domainTokens = keywordScope.split(/[-_.]/);
  const credMatches = CREDENTIAL_KEYWORDS.filter(kw =>
    kw.length <= SHORT_KEYWORD_MAX
      ? domainTokens.includes(kw)
      : keywordScope.includes(kw)
  );
  if (credMatches.length > 0) {
    add({ type: 'credential_keywords', detail: `Domain contains sensitive keywords: ${credMatches.slice(0, 3).join(', ')}`, weight: 15 });
  }

  // 8. Punycode / IDN
  // A domain written entirely in another script (e.g. Arabic, Chinese) can't
  // pass for a Latin-alphabet brand, so it only gets a small penalty; mixing
  // Latin letters with other scripts is the phishing pattern.
  if (hostname.startsWith('xn--') || hostname.includes('.xn--')) {
    const idnLabels = unicodeHost.split('.').filter(l => /[^\x00-\x7f]/.test(l));
    const mixed = idnLabels.some(l => /[a-z]/.test(l)) || findings.some(f => f.type === 'homoglyph');
    add({
      type: 'punycode',
      detail: mixed
        ? 'Domain mixes Latin letters with other scripts via IDN encoding (common in phishing)'
        : 'Domain uses Internationalized Domain Name encoding',
      weight: mixed ? 35 : 10,
    });
  }

  // 9. Overly long domain (> 40 chars before TLD)
  if (baseDomain.length > 40) {
    add({ type: 'long_domain', detail: `Domain name is unusually long (${baseDomain.length} chars)`, weight: 10 });
  }

  return {
    hostname,
    baseDomain,
    riskScore: Math.min(riskScore, 100),
    isTrusted: false,
    findings,
    riskLevel: getRiskLevel(riskScore),
  };
}

// ── Phishing feed index ───────────────────────────────────────────────────────
// Feeds list phishing URLs. Most hosts in them exist only for phishing, so the
// whole host is blocked. But PhishTank in particular is full of links on
// shared services (QR-code and link shorteners, form builders, file sharing,
// e-mail marketing), where blocking the host would block everyone's links.
// Those are matched by exact URL / path prefix only.
export const SHARED_SERVICE_DOMAINS = new Set([
  // Link shorteners, QR-code and link-in-bio services
  'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','buff.ly','is.gd','cutt.ly','rb.gy','t.ly',
  'shorturl.at','rebrand.ly','tiny.cc','s.id','lnkd.in','surl.li','reurl.cc','snip.ly','sc.link',
  'qrco.de','q-r.to','ead.me','qr-codes.io','qrto.org','kaywa.me','ykm.de','flowcode.com',
  'flow.page','scanned.page','did.li','zpr.io','linkin.bio','linqapp.com','campsite.bio',
  'bio.site','mez.ink','hotm.art','linktr.ee','beacons.ai','wl.co','s.yam.com','href.li',
  'disq.us','linkila.com','me-qr.com','qr.page','qrfy.com',
  // Forms, documents, design and note tools
  'jotform.com','hsforms.com','typeform.com','surveymonkey.com','forms.gle','mockplus.com',
  'miricanvas.com','visme.co','evernote.com','quip.com','issuu.com','paperform.co',
  'arcgis.com','cognitoforms.com','formstack.com','123formbuilder.com','zohopublic.com',
  // File sharing and cloud storage (one host, everyone's files by path)
  'box.com','sharefile.com','mediafire.com','4shared.com','wetransfer.com','archive.org',
  'storage.googleapis.com','firebasestorage.googleapis.com','s3.amazonaws.com',
  'digitaloceanspaces.com','backblazeb2.com','ipfs.io','cloudflare-ipfs.com',
  'ipfs.best-practice.se','gravatar.com',
  // E-mail marketing and link-protection redirectors
  'campaign-archive.com','list-manage.com','rs6.net','exct.net','sfmc-marketing.com',
  'safelinks.protection.outlook.com','protection.sophos.com','urldefense.com',
  'mimecastprotect.com','vk.com','vkontakte.ru','bing.com',
]);

const TRACKING_PARAMS = /^(utm_\w+|usp|fbclid|gclid|ref|ref_src|si|igshid|mc_cid|mc_eid)$/i;
// Redirect / tracking endpoints where the query string is what identifies the
// link (google.com/url?q=…, vk.com/away.php?to=…).
const QUERY_IDENTIFIED_PATHS = new Set([
  '', '/url', '/l', '/l.php', '/away.php', '/redirect', '/ck/a', '/link', '/r', '/click',
  '/track', '/out', '/go', '/view_email.aspx', '/index.php', '/index.html', '/amp',
]);

function sharedServiceHost(host) {
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++)
    if (SHARED_SERVICE_DOMAINS.has(parts.slice(i).join('.'))) return true;
  return false;
}

// Some feeds (PhishTank) HTML-escape URLs once or twice: "&amp;amp;" → "&"
function unescapeFeedUrl(line) {
  let s = line.trim();
  for (let i = 0; i < 3 && s.includes('&amp;'); i++) s = s.replace(/&amp;/g, '&');
  return s;
}

function urlKey(u) {
  return { host: u.hostname.toLowerCase().replace(/\.$/, ''), path: u.pathname.replace(/\/+$/, '') };
}

// feeds: [{ name, kind: 'urls' | 'domains', entries: [string] }]
// popular: Set of the most-visited registrable domains (rules/popular-domains.txt).
// Returns { hosts: Map(host → feed name), prefixes: Map(host → [{ path, params, feed }]) }
export function buildFeedIndex(feeds, { popular = new Set() } = {}) {
  const hosts = new Map();
  const prefixes = new Map();
  const byHost = new Map();                     // host → [{ url, feed }]
  for (const feed of feeds) {
    for (const raw of feed.entries || []) {
      const line = unescapeFeedUrl(raw);
      if (!line || line.startsWith('#')) continue;
      if (feed.kind === 'domains') {
        const host = line.toLowerCase();
        if (!isTrustedHost(host) && !sharedServiceHost(host) && !popular.has(extractBaseDomain(host)))
          hosts.set(host, feed.name);
        continue;
      }
      let u;
      try { u = new URL(line); } catch { continue; }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
      const { host } = urlKey(u);
      const list = byHost.get(host) || [];
      list.push({ u, feed: feed.name });
      byHost.set(host, list);
    }
  }
  for (const [host, list] of byHost) {
    // A host with many different listed URLs is a service, not a phishing site
    // (qrco.de/abc, qrco.de/xyz…); government and university sites listed are
    // compromised, not malicious as a whole.
    const distinct = new Set(list.map(e => e.u.pathname + e.u.search)).size;
    const service = isTrustedHost(host) || sharedServiceHost(host) || distinct >= 5 ||
      popular.has(extractBaseDomain(host)) ||
      /\.(gov|edu|mil)(\.[a-z]{2})?$|\.(ac|gouv|gob|go)\.[a-z]{2}$/.test(host);
    // Otherwise block the whole host when the feed lists its home page, or when
    // it is throwaway: a raw IP or a user site on a free hosting platform.
    // Any other site (google.it, kakaku.com… abused for one redirect link) is
    // only blocked for the listed links.
    if (!service) {
      const root = list.some(({ u }) => urlKey(u).path === '' && !u.search);
      const platform = extractBaseDomain(host).split('.').slice(-2).join('.');
      const throwaway = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[') ||
        (FREE_HOSTING.has(platform) && host !== platform);
      if (root || throwaway) { hosts.set(host, list[0].feed); continue; }
    }
    // A path listed once is identified by itself (qrco.de/beDprM?junk); the
    // query only counts on redirect endpoints or paths listed several times.
    const pathCount = new Map();
    for (const { u } of list) { const k = urlKey(u).path; pathCount.set(k, (pathCount.get(k) || 0) + 1); }
    const out = [];
    for (const { u, feed } of list) {
      const { path } = urlKey(u);
      const byQuery = QUERY_IDENTIFIED_PATHS.has(path.toLowerCase()) || pathCount.get(path) > 1;
      const params = byQuery ? [...u.searchParams].filter(([k]) => !TRACKING_PARAMS.test(k)) : [];
      if (byQuery && params.length === 0) continue;      // the bare service home page
      out.push({ path, params, feed });
    }
    if (out.length) prefixes.set(host, out);
  }
  return { hosts, prefixes };
}

// Returns { feed, byUrl } or null
export function matchFeed(index, urlStr) {
  let u;
  try { u = new URL(urlStr); } catch { return null; }
  const { host, path } = urlKey(u);
  const entries = index.prefixes.get(host);
  if (entries) {
    const hit = entries.find(e =>
      (path === e.path || path.startsWith(e.path + '/')) &&
      e.params.every(([k, v]) => u.searchParams.getAll(k).includes(v)));
    if (hit) return { feed: hit.feed, byUrl: true };
  }
  // Exact host, or any parent domain listed in the feed
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const name = index.hosts.get(parts.slice(i).join('.'));
    if (name) return { feed: name, byUrl: false };
  }
  return null;
}

// PhishTank "online-valid.csv": phish_id,url,phish_detail_url,… → [url]
export function parsePhishTankCsv(text) {
  const urls = [];
  for (const line of String(text).split('\n')) {
    if (!line || line.startsWith('phish_id,')) continue;
    let i = line.indexOf(',');
    if (i < 0) continue;
    i++;
    let url = '';
    if (line[i] === '"') {                       // quoted field, "" = literal quote
      for (i++; i < line.length; i++) {
        if (line[i] === '"') { if (line[i + 1] === '"') { url += '"'; i++; } else break; }
        else url += line[i];
      }
    } else {
      const end = line.indexOf(',', i);
      url = line.slice(i, end < 0 ? undefined : end);
    }
    if (url) urls.push(url.trim());
  }
  return urls;
}
