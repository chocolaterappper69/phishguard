// ─── PhishGuard · Content Script ─────────────────────────────────────────────
// Runs at document_start in every frame.
// Inspects forms, password fields, suspicious links, and injects warning banners.

(function () {
  'use strict';

  // ── State ─────────────────────────────────────────────────────────────────
  let currentAnalysis = null;
  let bannerInjected  = false;
  let bannerEnabled   = true;
  let formsEnabled    = true;

  // FIX: forms are inspected once each and each finding type is reported once
  // per page. Before, the MutationObserver re-ran inspectForms() on every DOM
  // change (including the red label this script inserts itself), re-sending the
  // same findings in a loop until the score hit 100.
  const inspectedForms = new WeakSet();
  const reportedTypes  = new Set();

  // ── Utilities ─────────────────────────────────────────────────────────────
  function pageContainsKeyword(keywords) {
    const text = (document.title + ' ' + document.body?.innerText || '').toLowerCase();
    return keywords.some(kw => text.includes(kw));
  }

  function getFormAction(form) {
    const action = form.getAttribute('action') || '';
    if (!action || action.startsWith('#') || action.startsWith('javascript:')) return null;
    try {
      return new URL(action, window.location.href).href;
    } catch { return null; }
  }

  function hasPasswordField(form) {
    return !!form.querySelector('input[type="password"]');
  }

  // FIX: used the broad keyword list ("update", "confirm", "secure", "tax"…),
  // so search boxes, comment boxes and checkout forms counted as login forms.
  const USERNAME_FIELD_RE = /(^|[^a-z])(user(name)?|login|signin|log-in|sign-in|account|acct|card.?num(ber)?|ssn)([^a-z]|$)/i;
  function hasEmailOrUsernameField(form) {
    const inputs = form.querySelectorAll('input');
    return Array.from(inputs).some(i => {
      const ac = (i.getAttribute('autocomplete') || '').toLowerCase();
      if (/\b(username|current-password|cc-number)\b/.test(ac)) return true;
      return ['email', 'text', 'tel'].includes(i.type) &&
        USERNAME_FIELD_RE.test(i.name + ' ' + i.id + ' ' + (i.placeholder || ''));
    });
  }

  // Registrable domain ("login.example.co.uk" → "example.co.uk"), so a form on
  // www.site.com posting to auth.site.com is not "external".
  const MULTI_PART_SUFFIXES = /\.(co|com|org|net|gov|ac|edu|ne|or|go|gc)\.[a-z]{2}$/;
  function baseDomainOf(hostname) {
    const parts = hostname.toLowerCase().replace(/^www\./, '').split('.');
    const n = MULTI_PART_SUFFIXES.test('.' + parts.slice(-2).join('.')) ? 3 : 2;
    return parts.length >= n ? parts.slice(-n).join('.') : hostname;
  }

  function isLocalHost(hostname) {
    return hostname === 'localhost' || hostname.endsWith('.localhost') ||
      /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(hostname) || hostname === '[::1]';
  }

  // Hidden fields that would only exist to smuggle secrets. CSRF/session tokens
  // (authenticity_token, csrfmiddlewaretoken, __RequestVerificationToken…) are
  // normal on almost every legitimate form and are not counted.
  const HIDDEN_SECRET_RE = /(pass(word|wd)?|pwd|credential|ssn|cvv|cvc|card.?num|pin)([^a-z]|$)/i;
  const HIDDEN_TOKEN_RE  = /csrf|xsrf|authenticity|verification|nonce|^state$|^_?token$/i;

  function report(finding) {
    if (reportedTypes.has(finding.type)) return;
    reportedTypes.add(finding.type);
    chrome.runtime.sendMessage({
      type: 'FORM_FINDING',
      hostname: window.location.hostname,
      finding,
    });
  }

  // ── Form Inspector ────────────────────────────────────────────────────────
  function inspectForms() {
    if (!formsEnabled) return;
    reportPageClaims();
    const forms = document.querySelectorAll('form');
    forms.forEach(form => {
      if (inspectedForms.has(form)) return;
      const action = getFormAction(form);
      const isCredentialForm = hasPasswordField(form) || hasEmailOrUsernameField(form);
      if (!isCredentialForm) return;
      inspectedForms.add(form);

      const findings = [];

      // 1. Action points to a different origin
      if (action) {
        try {
          const actionUrl = new URL(action);
          // FIX: compared full origins, so login.site.com → auth.site.com or
          // http → https on the same site was "external". Compare sites instead.
          if ((actionUrl.protocol === 'http:' || actionUrl.protocol === 'https:') &&
              baseDomainOf(actionUrl.hostname) !== baseDomainOf(window.location.hostname)) {
            findings.push({
              type: 'form_external_action',
              detail: `Credential form submits to external domain: ${actionUrl.hostname}`,
              targetHost: actionUrl.hostname,
              weight: 70,
            });
          }
        } catch {}
      }

      // 2. Form uses HTTP on an HTTPS page (mixed content)
      if (action && action.startsWith('http://') && window.location.protocol === 'https:') {
        findings.push({
          type: 'mixed_content_form',
          detail: 'Credential form submits over unencrypted HTTP on an HTTPS page',
          weight: 50,
        });
      }

      // 3. Page is served over plain HTTP with a credential form
      if (window.location.protocol === 'http:' && !isLocalHost(window.location.hostname)) {
        findings.push({
          type: 'insecure_credential_form',
          detail: 'Credential form found on an unencrypted HTTP page',
          weight: 40,
        });
      }

      // 4. Hidden fields with suspicious names (data harvesting)
      const hiddenInputs = form.querySelectorAll('input[type="hidden"]');
      const suspiciousHidden = Array.from(hiddenInputs).filter(i => {
        const names = [i.name, i.id].filter(Boolean);
        return names.some(n => HIDDEN_SECRET_RE.test(n)) && !names.some(n => HIDDEN_TOKEN_RE.test(n));
      });
      if (suspiciousHidden.length > 0) {
        findings.push({
          type: 'suspicious_hidden_fields',
          detail: `Form contains ${suspiciousHidden.length} hidden field(s) with credential-related names`,
          weight: 25,
        });
      }

      // 5. Form autocomplete disabled on all password fields (common in cloned pages)
      // FIX: "new-password" is the correct value for sign-up / change-password
      // forms and is no longer treated as suspicious.
      const pwFields = form.querySelectorAll('input[type="password"]');
      const allAutocompleteOff = Array.from(pwFields).every(
        f => (f.getAttribute('autocomplete') || '').toLowerCase() === 'off'
      );
      if (pwFields.length > 0 && allAutocompleteOff) {
        findings.push({
          type: 'autocomplete_disabled',
          detail: 'Password field has autocomplete disabled — may be a cloned login page',
          weight: 15,
        });
      }

      // Report to background (once per finding type per page)
      findings.forEach(report);

      // Visually flag dangerous forms
      if (findings.some(f => f.weight >= 50)) {
        highlightDangerousForm(form, findings[0].detail);
      }
    });
  }

  // ── Page claims (brand impersonation check) ───────────────────────────────
  // Sends what the page says it is (title, site name, logo) and which sensitive
  // fields it asks for to the background; the background compares the claimed
  // brand with the domain. Phishing pages often skip the password: they ask for
  // an email first ("Next"), a card number, or a crypto wallet recovery phrase.
  const CARD_FIELD_RE = /(^|[^a-z])(card.?(num(ber)?|no)|cc.?(num(ber)?|no)|cvv2?|cvc|csc|security.?code)([^a-z]|$)/i;
  const SEED_TEXT_RE = /\b(seed|recovery|secret|mnemonic|backup|wallet)\s+(phrase|words)\b|\b(12|24)[- ]word\b|\bprivate key\b/i;
  const SIGNIN_BUTTON_RE = /^\s*(next|continue|sign ?in|log ?in|verify|submit)\b/i;

  function fieldHint(el) {
    const label = el.id ? document.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.textContent : '';
    return [el.name, el.id, el.getAttribute('placeholder'), el.getAttribute('aria-label'),
            el.closest('label')?.textContent, label].filter(Boolean).join(' ');
  }

  function sensitiveFields() {
    const kinds = new Set();
    if (document.querySelector('input[type="password"]')) kinds.add('password');

    const inputs = Array.from(document.querySelectorAll('input, textarea'))
      .filter(el => !['hidden', 'submit', 'button', 'checkbox', 'radio', 'image'].includes(el.type));
    if (inputs.some(el => /\bcc-(number|csc)\b/.test(el.getAttribute('autocomplete') || '') ||
                          CARD_FIELD_RE.test(fieldHint(el)))) kinds.add('card');

    // Recovery phrase: a field named for it, a text box next to text asking for
    // one (not a comment box under an article about wallets), or 12+ word boxes
    const textOf = (el) => (el?.innerText || el?.textContent || '').slice(0, 20000);
    const textFields = inputs.filter(el => el.tagName === 'TEXTAREA' || ['text', ''].includes(el.type));
    const seedBox = textFields.some(el => {
      const hint = fieldHint(el);
      if (SEED_TEXT_RE.test(hint)) return true;
      if (el.tagName !== 'TEXTAREA' || /comment|message|reply|review|feedback|note|bio|description|post/i.test(hint)) return false;
      return SEED_TEXT_RE.test(textOf(el.form?.parentElement || el.parentElement).slice(0, 3000));
    });
    if (seedBox || (textFields.length >= 12 && SEED_TEXT_RE.test(textOf(document.body)))) kinds.add('seed');

    // First step of a sign-in: one email/username box and a "Next"/"Sign in" button
    for (const form of document.querySelectorAll('form')) {
      const boxes = Array.from(form.querySelectorAll('input'))
        .filter(i => ['email', 'text', 'tel', ''].includes(i.type));
      const idBox = boxes.some(i => i.type === 'email' ||
        /\b(username|email)\b/.test(i.getAttribute('autocomplete') || '') ||
        /(^|[^a-z])(e-?mail|user(name)?|login|account)([^a-z]|$)/i.test(fieldHint(i)));
      const buttons = Array.from(form.querySelectorAll('button, input[type="submit"]'))
        .map(b => b.textContent || b.value || '');
      if (idBox && boxes.length <= 2 && buttons.some(t => SIGNIN_BUTTON_RE.test(t))) { kinds.add('email_signin'); break; }
    }
    return kinds;
  }

  const sentKinds = new Set();
  function reportPageClaims() {
    if (window !== window.top) return;
    const kinds = sensitiveFields();
    if (![...kinds].some(k => !sentKinds.has(k))) return;      // nothing new since last time
    kinds.forEach(k => sentKinds.add(k));

    const meta = (sel) => document.querySelector(sel)?.getAttribute('content') || '';
    const logos = Array.from(document.querySelectorAll('img, svg'))
      .filter(el => {
        const hint = [el.getAttribute('alt'), el.getAttribute('src'), el.getAttribute('class'),
                      el.id, el.getAttribute('aria-label')].join(' ').toLowerCase();
        if (!hint.includes('logo')) return false;
        // "Sign in with Google / Continue with Apple" buttons are not a claim
        const holder = el.closest('button, a, [role="button"]');
        return !(holder && /\b(with|continue|sign in|log in)\b/i.test(holder.textContent || holder.getAttribute('aria-label') || ''));
      })
      .slice(0, 5)
      .map(el => [el.getAttribute('alt'), el.getAttribute('aria-label'),
                  (el.getAttribute('src') || '').split(/[?#]/)[0].split('/').pop()]
        .filter(Boolean).join(' '));

    chrome.runtime.sendMessage({
      type: 'PAGE_CLAIMS',
      claims: {
        hasPassword: kinds.has('password'),
        fields: [...kinds],
        title: document.title || '',
        siteName: meta('meta[property="og:site_name"]') || meta('meta[name="application-name"]'),
        logos,
      },
    });
  }

  // ── Visual form highlight ─────────────────────────────────────────────────
  function highlightDangerousForm(form, reason) {
    form.style.outline = '3px solid #ef4444';
    form.style.outlineOffset = '4px';
    form.style.borderRadius = '4px';

    const label = document.createElement('div');
    label.setAttribute('data-phishguard', 'true');
    label.style.cssText = `
      background: #ef4444; color: #fff; font: 600 13px/1.4 -apple-system,sans-serif;
      padding: 8px 12px; border-radius: 6px 6px 0 0; margin-bottom: -1px;
      display: flex; align-items: center; gap: 8px; z-index: 2147483646;
    `;
    label.innerHTML = `<span style="font-size:16px">🚨</span><span>PhishGuard: ${escapeHtml(reason)}</span>`;
    form.parentNode.insertBefore(label, form);
  }

  // ── Warning Banner ────────────────────────────────────────────────────────
  function injectWarningBanner(analysis) {
    if (!bannerEnabled || window !== window.top) return;
    if (bannerInjected || !analysis || analysis.riskLevel === 'safe' || analysis.riskLevel === 'low') return;
    if (document.body == null) { document.addEventListener('DOMContentLoaded', () => injectWarningBanner(analysis)); return; }

    bannerInjected = true;

    const isDanger  = analysis.riskLevel === 'danger';
    const bgColor   = isDanger ? '#ef4444' : '#f97316';
    const topFinding = analysis.findings?.[0];

    const banner = document.createElement('div');
    banner.id = 'phishguard-banner';
    banner.setAttribute('data-phishguard', 'true');
    banner.style.cssText = `
      position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
      background: ${bgColor}; color: #fff;
      font: 600 14px/1.5 -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      padding: 12px 20px; display: flex; align-items: center; gap: 12px;
      box-shadow: 0 4px 24px rgba(0,0,0,.35); animation: phishguard-slide-in .25s ease;
    `;

    const style = document.createElement('style');
    style.textContent = `
      @keyframes phishguard-slide-in {
        from { transform: translateY(-100%); opacity: 0; }
        to   { transform: translateY(0);     opacity: 1; }
      }
    `;
    document.head.appendChild(style);

    const icon = isDanger ? '🚨' : '⚠️';
    const headline = isDanger
      ? `Danger: Likely phishing site!`
      : `Warning: Suspicious site`;

    const detail = topFinding
      ? topFinding.detail
      : `Risk score ${analysis.riskScore}/100`;

    banner.innerHTML = `
      <span style="font-size:20px;flex-shrink:0">${icon}</span>
      <div style="flex:1;min-width:0">
        <div style="font-size:15px;font-weight:700">${escapeHtml(headline)}</div>
        <div style="opacity:.9;font-size:13px;font-weight:400;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escapeHtml(detail)}</div>
      </div>
      <div style="font-size:11px;opacity:.75;flex-shrink:0;white-space:nowrap">Score: ${analysis.riskScore}/100</div>
      <button id="phishguard-dismiss-btn" style="
        background:none;border:none;color:rgba(255,255,255,.8);
        font-size:20px;cursor:pointer;line-height:1;padding:0 4px;flex-shrink:0;margin-left:4px
      " aria-label="Dismiss">×</button>
    `;

    document.body.prepend(banner);
    document.body.style.paddingTop = `${banner.offsetHeight + 8}px`;

    banner.querySelector('#phishguard-dismiss-btn').addEventListener('click', () => {
      banner.remove();
      document.body.style.paddingTop = '';
    });
  }

  function removeBanner() {
    const b = document.getElementById('phishguard-banner');
    if (b) { b.remove(); document.body.style.paddingTop = ''; }
    bannerInjected = false;
  }

  // ── Page structure heuristics ─────────────────────────────────────────────
  function runPageHeuristics() {
    // Check for fake browser security UI overlays
    // FIX: any large absolute/fixed container (most app shells, cookie walls,
    // modals) whose text contained the word "warning" anywhere was flagged.
    // Now it must be a fixed, viewport-covering overlay that reads like a
    // tech-support scam, and PhishGuard's own banner is excluded.
    if (window !== window.top) return;
    const SCAM_TEXT_RE = /(virus|malware|trojan|spyware|infected|hacked|pornographic|your (computer|pc|device) (has been|is) (locked|blocked|compromised)|call (microsoft|apple|windows|technical|tech) support|toll.?free)/i;
    const fullscreenDivs = Array.from(document.querySelectorAll('div,section'))
      .filter(el => {
        if (el.closest('[data-phishguard]')) return false;
        const st = window.getComputedStyle(el);
        if (st.position !== 'fixed' || st.display === 'none' || st.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        if (r.width < window.innerWidth * 0.8 || r.height < window.innerHeight * 0.8) return false;
        const text = (el.innerText || '').toLowerCase();
        return /warning|alert/.test(text) && SCAM_TEXT_RE.test(text);
      });

    if (fullscreenDivs.length > 0) {
      report({
        type: 'fake_security_overlay',
        detail: 'Page displays a fullscreen "security warning" overlay — common in tech-support scams',
        weight: 55,
      });
    }

    // Check for rapid auto-focus (stealing focus for phishing)
    let focusCount = 0;
    const focusObserver = () => { focusCount++; };
    window.addEventListener('blur', focusObserver);
    setTimeout(() => {
      window.removeEventListener('blur', focusObserver);
      if (focusCount > 5) {
        report({
          type: 'focus_hijack',
          detail: 'Page is aggressively stealing window focus',
          weight: 30,
        });
      }
    }, 3000);
  }

  // ── Escape HTML ───────────────────────────────────────────────────────────
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // ── Message listener from background ─────────────────────────────────────
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'ANALYSIS_RESULT') {
      currentAnalysis = msg.analysis;
      if (currentAnalysis?.riskLevel === 'safe' || currentAnalysis?.riskLevel === 'low') {
        removeBanner();
      } else {
        injectWarningBanner(currentAnalysis);
      }
    }
  });

  // ── Init ──────────────────────────────────────────────────────────────────
  // Read the popup's "Warning banner" / "Form inspection" toggles (they were
  // saved but never read before), then start. Falls back to defaults on error.
  function loadSettings(done) {
    let started = false;
    const start = () => { if (!started) { started = true; done(); } };
    try {
      chrome.storage.local.get(['bannerEnabled', 'formInspectionEnabled'], (s) => {
        if (!chrome.runtime.lastError && s) {
          bannerEnabled = s.bannerEnabled !== false;
          formsEnabled  = s.formInspectionEnabled !== false;
        }
        start();
      });
    } catch { start(); }
  }

  function init() {
    // 1. Ask background for cached result for this tab.
    //    Send tabId: null so the service worker resolves it from sender.tab.id —
    //    content scripts cannot read their own tab ID directly.
    chrome.runtime.sendMessage({ type: 'GET_ANALYSIS', tabId: null }, (resp) => {
      if (chrome.runtime.lastError) return; // tab not ready yet — background will push when ready
      if (resp?.analysis) {
        currentAnalysis = resp.analysis;
        injectWarningBanner(currentAnalysis);
      }
    });

    // 2. Inspect forms once DOM is ready
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => {
        inspectForms();
        runPageHeuristics();
      });
    } else {
      inspectForms();
      runPageHeuristics();
    }

    // 3. Watch for dynamically injected forms (SPAs)
    let pending = null;
    const observer = new MutationObserver(() => {
      if (pending) return;
      pending = setTimeout(() => { pending = null; inspectForms(); }, 500);
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  // Only run in top frame or iframes that look like login frames
  if (window === window.top || document.location.href.match(/login|signin|auth|account/i)) {
    loadSettings(init);
  }
})();
