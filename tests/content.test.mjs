// PhishGuard — content script tests (form inspection) in a simulated page.
// Needs jsdom:  cd tests && npm install   (skipped automatically if missing)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let JSDOM = null;
try { ({ JSDOM } = await import('jsdom')); } catch {}
const skip = JSDOM ? false : 'jsdom not installed (cd tests && npm install)';

const SOURCES = {
  mv3: readFileSync(new URL('../content/content.js', import.meta.url), 'utf8'),
  mv2: readFileSync(new URL('../content/content-mv2.js', import.meta.url), 'utf8'),
};

async function runPage(html, { url = 'https://shop.example/login', source = 'mv3', settings = {}, head = '' } = {}) {
  const dom = new JSDOM(`<!DOCTYPE html><html><head>${head}</head><body>${html}</body></html>`,
    { url, runScripts: 'outside-only', pretendToBeVisual: true });
  const sent = [];
  dom.window.chrome = {
    runtime: { sendMessage: (msg, cb) => { sent.push(msg); cb && cb({}); }, onMessage: { addListener() {} }, lastError: null },
    storage: { local: { get: (keys, cb) => { const r = { ...settings }; if (cb) cb(r); return Promise.resolve(r); } } },
  };
  dom.window.eval(SOURCES[source]);
  await new Promise(r => setTimeout(r, 50));
  return { dom, sent, findings: () => sent.filter(m => m.type === 'FORM_FINDING').map(m => m.finding.type) };
}

const LOGIN = (attrs = '', extra = '') => `
  <form ${attrs} method="POST">
    ${extra}
    <input type="email" name="email" autocomplete="email">
    <input type="password" name="password" autocomplete="current-password">
    <button>Sign in</button>
  </form>`;

for (const source of ['mv3', 'mv2']) {
  test(`[${source}] clean same-site login form → no findings`, { skip }, async () => {
    const { findings } = await runPage(LOGIN('action="/login"'), { source });
    assert.deepEqual(findings(), []);
  });

  test(`[${source}] real-world login patterns → no findings`, { skip }, async () => {
    const { findings } = await runPage(`
      ${LOGIN('action="https://auth.shop.example/session"',
        '<input type="hidden" name="authenticity_token" value="x"><input type="hidden" name="csrfmiddlewaretoken" value="y">')}
      <form action="/signup"><input type="email" name="email"><input type="password" name="new_password" autocomplete="new-password"></form>
      <form action="https://www.google.com/search"><input type="text" name="q" placeholder="Search"></form>
      <form action="https://newsletter.mailer.example/subscribe"><input type="email" name="email"></form>`, { source });
    assert.deepEqual(findings(), []);
  });

  test(`[${source}] external credential form → flagged and outlined`, { skip }, async () => {
    const { dom, findings } = await runPage(LOGIN('action="https://evil-data-harvester.xyz/steal"'), { source });
    assert.deepEqual(findings(), ['form_external_action']);
    assert.match(dom.window.document.querySelector('form').style.outline, /solid/);
  });

  test(`[${source}] test-page forms are still detected`, { skip }, async () => {
    const { findings } = await runPage(`
      ${LOGIN('action="http://insecure-login-target.com/auth"')}
      <form action="/login"><input type="email" name="email" autocomplete="off"><input type="password" name="password" autocomplete="off"></form>
      <form action="/submit">
        <input type="hidden" name="password" value="harvested"><input type="hidden" name="account" value="v">
        <input type="hidden" name="credential_token" value="abc"><input type="text" name="name">
        <input type="password" name="visible_pw">
      </form>`, { source });
    assert.deepEqual(findings().sort(),
      ['autocomplete_disabled', 'form_external_action', 'mixed_content_form', 'suspicious_hidden_fields']);
  });

  test(`[${source}] DOM changes don't re-report findings (no feedback loop)`, { skip }, async () => {
    const { dom, findings } = await runPage(LOGIN('action="https://evil.example.net/x"'), { source });
    for (let i = 0; i < 5; i++) {
      dom.window.document.body.appendChild(dom.window.document.createElement('div'));
      await new Promise(r => setTimeout(r, 120));
    }
    await new Promise(r => setTimeout(r, 600));
    assert.deepEqual(findings(), ['form_external_action']);
    assert.equal(dom.window.document.querySelectorAll('[data-phishguard]').length, 1);
  });

  test(`[${source}] local dev server over http is not "insecure"`, { skip }, async () => {
    const { findings } = await runPage(LOGIN('action="/login"'), { url: 'http://localhost:3000/login', source });
    assert.deepEqual(findings(), []);
  });

  test(`[${source}] plain-http public login page is flagged`, { skip }, async () => {
    const { findings } = await runPage(LOGIN('action="/login"'), { url: 'http://shop.example/login', source });
    assert.deepEqual(findings(), ['insecure_credential_form']);
  });

  test(`[${source}] "Form inspection" toggle off → nothing reported`, { skip }, async () => {
    const { findings } = await runPage(LOGIN('action="https://evil.example.net/x"'),
      { source, settings: { formInspectionEnabled: false } });
    assert.deepEqual(findings(), []);
  });

  test(`[${source}] page claims (title, site name, logo) are reported once a password field exists`, { skip }, async () => {
    const { sent } = await runPage(`<header><img class="brand-logo" src="/img/paypal-logo.svg" alt="PayPal"></header>
      ${LOGIN('action="/login"')}
      <button><img src="/g.svg" alt="Google logo"> Sign in with Google</button>`,
      { source, head: '<title>PayPal: Log In</title><meta property="og:site_name" content="PayPal">' });
    const claims = sent.filter(m => m.type === 'PAGE_CLAIMS');
    assert.equal(claims.length, 1);
    assert.equal(claims[0].claims.title, 'PayPal: Log In');
    assert.equal(claims[0].claims.siteName, 'PayPal');
    assert.deepEqual([...claims[0].claims.logos], ['PayPal paypal-logo.svg']);   // SSO button logo ignored
  });

  test(`[${source}] page claims are sent for card, sign-in email and recovery phrase forms`, { skip }, async () => {
    const fieldsOf = (sent) => sent.filter(m => m.type === 'PAGE_CLAIMS').flatMap(m => [...m.claims.fields]);
    const card = await runPage(`<form><input name="cardnumber" autocomplete="cc-number"><input name="cvc"><button>Pay</button></form>`,
      { source, head: '<title>Netflix – Update payment</title>' });
    assert.deepEqual(fieldsOf(card.sent), ['card']);
    const email = await runPage(`<form><input type="email" name="loginfmt" placeholder="Email, phone, or Skype"><input type="submit" value="Next"></form>`,
      { source, head: '<title>Sign in to your Microsoft account</title>' });
    assert.deepEqual(fieldsOf(email.sent), ['email_signin']);
    const seed = await runPage(`<h1>Restore your wallet</h1><p>Enter your 12-word recovery phrase</p><form><textarea name="words"></textarea><button>Import</button></form>`,
      { source, head: '<title>MetaMask</title>' });
    assert.deepEqual(fieldsOf(seed.sent), ['seed']);
    const words = await runPage(`<p>Enter your secret recovery phrase</p><form>${Array.from({ length: 12 }, (_, i) => `<input type="text" name="w${i}">`).join('')}</form>`,
      { source });
    assert.deepEqual(fieldsOf(words.sent), ['seed']);
  });

  test(`[${source}] newsletter, search and comment forms send no page claims`, { skip }, async () => {
    const { sent } = await runPage(`
      <form><input type="email" name="email" placeholder="Your email"><button>Subscribe</button></form>
      <form><input type="text" name="q" placeholder="Search"><button>Search</button></form>
      <form><textarea name="comment"></textarea><input name="author"><button>Post comment</button></form>
      <p>Never share your seed phrase with anyone.</p>`, { source, head: '<title>PayPal fees explained</title>' });
    assert.equal(sent.filter(m => m.type === 'PAGE_CLAIMS').length, 0);
  });

  test(`[${source}] no password field → no page claims sent`, { skip }, async () => {
    const { sent } = await runPage('<p>Pay with PayPal at checkout</p>', { source, head: '<title>PayPal</title>' });
    assert.equal(sent.filter(m => m.type === 'PAGE_CLAIMS').length, 0);
  });
}
