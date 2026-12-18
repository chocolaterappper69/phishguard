// ─── PhishGuard · Warning page shown before a dangerous site loads ──────────
(function () {
  'use strict';
  const isFirefox = typeof browser !== 'undefined' && !!browser.runtime;
  const target = new URLSearchParams(location.search).get('url') || '';

  let host = target;
  try { host = new URL(target).hostname; } catch {}
  document.getElementById('host').textContent = target || '(unknown address)';
  document.title = `PhishGuard — ${host} blocked`;

  // browser.runtime (Firefox) returns a Promise; chrome.runtime takes a callback
  const send = (msg) => new Promise((resolve) => {
    try {
      if (isFirefox) browser.runtime.sendMessage(msg).then(resolve, () => resolve(null));
      else chrome.runtime.sendMessage(msg, (r) => { void chrome.runtime.lastError; resolve(r); });
    } catch { resolve(null); }
  });

  send({ type: 'GET_VERDICT', url: target }).then((resp) => {
    const list = document.getElementById('reasons');
    list.textContent = '';
    const findings = resp?.analysis?.findings || [];
    if (findings.length === 0) {
      const li = document.createElement('li');
      li.textContent = 'This site matched PhishGuard\'s phishing checks.';
      list.appendChild(li);
    }
    for (const f of findings) {
      const li = document.createElement('li');
      const type = document.createElement('span');
      type.className = 'type';
      type.textContent = String(f.type || '').replace(/_/g, ' ');
      li.appendChild(type);
      li.appendChild(document.createTextNode(f.detail || ''));
      list.appendChild(li);
    }
    if (resp?.analysis) document.getElementById('score').textContent = `Risk score ${resp.analysis.riskScore}/100`;
  });

  document.getElementById('back').addEventListener('click', () => {
    if (history.length > 1) history.back();
    else location.replace('about:blank');
  });

  document.getElementById('proceed').addEventListener('click', async () => {
    if (!/^https?:\/\//i.test(target)) return;
    await send({ type: 'ALLOW_SITE', url: target });
    location.replace(target);
  });
})();
