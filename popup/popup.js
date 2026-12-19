// ─── PhishGuard · Popup Script ───────────────────────────────────────────────

const ICONS = {
  safe:    '✅',
  low:     '⚡',
  warning: '⚠️',
  danger:  '🚨',
  unknown: '🔍',
};

const LABELS = {
  safe:    'Safe',
  low:     'Low Risk',
  warning: 'Suspicious',
  danger:  'Likely Phishing',
  unknown: 'Unknown',
};

const FINDING_ICONS = {
  lookalike_domain:       '🔤',
  suspicious_tld:         '🌐',
  ip_address:             '🔢',
  deep_subdomain:         '🕸️',
  brand_in_subdomain:     '🏷️',
  homoglyph:              '👁️',
  punycode:               '🔡',
  long_domain:            '📏',
  credential_keywords:    '🔑',
  redirect_chain:         '↩️',
  redirect_from_trusted:  '⚡',
  form_external_action:   '📤',
  mixed_content_form:     '🔓',
  insecure_credential_form:'🔓',
  suspicious_hidden_fields:'👻',
  autocomplete_disabled:  '⌨️',
  cross_domain_post:      '📡',
  known_phishing:         '⛔',
  brand_on_free_hosting:  '🏷️',
  brand_impersonation:    '🎭',
  brand_impersonation_form:'🎭',
  seed_phrase_request:    '🌱',
  fake_security_overlay:  '🖥️',
  focus_hijack:           '👆',
};

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function timeAgo(ts) {
  const s = Math.floor((Date.now() - ts) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s/60)}m ago`;
  if (s < 86400) return `${Math.floor(s/3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

// ── Render analysis ───────────────────────────────────────────────────────────
function renderAnalysis(analysis, hostname) {
  const level = analysis?.riskLevel || 'unknown';
  const score = analysis?.riskScore ?? null;

  // Host label
  document.getElementById('currentHost').textContent = hostname || '—';

  // Risk card
  const card = document.getElementById('riskCard');
  card.style.display = 'flex';
  card.className = `risk-card ${level}`;
  document.getElementById('riskIcon').textContent = ICONS[level] || ICONS.unknown;
  const labelEl = document.getElementById('riskLabel');
  labelEl.textContent = LABELS[level] || 'Unknown';
  labelEl.className = `risk-label ${level}`;
  document.getElementById('riskScore').textContent =
    score != null ? `Risk score: ${score}/100` : 'Not analysed';

  // Score bar
  const barWrap = document.getElementById('scoreBarWrap');
  barWrap.style.display = 'block';
  const bar = document.getElementById('scoreBar');
  const barColors = { safe:'#22c55e', low:'#f59e0b', warning:'#f97316', danger:'#ef4444', unknown:'#64748b' };
  bar.style.width = `${score || 0}%`;
  bar.style.background = barColors[level] || barColors.unknown;

  // Findings
  const container = document.getElementById('findingsList');
  const findings = analysis?.findings || [];

  if (findings.length === 0) {
    container.innerHTML = level === 'safe'
      ? `<div class="no-findings" style="padding:16px 0;text-align:center;color:#22c55e">✅ No threats detected</div>`
      : `<div class="no-findings">No specific findings recorded</div>`;
  } else {
    const sectionHdr = `<div class="section-title">Detections (${findings.length})</div>`;
    container.innerHTML = sectionHdr + findings.map(f => `
      <div class="finding-item">
        <div class="finding-icon">${FINDING_ICONS[f.type] || '⚠️'}</div>
        <div>
          <div class="finding-type">${escapeHtml(f.type.replace(/_/g,' '))}</div>
          <div class="finding-detail">${escapeHtml(f.detail)}</div>
        </div>
      </div>
    `).join('');
  }

  // "Trust this site" — only offered when the site is flagged
  const trustRow = document.getElementById('trustRow');
  trustRow.style.display = (level === 'warning' || level === 'danger') && currentTabUrl ? 'block' : 'none';

  // Redirect chain
  const redirectSection = document.getElementById('redirectSection');
  const chain = analysis?.redirectChain;
  if (chain && chain.length > 1) {
    redirectSection.style.display = 'block';
    document.getElementById('redirectChain').innerHTML = chain.map((url, i) => {
      let host;
      try { host = new URL(url).hostname; } catch { host = url; }
      return `<div class="step">
        <span style="color:#64748b;font-size:11px;width:18px">${i+1}</span>
        ${i > 0 ? '<span class="arrow">→</span>' : ''}
        <span style="color:${i===chain.length-1?'#ef4444':'#94a3b8'}">${escapeHtml(host)}</span>
      </div>`;
    }).join('');
  } else {
    redirectSection.style.display = 'none';
  }
}

// ── Render history ────────────────────────────────────────────────────────────
function renderHistory(findings) {
  const container = document.getElementById('historyList');
  if (!findings || findings.length === 0) {
    container.innerHTML = `<div class="empty"><div class="icon">📋</div>No threats logged yet</div>`;
    return;
  }
  container.innerHTML = findings.map(f => {
    let host;
    try { host = new URL(f.url).hostname; } catch { host = f.url; }
    return `
      <div class="history-item">
        <span class="history-url" title="${escapeHtml(f.url)}">${escapeHtml(host)}</span>
        <div class="history-meta">
          <span class="pill ${f.riskLevel}">${LABELS[f.riskLevel] || f.riskLevel}</span>
          <span>${timeAgo(f.ts)}</span>
          <span>Score: ${f.riskScore}/100</span>
        </div>
      </div>
    `;
  }).join('');
}

// ── Tabs ──────────────────────────────────────────────────────────────────────
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');

    if (btn.dataset.tab === 'history') {
      chrome.runtime.sendMessage({ type: 'GET_HISTORY' }, ({ findings }) => renderHistory(findings));
    }
  });
});

// ── Settings ──────────────────────────────────────────────────────────────────
const settingKeys = {
  toggleNotifs: 'notificationsEnabled',
  toggleBanner: 'bannerEnabled',
  toggleForms:  'formInspectionEnabled',
  toggleBlocking: 'blockingEnabled',
  toggleFeed: 'feedEnabled',
  toggleExtendedFeed: 'extendedFeedEnabled',
};
const settingDefaults = { extendedFeedEnabled: false }; // everything else defaults to on

function loadSettings() {
  return new Promise((resolve) => {
    chrome.storage.local.get(Object.values(settingKeys), (stored) => {
      for (const [btnId, key] of Object.entries(settingKeys)) {
        const val = stored?.[key] ?? settingDefaults[key] ?? true;
        document.getElementById(btnId).classList.toggle('on', val);
      }
      resolve();
    });
  });
}

function renderFeedStatus() {
  chrome.runtime.sendMessage({ type: 'GET_FEED_STATUS' }, (resp) => {
    const el = document.getElementById('feedStatus');
    if (!resp?.feeds) { el.textContent = 'Feed status unavailable'; return; }
    el.innerHTML = resp.feeds.filter(f => f.enabled).map(f =>
      `${escapeHtml(f.name)}: ${f.count.toLocaleString()} entries` +
      (f.updated ? `, updated ${timeAgo(f.updated)}` : ', not downloaded yet') +
      (f.error ? ` <span class="err">(last check failed: ${escapeHtml(f.error)})</span>` : '')
    ).join('<br>') || 'Phishing feeds are off';
    el.innerHTML += `<br>Trusted sites you added: ${resp.allowlist.length ? escapeHtml(resp.allowlist.join(', ')) : 'none'}`;
  });
}

for (const [btnId, key] of Object.entries(settingKeys)) {
  document.getElementById(btnId).addEventListener('click', async () => {
    const btn = document.getElementById(btnId);
    const current = btn.classList.contains('on');
    const next = !current;
    btn.classList.toggle('on', next);
    chrome.storage.local.set({ [key]: next }, () => setTimeout(renderFeedStatus, 1500));
  });
}

document.getElementById('refreshFeeds').addEventListener('click', () => {
  document.getElementById('feedStatus').textContent = 'Updating feeds…';
  chrome.runtime.sendMessage({ type: 'REFRESH_FEEDS' }, () => renderFeedStatus());
});

document.getElementById('clearAllowlist').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'CLEAR_ALLOWLIST' }, () => renderFeedStatus());
});

document.getElementById('trustSite').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'ALLOW_SITE', url: currentTabUrl }, () => {
    chrome.runtime.sendMessage({ type: 'GET_ANALYSIS', tabId: currentTabId }, (resp) => {
      renderAnalysis(resp?.analysis, new URL(currentTabUrl).hostname);
    });
  });
});

document.getElementById('clearHistory').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'CLEAR_HISTORY' }, () => renderHistory([]));
});

// ── Init ──────────────────────────────────────────────────────────────────────
let currentTabUrl = '';
let currentTabId = null;

(async () => {
  await loadSettings();
  renderFeedStatus();

  const [tab] = await new Promise(r => chrome.tabs.query({ active: true, currentWindow: true }, r));
  if (!tab) return;
  currentTabId = tab.id;
  if (/^https?:/.test(tab.url || '')) currentTabUrl = tab.url;

  let hostname = '';
  try { hostname = new URL(tab.url).hostname; } catch {}
  document.getElementById('currentHost').textContent = hostname || tab.url;

  chrome.runtime.sendMessage({ type: 'GET_ANALYSIS', tabId: tab.id }, (resp) => {
    renderAnalysis(resp?.analysis, hostname);
  });
})();
