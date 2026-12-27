/* ==========================================================================
   Matrix Protector — local dashboard controller
   No framework, no build step, no third-party requests. Talks only to the
   local bot at the same origin and never renders untrusted text as HTML.
   ========================================================================== */

const C = 2 * Math.PI * 98; // circumference of the posture ring (r = 98)
const POLL_MS = 5000;

const SHIELD_MODULES = [
  {
    key: 'adTrackerBlocking',
    title: 'Ad & tracker blocking',
    tag: 'network rules',
    icon: 'i-shield',
    desc: 'Blocks curated advertising, analytics, social-pixel and fingerprinting domains before they load.'
  },
  {
    key: 'popupBlocker',
    title: 'Popup blocker',
    tag: 'MAIN world',
    icon: 'i-external',
    desc: 'Stops window.open and programmatic target=_blank clicks that are not tied to a real click or key press.'
  },
  {
    key: 'fingerprintCloak',
    title: 'Fingerprint cloak',
    tag: 'MAIN world',
    icon: 'i-fingerprint',
    desc: 'Adds subtle canvas readback noise and blends WebGL vendor/renderer, hardwareConcurrency and deviceMemory. May break canvas-heavy sites.'
  },
  {
    key: 'clipboardGuard',
    title: 'Clipboard peek guard',
    tag: 'MAIN world',
    icon: 'i-copy',
    desc: 'Refuses page clipboard reads and execCommand(“paste”) without a fresh user gesture. Explicit pastes still work.'
  },
  {
    key: 'suspiciousSiteWarnings',
    title: 'Suspicious-site warnings',
    tag: 'content script',
    icon: 'i-alert',
    desc: 'Classifies pages locally for brand impersonation, lures, risky endings and executable downloads, then shows a full-screen warning on high risk.'
  }
];

const VIEWS = new Set(['overview', 'bot', 'shield', 'peek', 'activity', 'settings']);
const VIEW_TITLES = {
  overview: 'Overview',
  bot: 'Matrix — local bot',
  shield: 'Web Shield',
  peek: 'AI Peek Guard',
  activity: 'Activity',
  settings: 'Settings & limits'
};
const FINDING_LINKS = {
  'browser-shield': { goto: 'shield', label: 'Open Web Shield' },
  'browser-extensions': { goto: 'peek', label: 'Open AI Peek Guard' },
  'file-scan': { goto: 'activity', label: 'View activity' }
};
const ACTIVITY_ICONS = { scan: 'i-scan', shield: 'i-shield', extension: 'i-globe', system: 'i-settings', bot: 'i-bot' };

const state = {
  session: null,
  token: null,
  status: null,
  lastStatusText: '',
  statusFetching: false,
  view: 'overview',
  scanning: false,
  settingBusy: false,
  domainBusy: false,
  botBusy: false,
  clearing: false,
  peekFilter: 'all',
  chat: [],
  chatSeeded: false
};

/* ------------------------------ utilities ------------------------------ */

const byId = (id) => document.getElementById(id);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (key === 'disabled' || key === 'hidden' || key === 'checked') node[key] = Boolean(value);
    else node.setAttribute(key, String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function icon(name, cls = 'icon') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#${name}`);
  svg.appendChild(use);
  return svg;
}

function fmtRelative(iso) {
  if (!iso) return 'never';
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return 'unknown';
  const seconds = Math.round((Date.now() - ts) / 1000);
  if (seconds < 10) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(ts).toLocaleDateString();
}

function fmtAbsolute(iso) {
  const ts = Date.parse(iso || '');
  return Number.isFinite(ts) ? new Date(ts).toLocaleString() : 'Unknown time';
}

function fmtNumber(value) {
  return Number(value || 0).toLocaleString();
}

/* ------------------------------- toast -------------------------------- */

function toast(title, detail = '', kind = 'ok') {
  const stack = byId('toastStack');
  if (!stack) return;
  const close = el('button', { type: 'button', class: 'toast-close', 'aria-label': 'Dismiss notification' }, icon('i-x', 'icon icon-xs'));
  const node = el(
    'div',
    { class: `toast${kind === 'error' ? ' is-error' : kind === 'warn' ? ' is-warn' : ''}`, role: kind === 'error' ? 'alert' : 'status' },
    el('span', { class: 'toast-dot', 'aria-hidden': 'true' }),
    el('div', { class: 'toast-copy' }, el('strong', { text: title }), detail ? el('p', { text: detail }) : null),
    close
  );
  let timer = null;
  const dismiss = () => {
    if (!node.isConnected) return;
    clearTimeout(timer);
    node.classList.add('is-leaving');
    setTimeout(() => node.remove(), 240);
  };
  close.addEventListener('click', dismiss);
  stack.appendChild(node);
  while (stack.children.length > 4) stack.firstElementChild.remove();
  timer = setTimeout(dismiss, kind === 'error' ? 7000 : 4800);
}

/* ------------------------------- session ------------------------------ */

async function loadSession() {
  const res = await fetch('/api/session', { cache: 'no-store', headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error('The local bot would not open a session.');
  const data = await res.json();
  if (!data || typeof data.token !== 'string') throw new Error('The local bot did not return a session token.');
  state.session = data;
  state.token = data.token;
  return data;
}

async function api(path, { method = 'GET', body = null, responseType = 'json', retry = true } = {}) {
  const headers = { 'X-Matrix-Token': state.token || '' };
  const init = { method, headers, cache: 'no-store' };
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  if (res.status === 401 && retry) {
    await loadSession();
    return api(path, { method, body, responseType, retry: false });
  }
  if (!res.ok) {
    let message = `Request failed (${res.status}).`;
    try {
      const data = await res.json();
      if (data?.error?.message) message = data.error.message;
    } catch {
      // Non-JSON error body.
    }
    const error = new Error(message);
    error.status = res.status;
    throw error;
  }
  if (responseType === 'blob') return res.blob();
  return res.json();
}

/* --------------------------- status + polling -------------------------- */

function applyStatus(status) {
  if (!status) return;
  state.status = status;
  state.lastStatusText = JSON.stringify(status);
  state.scanning = Boolean(status.scanning);
  renderAll();
}

async function refreshStatus({ force = false, silent = true } = {}) {
  if (state.statusFetching) return;
  state.statusFetching = true;
  try {
    const status = await api('/api/status');
    onStatusReceived(status, force);
    byId('bootError').hidden = true;
  } catch (error) {
    if (!silent) toast('Could not refresh', error.message, 'error');
    if (error.status === 401 || !state.status) {
      const box = byId('bootError');
      box.hidden = false;
      const p = box.querySelector('p');
      if (p) p.textContent = 'Make sure matrix-protector start is still running in your terminal, then reload this page. Nothing is sent anywhere else.';
    }
  } finally {
    state.statusFetching = false;
  }
}

function onStatusReceived(status, force) {
  if (!status) return;
  const text = JSON.stringify(status);
  if (!force && text === state.lastStatusText) {
    state.status = status;
    return;
  }
  state.status = status;
  state.lastStatusText = text;
  if (!state.scanning) state.scanning = Boolean(status.scanning);
  renderAll();
}

function startPolling() {
  setInterval(() => {
    if (document.hidden) return;
    refreshStatus({ force: false, silent: true });
  }, POLL_MS);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refreshStatus({ force: false, silent: true });
  });
}

/* ------------------------------ rendering ------------------------------ */

function renderAll() {
  const status = state.status;
  if (!status) return;
  renderChrome(status);
  renderOverview(status);
  renderShield(status);
  renderPeek(status);
  renderActivity(status);
  renderSettings(status);
}

function renderChrome(status) {
  const ext = status.extension || {};
  const connected = Boolean(ext.connected);
  const lastSeen = ext.lastSeen || null;
  const idle = !connected && Boolean(lastSeen);
  const version = status.app?.version || '1.0.0';

  byId('sideVersion').textContent = `v${version}`;
  byId('aboutVersion').textContent = version;

  const topChip = byId('topExtChip');
  topChip.classList.toggle('is-online', connected);
  topChip.classList.toggle('is-warn', idle);
  byId('topExtText').textContent = connected
    ? `Shield · ${ext.browser || 'Chromium'}`
    : idle ? 'Shield idle' : 'Shield offline';
  topChip.title = connected
    ? `Connected${ext.version ? ` · v${ext.version}` : ''} · last check-in ${fmtRelative(lastSeen)}`
    : idle ? `Last check-in ${fmtRelative(lastSeen)}` : 'Browser extension not connected yet';

  const dot = byId('sideShieldDot');
  dot.classList.toggle('is-online', connected);
  dot.classList.toggle('is-warn', idle);
  byId('sideShieldTitle').textContent = connected ? 'Shield connected' : idle ? 'Shield idle' : 'Not connected';
  byId('sideShieldCopy').textContent = connected
    ? `${ext.browser || 'Chromium'}${ext.version ? ` v${ext.version}` : ''} · synced ${fmtRelative(lastSeen)}`
    : idle ? `Last check-in ${fmtRelative(lastSeen)}. Reopen the browser or extension popup to reconnect.`
      : 'Load the extension to switch on web protections.';

  byId('navBlockCount').textContent = String(status.shield?.blocklist?.length || 0);
  byId('navBlockCount').title = 'Custom blocked domains';
  const peekAlert = byId('navPeekAlert');
  const audit = status.latestScan?.browserAudit;
  const hasHighExt = Boolean(audit?.extensions?.some((item) => item.risk === 'high'));
  peekAlert.hidden = !hasHighExt;

  if (!state.chatSeeded) {
    seedChat();
    state.chatSeeded = true;
  }
  syncScanUi();
}

function syncScanUi() {
  const scanning = Boolean(state.scanning || state.status?.scanning);
  const progress = byId('scanProgress');
  if (progress) progress.hidden = !scanning;
  const mainBtn = byId('scanBtn');
  if (mainBtn) {
    mainBtn.classList.toggle('is-loading', scanning);
    mainBtn.disabled = scanning;
    const label = byId('scanBtnLabel');
    if (label) label.textContent = scanning ? 'Scanning…' : 'Run quick scan';
  }
  document.querySelectorAll('[data-action="scan"]').forEach((button) => {
    if (button === mainBtn) return;
    button.disabled = scanning;
    button.classList.toggle('is-loading', scanning);
  });
}

/* ------------------------------- overview ------------------------------ */

function renderOverview(status) {
  const scan = status.latestScan;
  const settings = status.shield?.settings || {};
  const ext = status.extension || {};
  const connected = Boolean(ext.connected);

  const heroMeta = byId('heroScanMeta');
  heroMeta.textContent = scan
    ? `Last ${scan.mode} scan · ${fmtRelative(scan.finishedAt)}`
    : 'No scan yet';

  const wrap = byId('scoreWrap');
  const ring = byId('scoreProgress');
  const number = byId('scoreNumber');
  const grade = byId('scoreGrade');
  const caption = byId('scoreCaption');
  ring.style.strokeDasharray = String(C.toFixed(2));
  if (scan?.score) {
    const value = Math.max(0, Math.min(100, Number(scan.score.value) || 0));
    ring.style.strokeDashoffset = String((C * (1 - value / 100)).toFixed(2));
    number.textContent = String(value);
    grade.textContent = `${scan.score.grade} — ${scan.score.label}`;
    wrap.dataset.band = value >= 75 ? 'ok' : value >= 60 ? 'warn' : 'danger';
    caption.textContent = `${scan.mode === 'full' ? 'Full' : 'Quick'} scan finished ${fmtRelative(scan.finishedAt)} · ${scan.summary.pass} passed, ${scan.summary.warn} warned, ${scan.summary.fail} failed.`;
  } else {
    ring.style.strokeDashoffset = String(C.toFixed(2));
    number.textContent = '—';
    grade.textContent = 'Not scanned';
    wrap.dataset.band = 'none';
    caption.textContent = 'Run a quick scan to grade your device.';
  }

  /* --- stat tiles --- */
  const enabled = SHIELD_MODULES.filter((mod) => settings[mod.key] !== false).length;
  setTile('statWeb', connected
    ? {
      tag: 'Connected', tone: 'pass',
      value: `${enabled}/${SHIELD_MODULES.length} modules on`,
      sub: `Blocking ${status.shield.blocklist.length} custom + ${status.shield.builtinCount} built-in domains${ext.browser ? ` · ${ext.browser}` : ''}.`
    }
    : {
      tag: 'Setup', tone: 'warn',
      value: 'Not connected',
      sub: 'Load the browser extension to block ads, popups and trackers.'
    });

  const audit = scan?.browserAudit;
  if (audit) {
    const total = audit.extensions.length;
    const high = audit.extensions.filter((item) => item.risk === 'high').length;
    const medium = audit.extensions.filter((item) => item.risk === 'medium').length;
    setTile('statPeek', {
      tag: total ? `${total} extension${total === 1 ? '' : 's'}` : 'Audited',
      tone: high ? 'danger' : medium ? 'warn' : 'pass',
      value: high ? `${high} high-risk` : medium ? `${medium} need review` : total ? 'No flags' : 'None installed',
      sub: `${audit.aiSummary}${audit.browsersFound.length ? ` · ${audit.browsersFound.join(', ')}` : ''}.`
    });
  } else {
    setTile('statPeek', {
      tag: 'Not audited', tone: 'off',
      value: 'Not audited',
      sub: 'See which browser extensions can read every page you open.'
    });
  }

  const files = scan?.fileScan;
  if (files) {
    setTile('statMalware', {
      tag: files.highCount ? 'Review' : files.mediumCount ? 'Review' : 'Clear',
      tone: files.status === 'fail' ? 'danger' : files.status === 'warn' ? 'warn' : 'pass',
      value: files.highCount || files.mediumCount
        ? `${files.highCount} high · ${files.mediumCount} to review`
        : `${fmtNumber(files.scannedFiles)} files clean`,
      sub: `${files.summary}${files.truncated ? ' Coverage was partial (limits reached).' : ''}`
    });
  } else {
    setTile('statMalware', {
      tag: 'Not scanned', tone: 'off',
      value: 'Not scanned',
      sub: 'Triage downloads, desktop and temp files for deceptive patterns.'
    });
  }

  const cloakOn = settings.fingerprintCloak !== false;
  setTile('statFp', cloakOn
    ? {
      tag: 'Armed', tone: 'pass',
      value: 'Armed',
      sub: 'Canvas noise and blended WebGL values reduce casual tracking. Not anonymity.'
    }
    : {
      tag: 'Off', tone: 'off',
      value: 'Off',
      sub: 'Turned off in Web Shield. Sites can read raw canvas and hardware values.'
    });

  /* --- open findings --- */
  const findingsHost = byId('findingsList');
  findingsHost.replaceChildren();
  if (!scan) {
    byId('findingsMeta').textContent = 'no scan yet';
    findingsHost.appendChild(emptyState({
      icon: 'i-scan',
      title: 'Nothing to review yet',
      text: 'A quick scan checks nine areas — browser shield, firewall, disk encryption, open ports, startup items, AI Peek Guard, file triage, hosts file and kernel/firmware integrity.',
      action: { label: 'Run a quick scan', action: 'scan' }
    }));
  } else {
    const checkCards = (scan.findings || []).map((finding) => ({ ...finding }));
    const fileCards = (scan.fileScan?.findings || []).slice(0, 3).map((file) => ({
      checkId: 'file-scan',
      title: `File to review: ${file.name}`,
      detail: file.path,
      remediation: file.reasons.join(' · '),
      severity: file.severity === 'high' ? 'high' : 'medium'
    }));
    const cards = [...checkCards, ...fileCards].slice(0, 10);
    byId('findingsMeta').textContent = cards.length ? `${cards.length} open` : 'all clear';
    if (!cards.length) {
      findingsHost.appendChild(emptyState({
        icon: 'i-check',
        title: 'No open findings',
        text: `The last ${scan.mode} scan did not surface anything that needs a fix. That is not a guarantee of safety — keep your OS and browser updated.`,
        action: { label: 'Ask Matrix what to check next', goto: 'bot' }
      }));
    } else {
      for (const finding of cards) {
        findingsHost.appendChild(renderFinding(finding));
      }
    }
  }

  /* --- checklist --- */
  const checksHost = byId('checksList');
  checksHost.replaceChildren();
  if (!scan) {
    byId('checksMeta').textContent = 'awaiting scan';
    checksHost.appendChild(emptyState({
      icon: 'i-shield',
      title: 'Your checklist will appear here',
      text: 'Each check shows what was tested, what was found and whether anything needs your attention.'
    }));
  } else {
    byId('checksMeta').textContent = `${scan.summary.pass}/${scan.summary.checks} passing`;
    const stateLabel = { pass: 'Pass', warn: 'Warn', fail: 'Fail', unknown: 'Unverified' };
    const stateIcon = { pass: 'i-check', warn: 'i-alert', fail: 'i-x', unknown: 'i-clock' };
    for (const check of scan.checks) {
      const row = el(
        'div',
        { class: `check-row status-${check.status}`, title: check.detail || check.summary },
        el('span', { class: 'check-icon', 'aria-hidden': 'true' }, icon(stateIcon[check.status] || 'i-clock', 'icon icon-xs')),
        el('div', { class: 'check-copy' },
          el('strong', { text: check.name }),
          el('small', { text: `${check.summary}${check.detail ? ` — ${check.detail}` : ''}` })
        ),
        el('span', { class: 'check-state', text: stateLabel[check.status] || check.status })
      );
      checksHost.appendChild(row);
    }
  }

  /* --- Matrix note --- */
  byId('matrixOverviewNote').textContent = overviewNote(status);
}

function setTile(prefix, { tag, tone, value, sub }) {
  const tagEl = byId(`${prefix}Tag`);
  tagEl.textContent = tag;
  tagEl.dataset.tone = tone;
  byId(`${prefix}Value`).textContent = value;
  byId(`${prefix}Sub`).textContent = sub;
  const iconEl = byId(`${prefix}Tag`)?.closest('.stat-card')?.querySelector('.stat-icon');
  if (iconEl) {
    iconEl.classList.remove('tone-green', 'tone-amber', 'tone-red', 'tone-violet', 'tone-blue');
    const toneMap = { pass: 'tone-green', warn: 'tone-amber', danger: 'tone-red', info: 'tone-violet', off: 'tone-amber' };
    iconEl.classList.add(toneMap[tone] || 'tone-green');
  }
}

function overviewNote(status) {
  const scan = status.latestScan;
  const connected = Boolean(status.extension?.connected);
  if (!scan) {
    return connected
      ? 'Your Browser Shield is connected. Run a quick scan and I will check firewall, disk encryption, listening ports, startup items, browser extensions and the folders most used to bait downloads.'
      : 'I have not scanned this machine yet. Start with a quick scan — I will check your firewall, disk encryption, listening ports, startup items, browser extensions and the folders most used to bait downloads.';
  }
  const open = scan.findings.length + (scan.fileScan?.highCount || 0) + (scan.fileScan?.mediumCount || 0);
  if (!open) {
    return `The last ${scan.mode} scan came back at ${scan.score.value}/100 (${scan.score.grade}) with nothing open.${connected ? '' : ' The Browser Shield is still offline — load the extension so web protections apply.'} Re-run a scan after installing new apps or extensions.`;
  }
  const top = scan.findings[0];
  const lead = top ? `${top.title}${top.remediation ? ` ${top.remediation}` : ''}` : `${open} file${open === 1 ? '' : 's'} in your downloads, desktop or temp folders matched triage signs.`;
  return `${scan.findings.length} open check${scan.findings.length === 1 ? '' : 's'} from the last ${scan.mode} scan (score ${scan.score.value}/100). First up: ${lead}${connected ? '' : ' The Browser Shield is also offline — connect the extension in Web Shield.'}`;
}

function renderFinding(finding) {
  const high = finding.severity === 'high';
  const sevText = high ? 'High' : finding.severity === 'medium' ? 'Medium' : String(finding.severity || 'Info');
  const body = el(
    'div',
    { class: 'finding-body' },
    el('div', { class: 'finding-top' },
      el('strong', { text: finding.title || 'Finding' }),
      el('span', { class: `sev ${high ? 'sev-high' : finding.severity === 'medium' ? 'sev-medium' : 'sev-low'}`, text: sevText })
    ),
    finding.detail ? el('p', { text: finding.detail }) : null,
    finding.remediation
      ? el('p', { class: 'finding-fix' }, el('b', { text: 'FIX' }), finding.remediation)
      : null
  );
  const link = FINDING_LINKS[finding.checkId];
  if (link) {
    body.appendChild(el('button', { type: 'button', class: 'text-btn finding-link', dataset: { goto: link.goto } },
      link.label, icon('i-arrow', 'icon icon-xs')));
  }
  return el(
    'article',
    { class: `finding${high ? ' finding-high' : ''}` },
    el('span', { class: 'finding-icon', 'aria-hidden': 'true' }, icon(high ? 'i-alert' : 'i-clock', 'icon icon-xs')),
    body
  );
}

function emptyState({ icon: iconName = 'i-shield', warm = false, title, text, action = null }) {
  const node = el(
    'div',
    { class: 'empty-state' },
    el('span', { class: `empty-icon${warm ? ' is-warm' : ''}`, 'aria-hidden': 'true' }, icon(iconName)),
    el('h3', { text: title }),
    el('p', { text })
  );
  if (action) {
    const attrs = { type: 'button', class: 'btn btn-primary' };
    if (action.action) attrs.dataset.action = action.action;
    if (action.goto) attrs.dataset.goto = action.goto;
    node.appendChild(el('button', attrs, action.label));
  }
  return node;
}

/* -------------------------------- shield ------------------------------ */

function buildShieldToggles() {
  const host = byId('shieldToggles');
  if (!host) return;
  host.replaceChildren();
  for (const mod of SHIELD_MODULES) {
    const input = el('input', {
      type: 'checkbox',
      id: `toggle-${mod.key}`,
      dataset: { setting: mod.key }
    });
    input.addEventListener('change', () => onToggleSetting(mod, input));
    const row = el(
      'label',
      { class: 'shield-toggle', for: `toggle-${mod.key}` },
      el('span', { class: 'shield-toggle-icon', 'aria-hidden': 'true' }, icon(mod.icon)),
      el('span', { class: 'shield-toggle-copy' },
        el('b', {}, mod.title, el('em', { text: mod.tag })),
        el('small', { text: mod.desc })
      ),
      input,
      el('span', { class: 'switch', 'aria-hidden': 'true' })
    );
    host.appendChild(row);
  }
}

function syncShieldControls(status) {
  const settings = status?.shield?.settings || {};
  for (const mod of SHIELD_MODULES) {
    const input = byId(`toggle-${mod.key}`);
    if (!input) continue;
    input.checked = settings[mod.key] !== false;
    input.disabled = state.settingBusy;
    const row = input.closest('.shield-toggle');
    if (row) row.classList.toggle('is-busy', state.settingBusy);
  }
}

function renderShield(status) {
  const shield = status.shield || {};
  const settings = shield.settings || {};
  const ext = status.extension || {};
  const connected = Boolean(ext.connected);
  const idle = !connected && Boolean(ext.lastSeen);

  syncShieldControls(status);

  const pill = byId('shieldSyncPill');
  pill.classList.toggle('is-warn', !connected);
  byId('shieldSyncText').textContent = connected
    ? `Connected · ${ext.browser || 'Chromium'}${ext.version ? ` v${ext.version}` : ''}`
    : idle ? 'Extension idle — open its popup to reconnect' : 'Extension not connected';

  renderDomainList(byId('userBlockList'), shield.blocklist || [], 'block');
  renderDomainList(byId('allowList'), shield.allowlist || [], 'allow');
  byId('userBlockCount').textContent = String((shield.blocklist || []).length);
  byId('allowCount').textContent = String((shield.allowlist || []).length);
  byId('listsMeta').textContent = `${(shield.blocklist || []).length + (shield.allowlist || []).length} custom`;

  byId('builtinCountPill').textContent = `${shield.builtinCount || 0} domains`;
  renderCategoryBars(shield.builtinByCategory || {});

  /* setup card */
  const card = byId('extensionSetup');
  card.classList.toggle('is-connected', connected);
  const mockStatus = byId('browserMockStatus');
  mockStatus.classList.toggle('is-online', connected);
  mockStatus.textContent = connected
    ? `Connected · ${ext.browser || 'Chromium'}${ext.version ? ` v${ext.version}` : ''}`
    : idle ? 'Idle — reconnect from the extension popup' : 'Waiting to connect…';
  byId('extSetupTitle').textContent = connected ? 'Shield connected' : idle ? 'Reconnect your Browser Shield' : 'Connect your browser';
  byId('extSetupLead').textContent = connected
    ? 'Your browser is talking to this local bot. Settings and rule lists sync within about a minute — or immediately from the extension popup.'
    : 'The extension is the part that lives in Chrome, Edge, Brave or another Chromium browser. It works even when this dashboard is closed.';
  byId('extensionPath').textContent = status.extensionPath || 'extension';
  byId('extensionPath').title = status.extensionPath || 'extension';

  const downloadBtn = byId('downloadExtBtn');
  const available = Boolean(status.extensionPackageAvailable);
  downloadBtn.disabled = !available;
  downloadBtn.title = available
    ? `Download ${status.extensionPackageName || 'the extension zip'}`
    : 'Package not built yet — run npm run package:extension';
}

function renderDomainList(host, domains, kind) {
  host.replaceChildren();
  if (!domains.length) {
    host.appendChild(el('div', {
      class: 'empty-mini',
      text: kind === 'block'
        ? 'No custom blocks yet. Add an ad network or distracting site above.'
        : 'Nothing allowlisted. Allow a site to override built-in tracker rules.'
    }));
    return;
  }
  for (const domain of domains) {
    const actions = el('div', { class: 'domain-actions' });
    if (kind === 'block') {
      actions.append(
        el('button', { type: 'button', class: 'mini-btn is-allow', dataset: { domainAction: 'allow', domain }, text: 'Allow' }),
        el('button', { type: 'button', class: 'mini-btn is-danger', dataset: { domainAction: 'unblock', domain }, text: 'Remove' })
      );
    } else {
      actions.append(
        el('button', { type: 'button', class: 'mini-btn is-danger', dataset: { domainAction: 'unallow', domain }, text: 'Remove' })
      );
    }
    host.appendChild(el('div', { class: 'domain-row' }, el('code', { text: domain, title: domain }), actions));
  }
}

function renderCategoryBars(byCategory) {
  const host = byId('categoryBars');
  host.replaceChildren();
  const entries = Object.entries(byCategory).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    host.appendChild(el('div', { class: 'empty-mini', text: 'No built-in categories available.' }));
    return;
  }
  const max = Math.max(...entries.map(([, count]) => count), 1);
  for (const [category, count] of entries) {
    const width = Math.max(6, Math.round((count / max) * 100));
    host.appendChild(el(
      'div',
      { class: 'category-row' },
      el('div', { class: 'category-label' }, el('span', { text: category }), el('b', { text: `${count} domain${count === 1 ? '' : 's'}` })),
      el('div', { class: 'category-track', role: 'presentation' }, el('span', { style: `width:${width}%` }))
    ));
  }
}

/* ------------------------------ peek guard ----------------------------- */

function renderPeek(status) {
  const scan = status.latestScan;
  const audit = scan?.browserAudit;
  const card = byId('peekSummaryCard');
  const filterHost = byId('peekFilter');
  filterHost.querySelectorAll('[data-filter]').forEach((button) => {
    const active = button.dataset.filter === state.peekFilter;
    button.classList.toggle('is-active', active);
    button.setAttribute('aria-pressed', active ? 'true' : 'false');
  });

  if (!audit) {
    byId('peekAiCount').textContent = '—';
    byId('peekAiUnit').textContent = 'not audited yet';
    byId('peekSummaryText').textContent = 'Run a scan to audit the browser profiles on this computer. Matrix reads installed extension manifests and their permissions — never their data.';
    card.dataset.tone = 'none';
    byId('peekBrowsers').replaceChildren(el('span', { class: 'browser-chip is-empty' }, 'Waiting for the first scan'));
    byId('peekAuditMeta').textContent = 'No audit yet. Matrix checks Chrome, Edge, Brave, Chromium, Vivaldi, Arc and Firefox profiles in their usual locations.';
    const host = byId('peekExtensions');
    host.replaceChildren(emptyState({
      icon: 'i-eye',
      title: 'No extension audit yet',
      text: 'A quick scan reviews every installed extension’s manifest for all-site access and sensitive permissions like clipboard, cookies, history, debugger and native messaging.',
      action: { label: 'Run a quick scan', action: 'scan' }
    }));
    return;
  }

  const allSites = audit.extensions.filter((item) => item.allSites);
  const high = audit.extensions.filter((item) => item.risk === 'high');
  const medium = audit.extensions.filter((item) => item.risk === 'medium');

  byId('peekAiCount').textContent = String(allSites.length);
  byId('peekAiUnit').textContent = allSites.length === 1 ? 'extension with all-site access' : 'extensions with all-site access';
  byId('peekSummaryText').textContent = `${audit.aiSummary}. ${audit.extensions.length} extension${audit.extensions.length === 1 ? '' : 's'} audited across ${audit.browsersFound.length || 0} browser profile${audit.browsersFound.length === 1 ? '' : 's'}.`;
  card.dataset.tone = high.length ? 'danger' : medium.length || audit.aiAllSitesCount ? 'warn' : 'none';

  const browsersHost = byId('peekBrowsers');
  browsersHost.replaceChildren();
  if (!audit.browsersFound.length) {
    browsersHost.appendChild(el('span', { class: 'browser-chip is-empty' }, 'No supported browser profiles found'));
  } else {
    for (const name of audit.browsersFound) {
      const count = Number(audit.byBrowser?.[name]) || 0;
      browsersHost.appendChild(el(
        'span',
        { class: 'browser-chip' },
        icon('i-globe', 'icon icon-xs'),
        el('span', { text: name }),
        el('small', { text: `${count} ext${count === 1 ? '' : 's'}` })
      ));
    }
  }
  byId('peekAuditMeta').textContent = audit.browsersFound.length
    ? `Audited ${fmtRelative(scan.finishedAt)} with a ${scan.mode} scan. Matrix reads manifests only and never disables anything for you.`
    : 'No Chrome, Edge, Brave, Chromium, Vivaldi, Arc or Firefox profile was found in the usual locations.';

  renderPeekExtensions(audit);
}

function renderPeekExtensions(audit) {
  const host = byId('peekExtensions');
  host.replaceChildren();
  const list = audit.extensions.filter((item) => {
    if (state.peekFilter === 'ai') return item.aiCapable;
    if (state.peekFilter === 'flagged') return item.risk !== 'low';
    return true;
  });

  if (!audit.extensions.length) {
    host.replaceChildren(emptyState({
      icon: 'i-check',
      title: 'No extensions found in the checked profiles',
      text: audit.browsersFound.length
        ? `Matrix looked in ${audit.browsersFound.join(', ')} and found no installed extensions. If you add one later, run another scan.`
        : 'Install a supported browser or sign in to a profile, then run a scan again.'
    }));
    return;
  }
  if (!list.length) {
    host.replaceChildren(emptyState({
      icon: 'i-check',
      title: state.peekFilter === 'ai' ? 'No AI-capable extensions spotted' : 'Nothing needs review',
      text: state.peekFilter === 'ai'
        ? 'None of the installed extension names or descriptions matched the AI helper patterns. An extension can still be an AI tool without saying so — review unfamiliar names yourself.'
        : 'No installed extension is currently rated medium or high risk by the manifest heuristics. Broad access can still exist in low-risk form; review anything you do not recognize.'
    }));
    return;
  }

  for (const ext of list) {
    const flags = Array.isArray(ext.flags) ? ext.flags : [];
    const flagHost = el('div', { class: 'ext-flags' });
    for (const flag of flags.slice(0, 6)) {
      flagHost.appendChild(el('span', { class: 'flag-chip', text: flag.label || flag.permission || 'Permission' }));
    }
    if (flags.length > 6) {
      flagHost.appendChild(el('span', { class: 'flag-chip', text: `+${flags.length - 6} more permission flags` }));
    }
    const glyph = (String(ext.name || '?').trim()[0] || '?').toUpperCase();
    const score = Math.max(0, Math.min(100, Number(ext.score) || 0));
    const title = el('div', { class: 'ext-title' },
      el('h3', { text: ext.name || 'Unnamed extension' }),
      el('span', { class: `risk-badge risk-${ext.risk || 'low'}`, text: ext.risk === 'high' ? 'High risk' : ext.risk === 'medium' ? 'Medium' : 'Low' }),
      ext.aiCapable ? el('span', { class: 'ai-badge', text: 'AI-capable' }) : null
    );
    const accessLabel = ext.hostAccess === 'all-sites' ? 'all sites' : ext.hostAccess === 'some-sites' ? 'some sites' : 'no site access';
    host.appendChild(el(
      'article',
      { class: `ext-card risk-${ext.risk || 'low'}` },
      el('div', { class: 'ext-main' },
        el('span', { class: 'ext-glyph', 'aria-hidden': 'true', text: glyph }),
        el('div', { class: 'ext-copy' },
          title,
          el('div', { class: 'ext-meta', text: `${ext.browser || 'Browser'} · ${accessLabel} · id ${String(ext.id || '').slice(0, 32)}` }),
          ext.description ? el('p', { class: 'ext-desc', text: ext.description }) : null,
          flagHost
        ),
        el('div', { class: 'ext-score' },
          el('b', { text: `${score}` }),
          el('span', { text: '/100' }),
          el('div', { class: 'ext-score-track', role: 'presentation' }, el('span', { style: `width:${score}%` })),
          el('small', { text: 'peek score' })
        )
      )
    ));
  }
}

/* ------------------------------- activity ------------------------------ */

function renderActivity(status) {
  const host = byId('activityList');
  host.replaceChildren();
  const activity = Array.isArray(status.activity) ? status.activity : [];
  if (!activity.length) {
    host.replaceChildren(emptyState({
      icon: 'i-activity',
      title: 'No activity yet',
      text: 'Scans, shield changes, blocked popups, silent clipboard reads and warned pages will appear here. Everything stays on this computer and is capped at 300 entries.',
      action: { label: 'Run a quick scan', action: 'scan' }
    }));
    return;
  }
  for (const event of activity) {
    const severity = ['success', 'warning', 'critical', 'info'].includes(event.severity) ? event.severity : 'info';
    const titleLine = el('strong', { text: event.title || 'Activity' });
    if ((event.count || 1) > 1) titleLine.appendChild(el('span', { class: 'activity-count', text: `×${event.count}` }));
    host.appendChild(el(
      'div',
      { class: `activity-row sev-${severity}` },
      el('span', { class: 'activity-icon', 'aria-hidden': 'true' }, icon(ACTIVITY_ICONS[event.type] || 'i-activity', 'icon icon-xs')),
      el('div', { class: 'activity-copy' }, titleLine, event.detail ? el('p', { text: event.detail }) : null),
      el('div', { class: 'activity-meta' },
        el('time', { datetime: event.ts || '', title: fmtAbsolute(event.ts), text: fmtRelative(event.ts) }),
        el('span', { class: 'activity-type', text: event.type || 'event' })
      )
    ));
  }
}

/* ------------------------------- settings ------------------------------ */

function renderSettings(status) {
  byId('settingsDataDir').textContent = status.dataDir || 'Unknown';
  byId('aboutVersion').textContent = status.app?.version || '1.0.0';
}

/* --------------------------------- bot --------------------------------- */

function seedChat() {
  state.chat = [
    {
      role: 'bot',
      text: 'Hi, I’m Matrix — your local security bot. I run entirely on this device: no cloud AI, no account, no telemetry.\n\nAsk me to scan your system, check a suspicious link, block a domain, or review which browser extensions can read your pages.',
      actions: [
        { label: 'Scan my system', send: 'scan my system' },
        { label: 'Review my extensions', send: 'what extensions can read my pages?' }
      ]
    }
  ];
  renderChat();
}

function renderChat() {
  const log = byId('chatLog');
  if (!log) return;
  const nearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 120;
  log.replaceChildren();
  for (const message of state.chat) {
    const stack = el('div', { class: 'msg-stack' });
    if (message.typing) {
      stack.appendChild(el('div', { class: 'msg-bubble', 'aria-label': 'Matrix is typing' },
        el('span', { class: 'typing', 'aria-hidden': 'true' }, el('i'), el('i'), el('i'))));
    } else {
      stack.appendChild(el('div', { class: 'msg-bubble', text: message.text || '' }));
      if (Array.isArray(message.actions) && message.actions.length) {
        const row = el('div', { class: 'msg-actions' });
        for (const action of message.actions) {
          if (!action || typeof action.label !== 'string' || typeof action.send !== 'string') continue;
          row.appendChild(el('button', { type: 'button', class: 'chip-btn chip-small', dataset: { send: action.send }, text: action.label }));
        }
        if (row.children.length) stack.appendChild(row);
      }
    }
    const rowClass = `msg ${message.role === 'user' ? 'msg-user' : 'msg-bot'}${message.error ? ' msg-error' : ''}`;
    const avatar = message.role === 'user'
      ? null
      : el('img', { class: 'msg-avatar', src: '/brand/icon-256.png', alt: '', width: '29', height: '29' });
    log.appendChild(el('div', { class: rowClass }, avatar, stack));
  }
  log.setAttribute('aria-busy', state.botBusy ? 'true' : 'false');
  if (nearBottom || state.botBusy) log.scrollTop = log.scrollHeight;
}

function setBotBusy(busy) {
  const send = byId('botSend');
  if (send) send.disabled = busy;
  const input = byId('botInput');
  if (input) input.setAttribute('aria-busy', busy ? 'true' : 'false');
}

async function sendBotMessage(raw) {
  const text = String(raw ?? '').trim().slice(0, 1000);
  if (!text || state.botBusy) return;
  state.botBusy = true;
  setBotBusy(true);
  state.chat.push({ role: 'user', text });
  state.chat.push({ role: 'bot', typing: true });
  renderChat();
  try {
    const result = await api('/api/bot', { method: 'POST', body: { message: text } });
    state.chat.pop();
    const actions = (Array.isArray(result.actions) ? result.actions : [])
      .filter((action) => action && typeof action.label === 'string' && typeof action.send === 'string')
      .slice(0, 5);
    state.chat.push({ role: 'bot', text: result.reply || 'Done.', actions });
    state.botBusy = false;
    setBotBusy(false);
    renderChat();
    if (result.refresh || result.scan) refreshStatus({ force: true, silent: true });
  } catch (error) {
    state.chat.pop();
    state.chat.push({ role: 'bot', error: true, text: `I could not finish that: ${error.message}` });
    state.botBusy = false;
    setBotBusy(false);
    renderChat();
  }
}

/* -------------------------------- actions ------------------------------ */

async function onToggleSetting(mod, input) {
  if (state.settingBusy) return;
  const value = Boolean(input.checked);
  state.settingBusy = true;
  syncShieldControls(state.status);
  try {
    const data = await api('/api/settings', { method: 'POST', body: { patch: { [mod.key]: value } } });
    applyStatus(data.status);
    toast(
      `${mod.title} ${value ? 'on' : 'off'}`,
      value
        ? 'The extension applies this within about a minute, or immediately from its popup.'
        : 'The change syncs to your browser within about a minute.',
      'ok'
    );
  } catch (error) {
    input.checked = !value;
    toast('Could not update that setting', error.message, 'error');
  } finally {
    state.settingBusy = false;
    syncShieldControls(state.status);
  }
}

async function onBlockSubmit(event) {
  event.preventDefault();
  const form = byId('blockForm');
  const input = byId('blockInput');
  const button = form.querySelector('button[type="submit"]');
  const domain = input.value.trim();
  if (!domain) {
    input.focus();
    return;
  }
  if (button.disabled) return;
  button.disabled = true;
  try {
    const data = await api('/api/shield/block', { method: 'POST', body: { domain } });
    const result = data.result || {};
    input.value = '';
    applyStatus(data.status);
    if (result.already) {
      toast(`${result.domain} was already blocked`, 'It is already on your custom block list.', 'warn');
    } else {
      toast(`Blocked ${result.domain}`, `Subdomains are covered too.${result.wasAllowed ? ' Removed it from your allow list.' : ''} The extension syncs within about a minute.`, 'ok');
    }
  } catch (error) {
    toast('Could not block that domain', error.message, 'error');
  } finally {
    button.disabled = false;
  }
}

async function onDomainAction(action, domain, button) {
  if (state.domainBusy) return;
  const configs = {
    allow: {
      path: '/api/shield/allow',
      title: (result) => result.already ? `${result.domain} was already allowed` : `${result.domain} allowed`,
      detail: (result) => result.wasBlocked
        ? 'Removed from your block list and added to your allow list. Allow rules override built-in tracker rules.'
        : 'Allow rules override built-in tracker rules. The extension syncs within about a minute.',
      kind: (result) => result.already ? 'warn' : 'ok'
    },
    unblock: {
      path: '/api/shield/unblock',
      title: (result) => result.removed ? `Unblocked ${result.domain}` : `${result.domain} was not blocked`,
      detail: (result) => result.removed
        ? 'It is no longer on your custom block list. Built-in rules may still apply.'
        : 'Built-in tracker domains cannot be removed from the built-in list — use Allow to override them.',
      kind: (result) => result.removed ? 'ok' : 'warn'
    },
    unallow: {
      path: '/api/shield/unallow',
      title: (result) => result.removed ? `Removed ${result.domain} from your allow list` : `${result.domain} was not allowlisted`,
      detail: (result) => result.removed
        ? 'Built-in and custom blocks apply to it again.'
        : 'There was nothing to remove for that domain.',
      kind: (result) => result.removed ? 'ok' : 'warn'
    }
  };
  const config = configs[action];
  if (!config) return;
  state.domainBusy = true;
  button.disabled = true;
  try {
    const data = await api(config.path, { method: 'POST', body: { domain } });
    const result = data.result || {};
    applyStatus(data.status);
    toast(config.title(result), config.detail(result), config.kind(result));
  } catch (error) {
    toast('Could not update your lists', error.message, 'error');
    refreshStatus({ force: true, silent: true });
  } finally {
    state.domainBusy = false;
  }
}

async function runScan() {
  if (state.scanning) return;
  state.scanning = true;
  syncScanUi();
  toast('Quick scan started', 'Checking firewall, disk encryption, ports, startup items, extensions and files on this device.', 'ok');
  try {
    const data = await api('/api/scan', { method: 'POST', body: { mode: 'quick' } });
    const report = data.report;
    if (data.status) applyStatus(data.status);
    if (report?.score) {
      const value = Number(report.score.value) || 0;
      toast(
        `Scan complete — ${value}/100`,
        `${report.score.grade} · ${report.score.label}. ${report.summary.pass} passed, ${report.summary.warn} warned, ${report.summary.fail} failed, ${report.summary.unknown} unverified.`,
        value >= 75 ? 'ok' : value >= 60 ? 'warn' : 'error'
      );
    }
  } catch (error) {
    if (error.status === 409) {
      toast('A scan is already running', 'Wait for the current scan to finish, then check the dashboard again.', 'warn');
    } else {
      toast('Scan could not finish', error.message, 'error');
    }
    await refreshStatus({ force: true, silent: true });
  } finally {
    state.scanning = false;
    syncScanUi();
    await refreshStatus({ force: false, silent: true });
  }
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = el('a', { href: url, download: filename });
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 15_000);
}

async function exportReport(trigger) {
  if (trigger) trigger.disabled = true;
  try {
    const data = await api('/api/export');
    const blob = new Blob([`${JSON.stringify(data, null, 2)}\n`], { type: 'application/json' });
    triggerDownload(blob, `matrix-protector-report-${new Date().toISOString().slice(0, 10)}.json`);
    toast('Report exported', 'Saved a JSON copy of your status and latest scan to your downloads folder.');
  } catch (error) {
    toast('Export failed', error.message, 'error');
  } finally {
    if (trigger) trigger.disabled = false;
  }
}

async function clearActivity() {
  if (state.clearing) return;
  if (!window.confirm('Clear all local activity history? Your block lists, allow list, settings and latest scan report stay untouched.')) return;
  state.clearing = true;
  try {
    await api('/api/activity/clear', { method: 'POST', body: {} });
    toast('Activity cleared', 'Local history is empty. Settings, lists and the latest scan report are unchanged.');
    await refreshStatus({ force: true, silent: true });
  } catch (error) {
    toast('Could not clear activity', error.message, 'error');
  } finally {
    state.clearing = false;
  }
}

async function downloadExtension(button) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    const blob = await api('/api/extension/package', { responseType: 'blob' });
    const name = state.status?.extensionPackageName || state.session?.extensionPackageName || 'matrix-protector-extension.zip';
    triggerDownload(blob, name);
    toast('Extension downloaded', 'Unzip it, open chrome://extensions with Developer mode on, choose Load unpacked, and select the extension folder.');
  } catch (error) {
    toast('Could not download the extension', error.message, 'error');
  } finally {
    const available = Boolean(state.status?.extensionPackageAvailable ?? state.session?.extensionPackageAvailable);
    button.disabled = !available;
  }
}

function fallbackCopy(text) {
  const area = el('textarea', { readonly: 'readonly', 'aria-hidden': 'true' });
  area.value = text;
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  area.remove();
  return ok;
}

async function copyExtensionPath() {
  const text = state.status?.extensionPath || state.session?.extensionPath || '';
  if (!text) {
    toast('No extension path yet', 'Start the dashboard from the project folder so the local bot can locate the extension.', 'warn');
    return;
  }
  let ok = false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) ok = fallbackCopy(text);
  if (ok) toast('Extension folder copied', text);
  else toast('Could not copy automatically', `Select the path manually: ${text}`, 'warn');
}

/* ------------------------------- routing ------------------------------- */

function currentView() {
  const hash = location.hash.replace(/^#/, '');
  return VIEWS.has(hash) ? hash : 'overview';
}

function closeNav() {
  document.body.classList.remove('nav-open');
  const menu = byId('menuBtn');
  if (menu) menu.setAttribute('aria-expanded', 'false');
}

function showView(view, { updateHash = true } = {}) {
  if (!VIEWS.has(view)) view = 'overview';
  const changed = state.view !== view;
  state.view = view;
  document.querySelectorAll('[data-view-panel]').forEach((panel) => {
    const active = panel.dataset.viewPanel === view;
    panel.classList.toggle('is-active', active);
    panel.hidden = !active;
  });
  document.querySelectorAll('.nav-item[data-goto]').forEach((button) => {
    const active = button.dataset.goto === view;
    button.classList.toggle('is-active', active);
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  byId('topbarTitle').textContent = VIEW_TITLES[view] || 'Overview';
  if (updateHash && location.hash !== `#${view}`) history.replaceState(null, '', `#${view}`);
  closeNav();
  if (changed || view === 'bot') {
    if (changed) window.scrollTo(0, 0);
    if (view === 'bot') {
      renderChat();
      setTimeout(() => {
        try {
          byId('botInput')?.focus({ preventScroll: true });
        } catch {
          // Focus is a convenience.
        }
      }, 60);
    }
  }
}

function go(view) {
  if (!VIEWS.has(view)) view = 'overview';
  if (currentView() === view) {
    showView(view, { updateHash: false });
    return;
  }
  location.hash = view;
}

/* ------------------------------ glyph rain ----------------------------- */

function startGlyphRain() {
  const canvas = byId('glyphRain');
  if (!canvas) return;
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduce) {
    canvas.hidden = true;
    return;
  }
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const GLYPHS = '01{}[]<>/\\7FA9CE4DFF0x#=+;:$%&*';
  const fontSize = window.innerWidth <= 720 ? 12 : 13;
  const colWidth = window.innerWidth <= 720 ? 25 : 28;
  const rowHeight = window.innerWidth <= 720 ? 20 : 22;
  const STEP = 64;
  let width = 0;
  let height = 0;
  let cols = 0;
  let drops = [];
  let speeds = [];
  let idleAt = [];
  let last = 0;
  let raf = 0;
  let running = false;
  let resizeTimer = null;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.max(1, Math.floor(width * dpr));
    canvas.height = Math.max(1, Math.floor(height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.font = `600 ${fontSize}px ui-monospace, "SF Mono", "Cascadia Code", Consolas, monospace`;
    ctx.textBaseline = 'top';
    cols = Math.ceil(width / colWidth) + 1;
    drops = new Array(cols);
    speeds = new Array(cols);
    idleAt = new Array(cols);
    for (let i = 0; i < cols; i += 1) {
      drops[i] = -Math.random() * 46;
      speeds[i] = 0.3 + Math.random() * 0.7;
      idleAt[i] = 0;
    }
    ctx.clearRect(0, 0, width, height);
  }

  function frame(now) {
    if (!running) return;
    raf = requestAnimationFrame(frame);
    if (now - last < STEP) return;
    last = now;

    // Fade existing glyphs by erasing alpha — keeps the canvas transparent
    // so the background glow stays visible behind the rain.
    ctx.globalCompositeOperation = 'destination-out';
    ctx.fillStyle = 'rgba(0, 0, 0, 0.16)';
    ctx.fillRect(0, 0, width, height);
    ctx.globalCompositeOperation = 'source-over';

    for (let i = 0; i < cols; i += 1) {
      if (now < idleAt[i]) continue;
      const x = i * colWidth + 9;
      const y = drops[i] * rowHeight;
      if (drops[i] >= 0 && y < height) {
        const glyph = GLYPHS[(Math.random() * GLYPHS.length) | 0];
        ctx.fillStyle = Math.random() < 0.14 ? 'rgba(205, 255, 224, 0.52)' : 'rgba(124, 242, 164, 0.34)';
        ctx.fillText(glyph, x, y);
      } else if (drops[i] < 0) {
        // Stagger the start so the first pass fades in gently.
        ctx.fillStyle = 'rgba(124, 242, 164, 0.16)';
        ctx.fillText(GLYPHS[(Math.random() * GLYPHS.length) | 0], x, Math.max(0, y + height));
      }
      drops[i] += speeds[i];
      if (Math.random() < 0.016) idleAt[i] = now + 500 + Math.random() * 2600;
      if (drops[i] * rowHeight > height + 24 && Math.random() < 0.035) {
        drops[i] = -Math.random() * 14;
        speeds[i] = 0.3 + Math.random() * 0.7;
      }
    }
  }

  function start() {
    if (running) return;
    running = true;
    last = 0;
    raf = requestAnimationFrame(frame);
  }

  function stop() {
    running = false;
    cancelAnimationFrame(raf);
  }

  resize();
  start();

  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(resize, 160);
  });
  window.addEventListener('pagehide', stop);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) stop();
    else start();
  });
}

/* -------------------------------- wiring ------------------------------- */

function wireEvents() {
  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    const scanButton = target.closest('[data-action="scan"]');
    if (scanButton) {
      runScan();
      return;
    }

    const filterButton = target.closest('[data-filter]');
    if (filterButton) {
      const value = filterButton.dataset.filter;
      if (['all', 'ai', 'flagged'].includes(value)) {
        state.peekFilter = value;
        if (state.status?.latestScan?.browserAudit) renderPeek(state.status);
      }
      return;
    }

    const domainButton = target.closest('[data-domain-action]');
    if (domainButton) {
      onDomainAction(domainButton.dataset.domainAction, domainButton.dataset.domain || '', domainButton);
      return;
    }

    const sendButton = target.closest('[data-send]');
    if (sendButton) {
      sendBotMessage(sendButton.dataset.send || '');
      return;
    }

    const promptButton = target.closest('[data-prompt]');
    if (promptButton) {
      const prompt = promptButton.dataset.prompt || '';
      go('bot');
      sendBotMessage(prompt);
      return;
    }

    const gotoButton = target.closest('[data-goto]');
    if (gotoButton) {
      go(gotoButton.dataset.goto || 'overview');
    }
  });

  window.addEventListener('hashchange', () => showView(currentView(), { updateHash: false }));

  byId('menuBtn').addEventListener('click', () => {
    const open = !document.body.classList.contains('nav-open');
    document.body.classList.toggle('nav-open', open);
    byId('menuBtn').setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  byId('navScrim').addEventListener('click', closeNav);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeNav();
  });

  byId('blockForm').addEventListener('submit', onBlockSubmit);

  byId('botForm').addEventListener('submit', (event) => {
    event.preventDefault();
    const input = byId('botInput');
    const text = input.value;
    if (!text.trim() || state.botBusy) return;
    input.value = '';
    sendBotMessage(text);
  });

  byId('clearChatBtn').addEventListener('click', () => {
    if (state.botBusy) return;
    seedChat();
    byId('botInput')?.focus({ preventScroll: true });
  });

  byId('downloadExtBtn').addEventListener('click', (event) => downloadExtension(event.currentTarget));
  byId('copyPathBtn').addEventListener('click', copyExtensionPath);
  byId('copyPathBtn2').addEventListener('click', copyExtensionPath);

  byId('exportBtn').addEventListener('click', (event) => exportReport(event.currentTarget));
  byId('exportBtn2').addEventListener('click', (event) => exportReport(event.currentTarget));
  byId('clearActivityBtn').addEventListener('click', clearActivity);
  byId('clearActivityBtn2').addEventListener('click', clearActivity);
}

/* --------------------------------- boot -------------------------------- */

async function boot() {
  wireEvents();
  buildShieldToggles();
  startGlyphRain();
  showView(currentView(), { updateHash: false });
  try {
    await loadSession();
    const status = await api('/api/status');
    onStatusReceived(status, true);
    byId('bootError').hidden = true;
    startPolling();
  } catch (error) {
    const box = byId('bootError');
    box.hidden = false;
    const p = box.querySelector('p');
    if (p) {
      p.textContent = error.status === 401
        ? 'The session token was refused. Reload this page; if it keeps happening, restart matrix-protector start in your terminal.'
        : 'Make sure matrix-protector start is still running in your terminal, then reload this page. Nothing is sent anywhere else.';
    }
  }
}

boot();
