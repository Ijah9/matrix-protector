/**
 * Matrix Protector Shield — background service worker.
 *
 * Talks only to the local Matrix Protector bot on 127.0.0.1:47831.
 * Static ad/tracker rules ship with the extension so they keep blocking even
 * when the local bot is not running. User block/allow lists and feature
 * toggles sync from the local bot every minute.
 */

const API_BASE = 'http://127.0.0.1:47831';
const VERSION = chrome.runtime.getManifest().version;
const ALL_RESOURCE_TYPES = [
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object',
  'xmlhttprequest', 'ping', 'media', 'websocket', 'other'
];
const DEFAULT_SETTINGS = {
  adTrackerBlocking: true,
  popupBlocker: true,
  fingerprintCloak: true,
  clipboardGuard: true,
  suspiciousSiteWarnings: true,
  queryParamStrip: true,
  referrerTrim: true
};
const GUARD_SCRIPTS = [
  { id: 'mp-fingerprint', file: 'src/guard/fingerprint.js', setting: 'fingerprintCloak' },
  { id: 'mp-popup', file: 'src/guard/popup.js', setting: 'popupBlocker' },
  { id: 'mp-clipboard', file: 'src/guard/clipboard.js', setting: 'clipboardGuard' }
];
const EVENT_KINDS = new Set(['popup-blocked', 'clipboard-blocked', 'site-warning', 'bypass-warning']);

const state = {
  token: null,
  connected: false,
  lastSync: 0,
  lastError: '',
  settings: { ...DEFAULT_SETTINGS },
  blocklist: [],
  allowlist: [],
  builtinCount: 0,
  scriptsSignature: null,
  rulesSignature: null
};

let syncChain = Promise.resolve();
let rateBucket = { count: 0, resetAt: 0 };

function detectBrowser() {
  try {
    const brands = navigator.userAgentData?.brands || [];
    const names = brands.map((b) => b.brand).filter(Boolean);
    if (names.some((n) => /Microsoft Edge/i.test(n))) return 'Microsoft Edge';
    if (names.some((n) => /Opera/i.test(n))) return 'Opera';
    if (names.some((n) => /Brave/i.test(n))) return 'Brave';
    if (names.some((n) => /Google Chrome/i.test(n))) return 'Google Chrome';
    if (names.length) return 'Chromium';
  } catch {
    // Fall through to UA sniffing.
  }
  const ua = navigator.userAgent || '';
  if (/Edg\//.test(ua)) return 'Microsoft Edge';
  if (/OPR\//.test(ua)) return 'Opera';
  if (/Firefox\//.test(ua)) return 'Firefox';
  if (/Chrome\//.test(ua)) return 'Chromium';
  return 'Browser';
}

async function getToken(force = false) {
  if (state.token && !force) return state.token;
  const response = await fetch(`${API_BASE}/api/session`, {
    method: 'GET',
    cache: 'no-store',
    headers: { 'X-Matrix-Client': 'extension' }
  });
  if (!response.ok) throw new Error(`Local bot refused the session (${response.status})`);
  const data = await response.json();
  if (!data || typeof data.token !== 'string') throw new Error('Local bot did not return a session token');
  state.token = data.token;
  return state.token;
}

async function api(path, { method = 'GET', body = null, retry = true } = {}) {
  const token = await getToken();
  const headers = { 'X-Matrix-Token': token, 'X-Matrix-Client': 'extension' };
  if (body !== null) headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      cache: 'no-store',
      body: body !== null ? JSON.stringify(body) : undefined
    });
  } catch {
    throw new Error('Local bot is not reachable on 127.0.0.1:47831');
  }
  if (response.status === 401 && retry) {
    state.token = null;
    return api(path, { method, body, retry: false });
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    throw new Error(data?.error?.message || `Local bot request failed (${response.status})`);
  }
  return data;
}

function syncWithLocal() {
  syncChain = syncChain.then(syncNow, syncNow);
  return syncChain;
}

async function syncNow() {
  try {
    const snapshot = await api('/api/extension/snapshot');
    const settings = { ...DEFAULT_SETTINGS, ...(snapshot.settings || {}) };
    state.settings = settings;
    state.blocklist = Array.isArray(snapshot.blocklist) ? snapshot.blocklist : [];
    state.allowlist = Array.isArray(snapshot.allowlist) ? snapshot.allowlist : [];
    state.builtinCount = Number(snapshot.builtinCount) || 0;

    // A rule or script registration problem should not look like the local bot
    // is offline; keep the connection state and retry on the next sync.
    try {
      await syncGuardScripts(settings);
    } catch {
      state.scriptsSignature = null;
    }
    try {
      await syncDynamicRules(state.blocklist, state.allowlist);
    } catch {
      state.rulesSignature = null;
    }

    const heartbeat = await api('/api/extension/heartbeat', {
      method: 'POST',
      body: { version: VERSION, browser: detectBrowser() }
    });
    state.connected = true;
    state.lastSync = Date.now();
    state.lastError = '';
    await chrome.storage.local.set({
      connected: true,
      lastSync: state.lastSync,
      lastError: '',
      settings
    });
    await setBadge('on', '#0f8a53', '#ffffff');
    return { connected: true, heartbeat };
  } catch (error) {
    state.connected = false;
    state.token = null;
    state.lastError = String(error?.message || error);
    await chrome.storage.local.set({ connected: false, lastError: state.lastError });
    await setBadge('!', '#9a5b13', '#ffffff');
    return { connected: false, error: state.lastError };
  }
}

async function setBadge(text, color, textColor) {
  try {
    await chrome.action.setBadgeBackgroundColor({ color });
    if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ color: textColor });
    await chrome.action.setBadgeText({ text });
  } catch {
    // Badge failures should never interrupt protection.
  }
}

async function syncGuardScripts(settings) {
  const desired = GUARD_SCRIPTS
    .filter((guard) => settings[guard.setting] !== false)
    .map((guard) => ({
      id: guard.id,
      js: [guard.file],
      matches: ['http://*/*', 'https://*/*'],
      excludeMatches: ['http://127.0.0.1/*', 'http://localhost/*'],
      runAt: 'document_start',
      world: 'MAIN',
      allFrames: true,
      persistAcrossSessions: true
    }));
  const signature = desired.map((script) => script.id).join(',');
  if (signature === state.scriptsSignature) return;

  let existing = [];
  try {
    existing = await chrome.scripting.getRegisteredContentScripts();
  } catch {
    existing = [];
  }
  const staleIds = existing.filter((script) => script.id.startsWith('mp-')).map((script) => script.id);
  if (staleIds.length) {
    await chrome.scripting.unregisterContentScripts({ ids: staleIds });
  }
  if (desired.length) {
    await chrome.scripting.registerContentScripts(desired);
  }
  state.scriptsSignature = signature;
}

function validDomain(domain) {
  return typeof domain === 'string'
    && domain.length > 0
    && domain.length <= 253
    && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain);
}

async function syncDynamicRules(blocklist, allowlist) {
  const blocked = [...new Set(blocklist.filter(validDomain))].slice(0, 2400);
  const allowed = [...new Set(allowlist.filter(validDomain))].filter((domain) => !blocked.includes(domain)).slice(0, 600);
  const signature = JSON.stringify([blocked, allowed]);
  if (signature === state.rulesSignature) return;

  const addRules = [];
  let id = 1;
  for (const domain of blocked) {
    addRules.push({
      id: id++,
      priority: 2,
      action: { type: 'block' },
      condition: { requestDomains: [domain], resourceTypes: ALL_RESOURCE_TYPES }
    });
  }
  for (const domain of allowed) {
    addRules.push({
      id: id++,
      priority: 3,
      action: { type: 'allow' },
      condition: { requestDomains: [domain], resourceTypes: ALL_RESOURCE_TYPES }
    });
  }
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existing.map((rule) => rule.id),
    addRules
  });
  state.rulesSignature = signature;
}

async function ensureAlarm() {
  try {
    await chrome.alarms.create('mp-sync', { periodInMinutes: 1 });
  } catch {
    // Alarms may be unavailable in some Chromium builds; popup and tabs still trigger sync.
  }
}

function allowEvent() {
  const now = Date.now();
  if (now > rateBucket.resetAt) {
    rateBucket = { count: 0, resetAt: now + 10_000 };
  }
  rateBucket.count += 1;
  return rateBucket.count <= 60;
}

async function reportEvent(payload) {
  if (!payload || !EVENT_KINDS.has(payload.kind)) return { ok: false };
  if (!allowEvent()) return { ok: false, throttled: true };
  try {
    const event = {
      kind: payload.kind,
      url: typeof payload.url === 'string' ? payload.url.slice(0, 500) : '',
      reasons: Array.isArray(payload.reasons)
        ? payload.reasons.slice(0, 4).map((reason) => String(reason).slice(0, 140))
        : []
    };
    return await api('/api/extension/event', { method: 'POST', body: event });
  } catch {
    return { ok: false };
  }
}

async function classifyUrl(url) {
  try {
    const data = await api('/api/classify', { method: 'POST', body: { url } });
    return { result: data?.result || null };
  } catch (error) {
    return { result: null, offline: true, error: String(error?.message || error) };
  }
}

async function popupState(force = false) {
  if (force || !state.lastSync || Date.now() - state.lastSync > 4000) {
    await syncWithLocal();
  }
  return {
    connected: state.connected,
    lastError: state.lastError,
    lastSync: state.lastSync,
    settings: { ...state.settings },
    blocklistCount: state.blocklist.length,
    allowlistCount: state.allowlist.length,
    builtinCount: state.builtinCount,
    version: VERSION
  };
}

async function updateSetting(key, value) {
  if (!(key in DEFAULT_SETTINGS) || typeof value !== 'boolean') {
    throw new Error('Unknown setting');
  }
  await api('/api/settings', { method: 'POST', body: { patch: { [key]: value } } });
  await syncWithLocal();
  return popupState(false);
}

chrome.runtime.onInstalled.addListener(() => {
  (async () => {
    await ensureAlarm();
    const stored = await chrome.storage.local.get(['settings']).catch(() => ({}));
    const initial = { ...DEFAULT_SETTINGS, ...(stored.settings || {}) };
    state.settings = initial;
    try {
      await syncGuardScripts(initial);
    } catch {
      // Registration will be retried on the next successful sync.
    }
    await syncWithLocal();
  })();
});

chrome.runtime.onStartup.addListener(() => {
  (async () => {
    await ensureAlarm();
    await syncWithLocal();
  })();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm && alarm.name === 'mp-sync') syncWithLocal();
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== 'object') return false;
  const type = message.type;

  if (type === 'mp:classify') {
    if (typeof message.url !== 'string' || !/^https?:\/\//i.test(message.url)) {
      sendResponse({ result: null });
      return false;
    }
    classifyUrl(message.url.slice(0, 2048)).then(sendResponse).catch(() => sendResponse({ result: null, offline: true }));
    return true;
  }

  if (type === 'mp:event') {
    reportEvent(message.event).then(sendResponse).catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (type === 'mp:getPopupState') {
    popupState(false).then(sendResponse).catch((error) => sendResponse({ connected: false, lastError: String(error?.message || error), settings: state.settings, version: VERSION }));
    return true;
  }

  if (type === 'mp:refresh') {
    syncWithLocal().then(() => popupState(false)).then(sendResponse).catch((error) => sendResponse({ connected: false, lastError: String(error?.message || error), settings: state.settings, version: VERSION }));
    return true;
  }

  if (type === 'mp:setSetting') {
    updateSetting(message.key, message.value)
      .then(sendResponse)
      .catch(async (error) => {
        const fallback = await popupState(false).catch(() => ({ connected: false, lastError: String(error?.message || error), settings: { ...state.settings }, version: VERSION }));
        sendResponse({ ...fallback, connected: false, error: String(error?.message || error) });
      });
    return true;
  }

  return false;
});
