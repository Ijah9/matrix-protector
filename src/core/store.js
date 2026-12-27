import fsp from 'node:fs/promises';
import path from 'node:path';
import { DEFAULT_SETTINGS, SETTING_KEYS, VERSION } from './constants.js';
import { normalizeDomain } from './intel.js';
import { randomId, readJson, writeJson, nowIso, isObject } from './util.js';

const MAX_ACTIVITY = 300;
const EXTENSION_CONNECTED_WINDOW_MS = 5 * 60 * 1000;

function defaultConfig() {
  return {
    version: 1,
    createdAt: nowIso(),
    settings: { ...DEFAULT_SETTINGS },
    blocklist: [],
    allowlist: [],
    stats: {
      scansRun: 0,
      threatsFound: 0,
      popupsBlocked: 0,
      sitesWarned: 0,
      clipboardReadsBlocked: 0
    },
    extension: {
      lastSeen: null,
      version: null,
      browser: null
    }
  };
}

function uniqueDomains(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const domain = normalizeDomain(String(item || ''));
    if (domain && !seen.has(domain)) {
      seen.add(domain);
      out.push(domain);
    }
  }
  return out;
}

function sanitizeConfig(raw) {
  const base = defaultConfig();
  if (!isObject(raw)) return base;
  const settings = { ...base.settings };
  if (isObject(raw.settings)) {
    for (const key of SETTING_KEYS) {
      if (typeof raw.settings[key] === 'boolean') settings[key] = raw.settings[key];
    }
  }
  const stats = { ...base.stats };
  if (isObject(raw.stats)) {
    for (const key of Object.keys(stats)) {
      if (Number.isFinite(raw.stats[key]) && raw.stats[key] >= 0) stats[key] = Math.floor(raw.stats[key]);
    }
  }
  const extension = { ...base.extension };
  if (isObject(raw.extension)) {
    extension.lastSeen = typeof raw.extension.lastSeen === 'string' ? raw.extension.lastSeen : null;
    extension.version = typeof raw.extension.version === 'string' ? raw.extension.version.slice(0, 32) : null;
    extension.browser = typeof raw.extension.browser === 'string' ? raw.extension.browser.slice(0, 64) : null;
  }
  return {
    version: 1,
    createdAt: typeof raw.createdAt === 'string' ? raw.createdAt : base.createdAt,
    settings,
    blocklist: uniqueDomains(raw.blocklist),
    allowlist: uniqueDomains(raw.allowlist),
    stats,
    extension
  };
}

export class Store {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.configFile = path.join(dataDir, 'config.json');
    this.activityFile = path.join(dataDir, 'activity.json');
    this.scanFile = path.join(dataDir, 'scan-latest.json');
    this.config = defaultConfig();
    this.activity = [];
    this.latestScan = null;
    this._mtimes = { config: 0, activity: 0, scan: 0 };
  }

  async init() {
    await fsp.mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    await this.refresh(true);
    const cfgStat = await fsp.stat(this.configFile).catch(() => null);
    if (!cfgStat) await writeJson(this.configFile, this.config);
    await writeJson(this.activityFile, this.activity);
  }

  async _mtime(file) {
    const stat = await fsp.stat(file).catch(() => null);
    return stat ? stat.mtimeMs : 0;
  }

  /** Pick up edits made by another process (for example the CLI while the dashboard runs). */
  async refresh(force = false) {
    const [configMtime, activityMtime, scanMtime] = await Promise.all([
      this._mtime(this.configFile),
      this._mtime(this.activityFile),
      this._mtime(this.scanFile)
    ]);
    if (force || configMtime !== this._mtimes.config) {
      const raw = await readJson(this.configFile, null);
      this.config = sanitizeConfig(raw);
      this._mtimes.config = configMtime;
    }
    if (force || activityMtime !== this._mtimes.activity) {
      const raw = await readJson(this.activityFile, []);
      this.activity = Array.isArray(raw) ? raw.filter(isObject).slice(0, MAX_ACTIVITY) : [];
      this._mtimes.activity = activityMtime;
    }
    if (force || scanMtime !== this._mtimes.scan) {
      const raw = await readJson(this.scanFile, null);
      this.latestScan = isObject(raw) ? raw : null;
      this._mtimes.scan = scanMtime;
    }
  }

  async _saveConfig() {
    await writeJson(this.configFile, this.config);
    this._mtimes.config = await this._mtime(this.configFile);
  }

  async _saveActivity() {
    this.activity = this.activity.slice(0, MAX_ACTIVITY);
    await writeJson(this.activityFile, this.activity);
    this._mtimes.activity = await this._mtime(this.activityFile);
  }

  getConfig() {
    return this.config;
  }

  getSettings() {
    return { ...this.config.settings };
  }

  async updateSettings(patch) {
    let changed = false;
    for (const key of SETTING_KEYS) {
      if (typeof patch?.[key] === 'boolean' && this.config.settings[key] !== patch[key]) {
        this.config.settings[key] = patch[key];
        changed = true;
      }
    }
    if (changed) await this._saveConfig();
    return { changed, settings: this.getSettings() };
  }

  async blockDomain(domain) {
    const clean = normalizeDomain(domain);
    if (!clean) throw new Error('Enter a valid domain, like ads.example.com');
    const wasAllowed = this.config.allowlist.includes(clean);
    if (wasAllowed) this.config.allowlist = this.config.allowlist.filter((item) => item !== clean);
    const already = this.config.blocklist.includes(clean);
    if (!already) this.config.blocklist = [clean, ...this.config.blocklist].slice(0, 2000);
    await this._saveConfig();
    return { domain: clean, already, wasAllowed, changed: !already || wasAllowed };
  }

  async unblockDomain(domain) {
    const clean = normalizeDomain(domain);
    if (!clean) throw new Error('Enter a valid domain to unblock');
    const had = this.config.blocklist.includes(clean);
    if (had) this.config.blocklist = this.config.blocklist.filter((item) => item !== clean);
    await this._saveConfig();
    return { domain: clean, removed: had };
  }

  async allowDomain(domain) {
    const clean = normalizeDomain(domain);
    if (!clean) throw new Error('Enter a valid domain to allow');
    const wasBlocked = this.config.blocklist.includes(clean);
    if (wasBlocked) this.config.blocklist = this.config.blocklist.filter((item) => item !== clean);
    const already = this.config.allowlist.includes(clean);
    if (!already) this.config.allowlist = [clean, ...this.config.allowlist].slice(0, 2000);
    await this._saveConfig();
    return { domain: clean, already, wasBlocked, changed: !already || wasBlocked };
  }

  async unallowDomain(domain) {
    const clean = normalizeDomain(domain);
    if (!clean) throw new Error('Enter a valid domain to remove from the allow list');
    const had = this.config.allowlist.includes(clean);
    if (had) this.config.allowlist = this.config.allowlist.filter((item) => item !== clean);
    await this._saveConfig();
    return { domain: clean, removed: had };
  }

  async bumpStats(patch) {
    for (const [key, amount] of Object.entries(patch || {})) {
      if (key in this.config.stats && Number.isFinite(amount)) {
        this.config.stats[key] = Math.max(0, (this.config.stats[key] || 0) + amount);
      }
    }
    await this._saveConfig();
    return { ...this.config.stats };
  }

  async recordHeartbeat({ version, browser } = {}) {
    const previous = this.config.extension.lastSeen;
    const wasConnected = this.isExtensionConnected();
    this.config.extension.lastSeen = nowIso();
    this.config.extension.version = typeof version === 'string' ? version.slice(0, 32) : this.config.extension.version;
    this.config.extension.browser = typeof browser === 'string' ? browser.slice(0, 64) : this.config.extension.browser;
    await this._saveConfig();
    return { connected: true, wasConnected, firstSeen: !previous };
  }

  isExtensionConnected(now = Date.now()) {
    const last = this.config.extension.lastSeen ? Date.parse(this.config.extension.lastSeen) : 0;
    return Boolean(last) && now - last <= EXTENSION_CONNECTED_WINDOW_MS;
  }

  extensionState() {
    const connected = this.isExtensionConnected();
    return {
      connected,
      lastSeen: this.config.extension.lastSeen,
      version: this.config.extension.version,
      browser: this.config.extension.browser
    };
  }

  async addActivity({ type = 'system', title, detail = '', severity = 'info', dedupe = true }) {
    if (!title) return;
    const now = Date.now();
    const newest = this.activity[0];
    if (
      dedupe &&
      newest &&
      newest.type === type &&
      newest.title === title &&
      now - Date.parse(newest.ts) < 20_000
    ) {
      newest.ts = new Date(now).toISOString();
      newest.count = (newest.count || 1) + 1;
      await this._saveActivity();
      return;
    }
    this.activity.unshift({
      id: randomId('evt'),
      ts: new Date(now).toISOString(),
      type,
      title,
      detail: String(detail).slice(0, 500),
      severity
    });
    await this._saveActivity();
  }

  async saveScan(report) {
    this.latestScan = report;
    await writeJson(this.scanFile, report);
    this._mtimes.scan = await this._mtime(this.scanFile);
  }

  async clearActivity() {
    this.activity = [];
    await this._saveActivity();
  }
}

export { EXTENSION_CONNECTED_WINDOW_MS, VERSION };
