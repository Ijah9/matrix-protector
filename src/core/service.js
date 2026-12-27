import { APP_NAME, APP_TAGLINE, VERSION, SETTING_KEYS } from './constants.js';
import { BUILTIN_BLOCKLIST, BUILTIN_BY_CATEGORY } from '../data/builtin-blocklist.js';
import { classifyUrl, extractHost, normalizeDomain, isBuiltinDomain, isValidDomain } from './intel.js';
import { Store } from './store.js';
import { scanSystem } from './scanner.js';
import { auditBrowserExtensions } from './system.js';
import { answerBotMessage } from './bot.js';
import { AppError, truncate } from './util.js';

const SETTING_LABELS = {
  adTrackerBlocking: 'Ad & tracker blocking',
  popupBlocker: 'Popup blocker',
  fingerprintCloak: 'Fingerprint cloak',
  clipboardGuard: 'Clipboard peek guard',
  suspiciousSiteWarnings: 'Suspicious-site warnings',
  queryParamStrip: 'Query parameter stripping',
  referrerTrim: 'Referrer trimming'
};

export class MatrixProtectorService {
  constructor({ dataDir, store = null, platform = process.platform, home, env = process.env, scanner = scanSystem } = {}) {
    if (!store && !dataDir) throw new Error('MatrixProtectorService needs a dataDir or store');
    this.store = store || new Store(dataDir);
    this.dataDir = this.store.dataDir;
    this.platform = platform;
    this.home = home;
    this.env = env;
    this.scanner = scanner;
    this._scanPromise = null;
  }

  async init() {
    await this.store.init();
    return this;
  }

  async status() {
    await this.store.refresh();
    const cfg = this.store.getConfig();
    const ext = this.store.extensionState();
    return {
      app: { name: APP_NAME, tagline: APP_TAGLINE, version: VERSION },
      platform: this.platform,
      dataDir: this.dataDir,
      shield: {
        settings: this.store.getSettings(),
        blocklist: [...cfg.blocklist],
        allowlist: [...cfg.allowlist],
        builtinCount: BUILTIN_BLOCKLIST.length,
        builtinByCategory: { ...BUILTIN_BY_CATEGORY }
      },
      extension: ext,
      stats: { ...cfg.stats },
      latestScan: this.store.latestScan,
      activity: this.store.activity.slice(0, 100),
      scanning: Boolean(this._scanPromise),
      privacy: { telemetry: false, cloudAi: false, localOnly: true }
    };
  }

  extensionSnapshot() {
    return {
      settings: this.store.getSettings(),
      blocklist: [...this.store.getConfig().blocklist],
      allowlist: [...this.store.getConfig().allowlist],
      builtinCount: BUILTIN_BLOCKLIST.length
    };
  }

  async runScan({ mode = 'quick', onProgress } = {}) {
    if (this._scanPromise) {
      throw new AppError(409, 'A scan is already running. Give it a moment to finish.', 'scan-in-progress');
    }
    await this.store.refresh();
    const normalizedMode = mode === 'full' ? 'full' : 'quick';
    this._scanPromise = (async () => {
      const report = await this.scanner({
        store: this.store,
        mode: normalizedMode,
        platform: this.platform,
        home: this.home,
        env: this.env,
        extensionConnected: this.store.isExtensionConnected(),
        onProgress
      });
      await this.store.refresh();
      await this.store.saveScan(report);
      await this.store.bumpStats({
        scansRun: 1,
        threatsFound: report.summary.highFindings
      });
      await this.store.addActivity({
        type: 'scan',
        title: `${normalizedMode === 'full' ? 'Full' : 'Quick'} scan — score ${report.score.value}/100 (${report.score.grade})`,
        detail: `${report.summary.pass} passed, ${report.summary.warn} warned, ${report.summary.fail} failed, ${report.summary.unknown} unverified · ${report.summary.filesScanned} files checked.`,
        severity: report.score.value >= 90 ? 'success' : report.score.value >= 75 ? 'info' : report.score.value >= 60 ? 'warning' : 'critical',
        dedupe: false
      });
      return report;
    })();
    try {
      return await this._scanPromise;
    } finally {
      this._scanPromise = null;
    }
  }

  async classify(input) {
    await this.store.refresh();
    const cfg = this.store.getConfig();
    return classifyUrl(input, {
      userBlocklist: cfg.blocklist,
      allowlist: cfg.allowlist
    });
  }

  async blockDomain(input) {
    await this.store.refresh();
    let result;
    try {
      result = await this.store.blockDomain(input);
    } catch (error) {
      throw new AppError(400, error.message, 'invalid-domain');
    }
    if (result.changed) {
      const builtin = isBuiltinDomain(result.domain);
      await this.store.addActivity({
        type: 'shield',
        title: `Blocked ${result.domain}`,
        detail: `${builtin ? 'Already covered by the built-in list; ' : ''}added to your custom block list${result.wasAllowed ? ' and removed from your allow list' : ''}.`,
        severity: 'info'
      });
    }
    return result;
  }

  async unblockDomain(input) {
    await this.store.refresh();
    let result;
    try {
      result = await this.store.unblockDomain(input);
    } catch (error) {
      throw new AppError(400, error.message, 'invalid-domain');
    }
    if (result.removed) {
      await this.store.addActivity({
        type: 'shield',
        title: `Unblocked ${result.domain}`,
        detail: 'Removed from your custom block list.',
        severity: 'info'
      });
    }
    return result;
  }

  async allowDomain(input) {
    await this.store.refresh();
    let result;
    try {
      result = await this.store.allowDomain(input);
    } catch (error) {
      throw new AppError(400, error.message, 'invalid-domain');
    }
    if (result.changed) {
      await this.store.addActivity({
        type: 'shield',
        title: `Allowed ${result.domain}`,
        detail: `${result.wasBlocked ? 'Removed from your block list and added' : 'Added'} to your allow list. Allow rules override built-in tracker blocking.`,
        severity: 'info'
      });
    }
    return result;
  }

  async unallowDomain(input) {
    await this.store.refresh();
    let result;
    try {
      result = await this.store.unallowDomain(input);
    } catch (error) {
      throw new AppError(400, error.message, 'invalid-domain');
    }
    if (result.removed) {
      await this.store.addActivity({
        type: 'shield',
        title: `Removed ${result.domain} from allow list`,
        detail: 'Built-in and custom blocks apply to it again.',
        severity: 'info'
      });
    }
    return result;
  }

  async updateSettings(patch) {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new AppError(400, 'Send a JSON object of settings to update.', 'invalid-settings');
    }
    const filtered = {};
    for (const key of SETTING_KEYS) {
      if (key in patch) {
        if (typeof patch[key] !== 'boolean') {
          throw new AppError(400, `${SETTING_LABELS[key]} must be true or false.`, 'invalid-settings');
        }
        filtered[key] = patch[key];
      }
    }
    if (!Object.keys(filtered).length) {
      throw new AppError(400, 'No recognized setting was provided.', 'invalid-settings');
    }
    await this.store.refresh();
    const before = this.store.getSettings();
    const result = await this.store.updateSettings(filtered);
    if (result.changed) {
      const changes = Object.keys(filtered)
        .filter((key) => before[key] !== result.settings[key])
        .map((key) => `${SETTING_LABELS[key]} ${result.settings[key] ? 'on' : 'off'}`);
      await this.store.addActivity({
        type: 'shield',
        title: 'Web Shield settings updated',
        detail: changes.join(' · '),
        severity: 'info'
      });
    }
    return result;
  }

  async recordHeartbeat({ version, browser } = {}) {
    await this.store.refresh();
    const result = await this.store.recordHeartbeat({ version, browser });
    if (!result.wasConnected) {
      await this.store.addActivity({
        type: 'extension',
        title: 'Browser Shield connected',
        detail: `${result.firstSeen ? 'First connection' : 'Reconnected'} · ${browser || 'Chromium browser'}${version ? ` · v${version}` : ''}.`,
        severity: 'success',
        dedupe: false
      });
    }
    return result;
  }

  async recordExtensionEvent(payload = {}) {
    await this.store.refresh();
    const kind = String(payload.kind || '');
    const host = safeEventHost(payload);
    const url = safeUrl(payload.url);
    const allowedKinds = new Set(['popup-blocked', 'clipboard-blocked', 'site-warning', 'bypass-warning']);
    if (!allowedKinds.has(kind)) {
      throw new AppError(400, 'Unknown extension event.', 'invalid-event');
    }
    if (kind === 'popup-blocked') {
      await this.store.bumpStats({ popupsBlocked: 1 });
      await this.store.addActivity({
        type: 'shield',
        title: 'Blocked a popup',
        detail: `Stopped an unrequested popup on ${host || 'a website'}.`,
        severity: 'info'
      });
    } else if (kind === 'clipboard-blocked') {
      await this.store.bumpStats({ clipboardReadsBlocked: 1 });
      await this.store.addActivity({
        type: 'shield',
        title: 'Blocked a silent clipboard read',
        detail: `${host || 'A page'} tried to read the clipboard without a fresh click or key press.`,
        severity: 'warning'
      });
    } else if (kind === 'site-warning') {
      await this.store.bumpStats({ sitesWarned: 1 });
      const reasons = Array.isArray(payload.reasons) ? payload.reasons.slice(0, 4).map((r) => truncate(r, 120)) : [];
      await this.store.addActivity({
        type: 'shield',
        title: `Warned before ${host || 'a suspicious site'}`,
        detail: reasons.length ? reasons.join('; ') : 'Local URL heuristics rated this page high risk.',
        severity: 'warning'
      });
    } else if (kind === 'bypass-warning') {
      await this.store.addActivity({
        type: 'shield',
        title: `Bypassed warning on ${host || 'a site'}`,
        detail: `You chose to continue to ${truncate(url || host, 200)}. The site was not blocked.`,
        severity: 'warning'
      });
    }
    const cfg = this.store.getConfig();
    return { ok: true, stats: { ...cfg.stats } };
  }

  async auditBrowsers() {
    return auditBrowserExtensions({ platform: this.platform, home: this.home, env: this.env });
  }

  async botMessage(message) {
    return answerBotMessage(this, message);
  }

  async clearActivity() {
    await this.store.refresh();
    await this.store.clearActivity();
    return { ok: true };
  }
}

function safeUrl(value) {
  if (typeof value !== 'string' || !value) return '';
  try {
    const url = new URL(value);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    return url.href.slice(0, 500);
  } catch {
    return '';
  }
}

function safeEventHost(payload) {
  const fromUrl = safeUrl(payload.url);
  if (fromUrl) {
    const host = extractHost(fromUrl);
    if (host) return host;
  }
  const normalized = normalizeDomain(String(payload.host || ''));
  return normalized && isValidDomain(normalized) ? normalized : '';
}
