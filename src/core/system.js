import { execFile } from 'node:child_process';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

/** Run a command directly (never through a shell) and resolve with its output. */
export function run(command, args = [], options = {}) {
  const { timeout = 6000, env = {} } = options;
  return new Promise((resolve) => {
    execFile(
      command,
      args,
      {
        timeout,
        maxBuffer: 3 * 1024 * 1024,
        encoding: 'utf8',
        windowsHide: true,
        env: { ...process.env, LC_ALL: 'C', ...env }
      },
      (error, stdout = '', stderr = '') => {
        resolve({
          ok: !error,
          code: error?.code ?? 0,
          stdout: String(stdout || ''),
          stderr: String(stderr || ''),
          missing: Boolean(error && error.code === 'ENOENT')
        });
      }
    );
  });
}

async function exists(file) {
  try {
    await fsp.access(file);
    return true;
  } catch {
    return false;
  }
}

export async function getPlatformInfo(platform = process.platform) {
  const names = { darwin: 'macOS', linux: 'Linux', win32: 'Windows' };
  let label = names[platform] || platform;
  let release = os.release();
  if (platform === 'darwin') {
    const sw = await run('/usr/bin/sw_vers', ['-productVersion'], { timeout: 2500 });
    if (sw.ok && sw.stdout.trim()) {
      release = `${sw.stdout.trim()} (Darwin ${os.release()})`;
      label = `macOS ${sw.stdout.trim()}`;
    }
  }
  return { platform, label, release, arch: os.arch() };
}

/* ------------------------------------------------------------------ */
/* Firewall, encryption, hosts file                                    */
/* ------------------------------------------------------------------ */

export async function checkFirewall(platform = process.platform) {
  if (platform === 'darwin') {
    const state = await run('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
    const text = `${state.stdout} ${state.stderr}`;
    if (!state.missing && /State\s*=\s*1|enabled/i.test(text)) {
      const stealth = await run('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getstealthmode']);
      const stealthOn = /enabled|state\s*=\s*1/i.test(stealth.stdout);
      return {
        status: 'pass',
        enabled: true,
        summary: 'Application firewall is on',
        detail: `macOS controls incoming connections per app. Stealth mode is ${stealthOn ? 'on' : 'off'}.`,
        remediation: ''
      };
    }
    if (!state.missing && /State\s*=\s*0|disabled/i.test(text)) {
      return {
        status: 'warn',
        enabled: false,
        summary: 'Application firewall is off',
        detail: 'macOS is not filtering incoming app connections.',
        remediation: 'Open System Settings → Network → Firewall and turn the firewall on.'
      };
    }
    return unknown('Could not read the macOS firewall state');
  }

  if (platform === 'linux') {
    const ufw = await run('ufw', ['status'], { timeout: 5000 });
    if (!ufw.missing) {
      const text = `${ufw.stdout} ${ufw.stderr}`;
      if (/Status:\s*active/i.test(text)) {
        return pass('Firewall is active (ufw)', 'ufw reported an active firewall.');
      }
      if (/Status:\s*inactive/i.test(text)) {
        return warn('Firewall is inactive (ufw)', 'ufw is installed but not active.', 'Enable it with: sudo ufw enable');
      }
    }
    const firewalld = await run('firewall-cmd', ['--state'], { timeout: 4000 });
    if (!firewalld.missing && /running/i.test(firewalld.stdout)) {
      return pass('Firewall is active (firewalld)', 'firewalld reported running.');
    }
    const nft = await run('nft', ['list', 'ruleset'], { timeout: 5000 });
    if (!nft.missing && nft.ok && nft.stdout.trim().length > 0) {
      return pass('nftables rules are loaded', 'nftables returned an active ruleset.');
    }
    return unknown('Could not confirm a firewall', 'No readable ufw, firewalld or nftables state was found. A firewall may still be managed elsewhere.');
  }

  if (platform === 'win32') {
    const res = await run('netsh', ['advfirewall', 'show', 'allprofiles', 'state'], { timeout: 6000 });
    const states = [...res.stdout.matchAll(/State\s+(ON|OFF)/gi)].map((m) => m[1].toUpperCase());
    if (states.length) {
      const off = states.filter((s) => s === 'OFF').length;
      if (off === 0) return pass('Windows Firewall is on for all profiles', `${states.length} network profiles report State ON.`);
      return warn(`Windows Firewall is off for ${off} profile${off > 1 ? 's' : ''}`, 'At least one Windows network profile has the firewall disabled.', 'Open Windows Security → Firewall & network protection and turn the firewall on.');
    }
    return unknown('Could not read Windows Firewall state', 'netsh did not return a recognizable firewall state (localized output or insufficient permissions).');
  }

  return unknown('Firewall check is not available on this platform');
}

function pass(summary, detail) {
  return { status: 'pass', enabled: true, summary, detail, remediation: '' };
}
function warn(summary, detail, remediation) {
  return { status: 'warn', enabled: false, summary, detail, remediation };
}
function unknown(summary, detail = '') {
  return { status: 'unknown', enabled: null, summary, detail, remediation: 'Check this setting manually in your operating system.' };
}

export async function checkDiskEncryption(platform = process.platform) {
  if (platform === 'darwin') {
    const res = await run('/usr/bin/fdesetup', ['status'], { timeout: 5000 });
    const text = `${res.stdout} ${res.stderr}`;
    if (/FileVault is On/i.test(text)) {
      return pass('FileVault disk encryption is on', 'The startup disk is encrypted at rest.');
    }
    if (/FileVault is Off/i.test(text)) {
      return warn('FileVault disk encryption is off', 'If this device is lost or stolen, its files are not encrypted at rest.', 'Open System Settings → Privacy & Security → FileVault and turn it on.');
    }
    return unknown('Could not read FileVault status', text.trim().slice(0, 200));
  }

  if (platform === 'linux') {
    const mount = await run('findmnt', ['-n', '-o', 'SOURCE', '/'], { timeout: 4000 });
    const source = mount.stdout.trim();
    if (!source || source === 'overlay' || source === 'tmpfs') {
      return unknown('Root filesystem encryption could not be determined', 'The root mount is not a block device (for example, a container or overlay).');
    }
    if (source.startsWith('/dev/mapper/') || source.startsWith('/dev/disk/')) {
      const types = await run('lsblk', ['-nro', 'TYPE', source], { timeout: 4000 });
      if (/\bcrypt\b/.test(types.stdout)) {
        return pass('Root filesystem sits on an encrypted device', 'lsblk reports a dm-crypt layer under the root mount.');
      }
      if (!types.missing && types.ok) {
        return warn('Root filesystem does not appear to be encrypted', `${source} has no dm-crypt layer in its block stack.`, 'Consider full-disk encryption (LUKS) for laptops. Some managed or cloud systems encrypt beneath the VM instead.');
      }
    } else if (source.startsWith('/dev/')) {
      return warn('Root filesystem does not appear to be encrypted', `The root mount (${source}) is a plain block device.`, 'Consider full-disk encryption (LUKS) for laptops.');
    }
    return unknown('Root filesystem encryption could not be determined');
  }

  if (platform === 'win32') {
    const res = await run('manage-bde', ['-status', 'C:'], { timeout: 8000 });
    const text = `${res.stdout} ${res.stderr}`;
    if (/Protection On/i.test(text)) return pass('BitLocker is protecting drive C:', 'manage-bde reports Protection On.');
    if (/Protection Off/i.test(text)) {
      return warn('BitLocker protection is off for drive C:', 'manage-bde reports Protection Off.', 'Open Settings → Privacy & security → Device encryption (or BitLocker) and enable it.');
    }
    return unknown('Could not read BitLocker status', 'manage-bde may need an elevated prompt, or its output is localized.');
  }

  return unknown('Disk encryption check is not available on this platform');
}

export async function checkHostsFile(platform = process.platform) {
  const file = platform === 'win32'
    ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts')
    : '/etc/hosts';
  let text;
  try {
    text = await fsp.readFile(file, 'utf8');
  } catch {
    return unknown('Could not read the hosts file', 'The hosts file may not be accessible to this user.');
  }
  const protectedNames = [
    'google.com', 'www.google.com', 'apple.com', 'www.apple.com', 'icloud.com', 'microsoft.com',
    'login.microsoftonline.com', 'paypal.com', 'www.paypal.com', 'bankofamerica.com', 'chase.com',
    'wellsfargo.com', 'github.com', 'facebook.com', 'www.facebook.com', 'amazon.com', 'www.amazon.com',
    'binance.com', 'coinbase.com', 'accounts.google.com', 'outlook.com', 'dropbox.com', 'netflix.com'
  ];
  const protectedSet = new Set(protectedNames);
  const entries = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const ip = parts[0];
    for (const host of parts.slice(1)) {
      if (protectedSet.has(host.toLowerCase())) entries.push({ ip, host });
    }
  }
  if (entries.length) {
    return {
      status: 'fail',
      enabled: false,
      summary: 'Hosts file redirects a well-known domain',
      detail: entries.slice(0, 4).map((entry) => `${entry.host} → ${entry.ip}`).join(', '),
      remediation: 'Inspect /etc/hosts (or the Windows hosts file). Remove mappings for brands you did not add yourself.',
      entries
    };
  }
  return pass('Hosts file looks clean', 'No well-known brand domains are redirected in the hosts file.');
}

/* ------------------------------------------------------------------ */
/* Listening TCP ports                                                 */
/* ------------------------------------------------------------------ */

export function classifyBindAddress(address) {
  const addr = String(address || '').trim().replace(/^\[|\]$/g, '');
  if (!addr || addr === '*' || addr === '0.0.0.0' || addr === '::') return 'wildcard';
  if (addr === 'localhost' || addr.startsWith('127.') || addr === '::1') return 'loopback';
  return 'interface';
}

function splitLocalAddress(value) {
  const last = value.lastIndexOf(':');
  if (last === -1) return null;
  const address = value.slice(0, last).replace(/^\[|\]$/g, '');
  const port = Number(value.slice(last + 1));
  if (!Number.isInteger(port) || port < 0 || port > 65535) return null;
  return { address, port };
}

function dedupePorts(ports) {
  const order = { wildcard: 3, interface: 2, loopback: 1 };
  const byKey = new Map();
  for (const item of ports) {
    const key = `${item.process || 'unknown'}:${item.pid || 0}:${item.port}`;
    const existing = byKey.get(key);
    if (!existing || order[item.exposure] > order[existing.exposure]) byKey.set(key, item);
  }
  return [...byKey.values()];
}

function summarizePorts(rows) {
  const ports = dedupePorts(rows).sort((a, b) => {
    const rank = { wildcard: 0, interface: 1, loopback: 2 };
    return rank[a.exposure] - rank[b.exposure] || a.port - b.port;
  });
  const wildcardCount = ports.filter((p) => p.exposure === 'wildcard').length;
  const interfaceCount = ports.filter((p) => p.exposure === 'interface').length;
  const loopbackCount = ports.filter((p) => p.exposure === 'loopback').length;
  const publicCount = wildcardCount + interfaceCount;
  return {
    status: 'ok',
    ports,
    total: ports.length,
    wildcardCount,
    interfaceCount,
    loopbackCount,
    publicCount,
    summary: publicCount
      ? `${publicCount} listening service${publicCount > 1 ? 's' : ''} reachable beyond this device`
      : 'No network-exposed listening services found',
    detail: publicCount
      ? 'Incoming listeners on all interfaces or a LAN address can be reached by other machines unless a firewall blocks them.'
      : 'All discovered TCP listeners are bound to loopback.'
  };
}

export async function listListeningPorts(platform = process.platform) {
  if (platform === 'darwin') {
    const res = await run('/usr/sbin/lsof', ['-nP', '-iTCP', '-sTCP:LISTEN'], { timeout: 6000 });
    if (res.missing) return unavailablePorts('lsof was not found');
    const rows = [];
    for (const line of res.stdout.split('\n').slice(1)) {
      const match = line.match(/\sTCP\s+(.+):(\d+)\s+\(LISTEN\)/);
      if (!match) continue;
      const exposure = classifyBindAddress(match[1]);
      const head = line.trim().split(/\s+/);
      rows.push({ process: head[0] || 'unknown', pid: Number(head[1]) || null, address: match[1], port: Number(match[2]), exposure });
    }
    if (!rows.length && res.stderr && !/permission/i.test(res.stderr)) {
      return unavailablePorts('lsof did not return any TCP listeners');
    }
    return summarizePorts(rows);
  }

  if (platform === 'linux') {
    const res = await run('ss', ['-ltnpH'], { timeout: 6000 });
    if (res.missing) return unavailablePorts('ss (iproute2) was not found');
    const rows = [];
    for (const line of res.stdout.split('\n')) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 4) continue;
      const local = splitLocalAddress(cols[3]);
      if (!local) continue;
      const proc = line.match(/users:\(\("([^"]+)",pid=(\d+)/);
      rows.push({
        process: proc ? proc[1] : 'unknown',
        pid: proc ? Number(proc[2]) : null,
        address: local.address,
        port: local.port,
        exposure: classifyBindAddress(local.address)
      });
    }
    return summarizePorts(rows);
  }

  if (platform === 'win32') {
    const res = await run('netstat', ['-ano', '-p', 'tcp'], { timeout: 8000 });
    if (res.missing) return unavailablePorts('netstat was not found');
    const processNames = new Map();
    const tasks = await run('tasklist', ['/FO', 'CSV', '/NH'], { timeout: 6000 });
    for (const line of tasks.stdout.split(/\r?\n/)) {
      const cols = line.match(/"([^"]*)"/g);
      if (cols && cols.length >= 2) processNames.set(Number(cols[1].replace(/"/g, '')), cols[0].replace(/"/g, ''));
    }
    const rows = [];
    for (const line of res.stdout.split(/\r?\n/)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 5 || cols[0].toUpperCase() !== 'TCP' || cols[3].toUpperCase() !== 'LISTENING') continue;
      const local = splitLocalAddress(cols[1]);
      if (!local) continue;
      const pid = Number(cols[4]) || null;
      rows.push({
        process: processNames.get(pid) || 'unknown',
        pid,
        address: local.address,
        port: local.port,
        exposure: classifyBindAddress(local.address)
      });
    }
    return summarizePorts(rows);
  }

  return unavailablePorts(`Port inspection is not implemented for ${platform}`);
}

function unavailablePorts(reason) {
  return {
    status: 'unavailable',
    ports: [],
    total: 0,
    wildcardCount: 0,
    interfaceCount: 0,
    loopbackCount: 0,
    publicCount: 0,
    summary: 'Could not inspect listening ports',
    detail: reason
  };
}

/* ------------------------------------------------------------------ */
/* Startup / persistence items                                         */
/* ------------------------------------------------------------------ */

const PERSISTENCE_PATTERNS = [
  { re: /(?:^|[\s"'(])(?:\/tmp\/|\/private\/tmp\/|\/var\/tmp\/|\/private\/var\/tmp\/|\\Temp\\|\\Downloads\\|\/Downloads\/)/i, weight: 18, label: 'runs from a downloads or temp folder' },
  { re: /\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:ba|z|da|k)?sh\b/i, weight: 30, label: 'pipes a download straight into a shell' },
  { re: /\bbase64\s+(?:-d|--decode|-D)\b/i, weight: 24, label: 'decodes base64 payloads' },
  { re: /\b(?:powershell|pwsh)\b[^\n]*(?:-enc(?:odedcommand)?\b|frombase64string|downloadstring|invoke-expression|\biex\b)/i, weight: 30, label: 'runs an encoded or downloaded PowerShell command' },
  { re: /osascript[^\n]*do shell script/i, weight: 20, label: 'runs a shell command through AppleScript' },
  { re: /\bnc(?:at)?\b[^\n]*\s-e\s/i, weight: 26, label: 'opens a reverse shell' },
  { re: /\/dev\/tcp\//i, weight: 26, label: 'uses a raw TCP reverse shell' },
  { re: /(?:^|[\s"'(])\/Users\/Shared\/|(?:^|[\s"'(])~\/\.\w+\/.*\.(?:sh|py|pl|bin)\b/i, weight: 10, label: 'lives in a shared or hidden location' }
];

export function scorePersistenceText(text) {
  const value = String(text || '');
  let score = 0;
  const labels = [];
  for (const pattern of PERSISTENCE_PATTERNS) {
    if (pattern.re.test(value)) {
      score += pattern.weight;
      labels.push(pattern.label);
    }
  }
  for (const match of value.matchAll(/[A-Za-z]:\\[^"'\s]+/g)) {
    const lower = match[0].toLowerCase();
    if (/(\\temp\\|\\downloads\\|\\appdata\\local\\temp\\)/.test(lower)) {
      score += 18;
      labels.push('runs from a downloads or temp folder');
      break;
    }
  }
  return { score, labels: [...new Set(labels)] };
}

async function readTextFile(file, maxBytes = 128 * 1024) {
  try {
    const stat = await fsp.stat(file);
    if (!stat.isFile() || stat.size > maxBytes) return '';
    return await fsp.readFile(file, 'utf8');
  } catch {
    return '';
  }
}

async function auditLaunchAgents(dirs, out, limit) {
  for (const dir of dirs) {
    let names;
    try {
      names = await fsp.readdir(dir);
    } catch {
      continue;
    }
    for (const name of names) {
      if (out.items.length >= limit) return;
      if (!name.endsWith('.plist')) continue;
      const file = path.join(dir, name);
      const text = await readTextFile(file);
      if (!text) continue;
      const labelMatch = text.match(/<key>Label<\/key>\s*<string>([^<]+)<\/string>/);
      const programMatch = text.match(/<key>Program(?:Arguments)?<\/key>\s*(?:<string>([^<]+)<\/string>|<array>\s*<string>([^<]+)<\/string>)/);
      const program = (programMatch && (programMatch[1] || programMatch[2])) || 'unknown program';
      const check = scorePersistenceText(text);
      out.items.push({
        name: labelMatch ? labelMatch[1] : name.replace(/\.plist$/, ''),
        program,
        source: dir,
        suspicious: check.score >= 18,
        reason: check.labels.join('; ')
      });
    }
  }
}

async function auditDesktopEntries(dirs, out, limit) {
  for (const dir of dirs) {
    let names;
    try {
      names = await fsp.readdir(dir);
    } catch {
      continue;
    }
    for (const name of names) {
      if (out.items.length >= limit) return;
      if (!/\.(desktop|service)$/.test(name)) continue;
      const file = path.join(dir, name);
      const text = await readTextFile(file);
      if (!text) continue;
      const nameMatch = text.match(/^Name=(.+)$/m);
      const execMatch = text.match(/^(?:ExecStart|Exec)\s*=\s*(.+)$/m);
      const program = execMatch ? execMatch[1].trim() : 'unknown program';
      const check = scorePersistenceText(`${program}\n${text}`);
      out.items.push({
        name: nameMatch ? nameMatch[1].trim() : name.replace(/\.(desktop|service)$/, ''),
        program,
        source: dir,
        suspicious: check.score >= 18,
        reason: check.labels.join('; ')
      });
    }
  }
}

export async function listStartupItems({ platform = process.platform, home = os.homedir(), env = process.env } = {}) {
  const limit = 150;
  const out = { items: [], count: 0, suspiciousCount: 0, summary: '', detail: '' };

  if (platform === 'darwin' || platform === 'linux') {
    if (platform === 'darwin') {
      await auditLaunchAgents([
        path.join(home, 'Library', 'LaunchAgents'),
        '/Library/LaunchAgents',
        '/Library/LaunchDaemons'
      ], out, limit);
    } else {
      await auditDesktopEntries([
        path.join(home, '.config', 'autostart'),
        path.join(home, '.config', 'systemd', 'user'),
        '/etc/xdg/autostart'
      ], out, limit);
    }
  } else if (platform === 'win32') {
    const appData = env.APPDATA || path.join(home, 'AppData', 'Roaming');
    const startupDirs = [
      path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
      path.join(env.PROGRAMDATA || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
    ];
    for (const dir of startupDirs) {
      let names = [];
      try {
        names = await fsp.readdir(dir);
      } catch {
        continue;
      }
      for (const name of names) {
        if (out.items.length >= limit) break;
        if (name.toLowerCase() === 'desktop.ini') continue;
        out.items.push({
          name: name.replace(/\.(lnk|exe|bat|cmd|vbs|ps1)$/i, ''),
          program: path.join(dir, name),
          source: dir,
          suspicious: false,
          reason: ''
        });
      }
    }
    for (const hive of ['HKCU', 'HKLM']) {
      if (out.items.length >= limit) break;
      const key = `${hive}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run`;
      const res = await run('reg', ['query', key], { timeout: 5000 });
      for (const line of res.stdout.split(/\r?\n/)) {
        const match = line.trim().match(/^(.+?)\s+REG_(?:SZ|EXPAND_SZ)\s+(.+)$/);
        if (!match) continue;
        if (out.items.length >= limit) break;
        const check = scorePersistenceText(match[2]);
        out.items.push({
          name: match[1],
          program: match[2],
          source: key,
          suspicious: check.score >= 18,
          reason: check.labels.join('; ')
        });
      }
    }
  }

  out.count = out.items.length;
  out.suspiciousCount = out.items.filter((item) => item.suspicious).length;
  out.summary = out.suspiciousCount
    ? `${out.suspiciousCount} suspicious startup item${out.suspiciousCount > 1 ? 's' : ''} found`
    : out.count
      ? `${out.count} startup item${out.count > 1 ? 's' : ''} reviewed, none matched suspicious patterns`
      : 'No startup items found in the checked locations';
  out.detail = out.suspiciousCount
    ? 'A startup item runs from an unusual location or contains a command pattern commonly used by droppers.'
    : 'Startup locations checked: user login items and common system launch folders. Heuristics only — not a guarantee every item is benign.';
  return out;
}

/* ------------------------------------------------------------------ */
/* Browser extension audit (AI Peek Guard)                             */
/* ------------------------------------------------------------------ */

const AI_RE = /\b(ai|a\.i\.|gpt|chatgpt|chatbot|assistant|copilot|claude|gemini|llm|summar(?:y|ize|izer|ise)|rewrite|paraphras(?:e|ing)|companion|monica|harpa|merlin|sider|tactiq|otter\.ai|fireflies|grammarly|deepseek|perplexity|grok|copilotly|maxai)\b/i;

const PERMISSION_RISKS = Object.freeze({
  '<all_urls>': [30, 'Can read and change every website you visit'],
  '*://*/*': [30, 'Can read and change every website you visit'],
  tabs: [8, 'Can see the titles and addresses of your open tabs'],
  clipboardRead: [20, 'Can read your clipboard'],
  clipboardWrite: [6, 'Can write to your clipboard'],
  cookies: [15, 'Can read cookies, which may include session tokens'],
  history: [12, 'Can read your full browsing history'],
  webRequest: [12, 'Can observe network requests'],
  webRequestBlocking: [15, 'Can observe and modify network requests'],
  debugger: [35, 'Can attach a debugger to browser tabs'],
  nativeMessaging: [24, 'Can talk to native programs outside the browser'],
  proxy: [22, 'Can route your traffic through a proxy'],
  management: [10, 'Can list and manage your other extensions'],
  scripting: [6, 'Can inject scripts into pages'],
  downloads: [6, 'Can manage your downloads'],
  privacy: [8, 'Can change privacy-related browser settings'],
  geolocation: [12, 'Can request your location'],
  webNavigation: [5, 'Can observe browsing navigation events']
});

function analyzeExtensionManifest({ id, name, description, browser, permissions = [], hosts = [], contentMatches = [] }) {
  const permSet = new Set();
  for (const perm of [...permissions, ...hosts]) {
    if (typeof perm === 'string') permSet.add(perm);
  }
  const broadHost = [...permSet].some((p) => ['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*'].includes(p));
  const allSites = broadHost || contentMatches.some((m) => ['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*'].includes(m));
  let score = 0;
  const flags = [];
  for (const [perm, [weight, label]] of Object.entries(PERMISSION_RISKS)) {
    if (perm === '<all_urls>' || perm === '*://*/*') continue;
    if (permSet.has(perm)) {
      score += weight;
      flags.push({ permission: perm, label });
    }
  }
  if (allSites) {
    score += 30;
    flags.unshift({ permission: 'all-sites', label: 'Can read and change every website you visit' });
  }
  const text = `${name} ${description}`;
  const aiCapable = AI_RE.test(text);
  if (aiCapable && allSites) {
    score += 22;
    flags.unshift({ permission: 'ai-page-reader', label: 'AI assistant that can read every page you open' });
  }
  score = Math.min(100, score);
  const risk = score >= 55 ? 'high' : score >= 30 ? 'medium' : 'low';
  return {
    id,
    name: cleanManifestString(name, id),
    description: cleanManifestString(description, ''),
    browser,
    permissions: [...permSet].filter((p) => !/^https?:|^<all|^\*:/.test(p)).slice(0, 20),
    hostAccess: allSites ? 'all-sites' : hosts.length || contentMatches.length ? 'some-sites' : 'none',
    allSites,
    aiCapable,
    risk,
    score,
    flags
  };
}

function cleanManifestString(value, fallback = '') {
  if (typeof value !== 'string') return fallback;
  const text = value.trim();
  if (!text || /^__MSG_/i.test(text)) return fallback;
  return text.slice(0, 120);
}

function chromiumRoots(platform, home, env) {
  if (platform === 'darwin') {
    const base = path.join(home, 'Library', 'Application Support');
    return [
      ['Chrome', path.join(base, 'Google', 'Chrome')],
      ['Edge', path.join(base, 'Microsoft Edge')],
      ['Brave', path.join(base, 'BraveSoftware', 'Brave-Browser')],
      ['Chromium', path.join(base, 'Chromium')],
      ['Vivaldi', path.join(base, 'Vivaldi')],
      ['Arc', path.join(base, 'Arc', 'User Data')]
    ];
  }
  if (platform === 'linux') {
    const config = env.XDG_CONFIG_HOME || path.join(home, '.config');
    return [
      ['Chrome', path.join(config, 'google-chrome')],
      ['Chromium', path.join(config, 'chromium')],
      ['Edge', path.join(config, 'microsoft-edge')],
      ['Brave', path.join(config, 'BraveSoftware', 'Brave-Browser')],
      ['Vivaldi', path.join(config, 'vivaldi')]
    ];
  }
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    return [
      ['Chrome', path.join(local, 'Google', 'Chrome', 'User Data')],
      ['Edge', path.join(local, 'Microsoft', 'Edge', 'User Data')],
      ['Brave', path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data')],
      ['Chromium', path.join(local, 'Chromium', 'User Data')]
    ];
  }
  return [];
}

function firefoxProfileDirs(platform, home, env) {
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'Firefox', 'Profiles');
  if (platform === 'linux') return path.join(home, '.mozilla', 'firefox');
  if (platform === 'win32') return path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Mozilla', 'Firefox', 'Profiles');
  return null;
}

function firefoxRoots(platform, home, env) {
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'Firefox');
  if (platform === 'linux') return path.join(home, '.mozilla', 'firefox');
  if (platform === 'win32') return path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Mozilla', 'Firefox');
  return null;
}

async function listDirs(dir) {
  try {
    const entries = await fsp.readdir(dir, { withFileTypes: true });
    return entries.filter((entry) => entry.isDirectory()).map((entry) => entry.name);
  } catch {
    return [];
  }
}

async function auditChromium(browser, root, out) {
  const profileNames = (await listDirs(root)).filter((name) => /^(Default|Profile \d+)$/.test(name));
  if (!profileNames.length) return false;
  let foundProfile = false;
  for (const profile of profileNames) {
    const extensionsDir = path.join(root, profile, 'Extensions');
    const ids = await listDirs(extensionsDir);
    if (!ids.length) continue;
    foundProfile = true;
    for (const id of ids) {
      if (out.extensions.length >= 120) return true;
      const versions = await listDirs(path.join(extensionsDir, id));
      if (!versions.length) continue;
      versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
      const manifestFile = path.join(extensionsDir, id, versions.at(-1), 'manifest.json');
      let manifest;
      try {
        const raw = await fsp.readFile(manifestFile, 'utf8');
        if (raw.length > 512 * 1024) continue;
        manifest = JSON.parse(raw);
      } catch {
        continue;
      }
      const permissions = Array.isArray(manifest.permissions) ? manifest.permissions : [];
      const hosts = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
      const contentMatches = (Array.isArray(manifest.content_scripts) ? manifest.content_scripts : [])
        .flatMap((script) => (Array.isArray(script.matches) ? script.matches : []));
      out.extensions.push(analyzeExtensionManifest({
        id,
        name: typeof manifest.name === 'string' ? manifest.name : id,
        description: typeof manifest.description === 'string' ? manifest.description : '',
        browser,
        permissions,
        hosts,
        contentMatches
      }));
      out.byBrowser[browser] = (out.byBrowser[browser] || 0) + 1;
    }
  }
  return foundProfile;
}

async function auditFirefox(platform, home, env, out) {
  const base = firefoxRoots(platform, home, env);
  if (!base) return false;
  const candidates = [];
  // macOS/Linux profiles live under Profiles/ or directly in the base folder.
  const direct = await listDirs(base);
  for (const name of direct) {
    if (name === 'Profiles') {
      for (const profile of await listDirs(path.join(base, name))) candidates.push(path.join(base, name, profile));
    } else if (name.endsWith('.default') || name.endsWith('.default-release') || name.includes('.default')) {
      candidates.push(path.join(base, name));
    }
  }
  if (platform === 'win32') {
    const profiles = firefoxProfileDirs(platform, home, env);
    for (const profile of await listDirs(profiles)) candidates.push(path.join(profiles, profile));
  }
  let found = false;
  for (const profile of [...new Set(candidates)]) {
    let raw;
    try {
      raw = await fsp.readFile(path.join(profile, 'extensions.json'), 'utf8');
    } catch {
      continue;
    }
    if (raw.length > 4 * 1024 * 1024) continue;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      continue;
    }
    if (!Array.isArray(parsed.addons)) continue;
    found = true;
    for (const addon of parsed.addons) {
      if (out.extensions.length >= 120) return true;
      if (!addon || addon.type !== 'extension') continue;
      const manifest = addon.manifest || {};
      const userPerms = addon.userPermissions || {};
      const permissions = [
        ...(Array.isArray(userPerms.permissions) ? userPerms.permissions : []),
        ...(Array.isArray(manifest.permissions) ? manifest.permissions : [])
      ];
      const hosts = [
        ...(Array.isArray(userPerms.origins) ? userPerms.origins : []),
        ...(Array.isArray(manifest.host_permissions) ? manifest.host_permissions : []),
        ...(Array.isArray(manifest.permissions) ? manifest.permissions.filter((p) => /^https?:|^<all|^\*:/.test(p)) : [])
      ];
      const contentMatches = (Array.isArray(manifest.content_scripts) ? manifest.content_scripts : [])
        .flatMap((script) => (Array.isArray(script.matches) ? script.matches : []));
      const name = addon.defaultLocale?.name || manifest.name || addon.id;
      const description = addon.defaultLocale?.description || manifest.description || '';
      out.extensions.push(analyzeExtensionManifest({
        id: addon.id,
        name,
        description,
        browser: 'Firefox',
        permissions,
        hosts,
        contentMatches
      }));
      out.byBrowser.Firefox = (out.byBrowser.Firefox || 0) + 1;
    }
  }
  return found;
}

export async function auditBrowserExtensions({ platform = process.platform, home = os.homedir(), env = process.env } = {}) {
  const out = { browsersFound: [], browsersChecked: 0, extensions: [], byBrowser: {}, summary: '', status: 'pass' };

  for (const [browser, root] of chromiumRoots(platform, home, env)) {
    if (!(await exists(root))) continue;
    out.browsersFound.push(browser);
    out.browsersChecked += 1;
    await auditChromium(browser, root, out);
  }
  const firefoxBase = firefoxRoots(platform, home, env);
  if (firefoxBase && (await exists(firefoxBase))) {
    out.browsersFound.push('Firefox');
    out.browsersChecked += 1;
    await auditFirefox(platform, home, env, out);
  }

  // De-duplicate identical add-on IDs across profiles (keep the higher score).
  const deduped = new Map();
  for (const ext of out.extensions) {
    const key = `${ext.browser}:${ext.id}`;
    const existing = deduped.get(key);
    if (!existing || ext.score > existing.score) deduped.set(key, ext);
  }
  out.extensions = [...deduped.values()].sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  // Recount per browser after de-duplication so counts match the extension list.
  out.byBrowser = out.extensions.reduce((acc, ext) => {
    acc[ext.browser] = (acc[ext.browser] || 0) + 1;
    return acc;
  }, {});
  const high = out.extensions.filter((ext) => ext.risk === 'high');
  const medium = out.extensions.filter((ext) => ext.risk === 'medium');
  const ai = out.extensions.filter((ext) => ext.aiCapable);
  const aiAllSites = ai.filter((ext) => ext.allSites);

  if (!out.browsersChecked) {
    out.status = 'pass';
    out.summary = 'No supported browser profiles found';
  } else if (high.length) {
    out.status = 'fail';
    out.summary = `${high.length} high-risk extension${high.length > 1 ? 's' : ''} can access sensitive browser data`;
  } else if (medium.length) {
    out.status = 'warn';
    out.summary = `${medium.length} extension${medium.length > 1 ? 's' : ''} can read all or most sites`;
  } else {
    out.status = 'pass';
    out.summary = out.extensions.length
      ? `${out.extensions.length} extension${out.extensions.length > 1 ? 's' : ''} audited, none high-risk`
      : 'Browsers found, but no extensions are installed in the checked profiles';
  }

  out.aiCount = ai.length;
  out.aiAllSitesCount = aiAllSites.length;
  out.aiSummary = aiAllSites.length
    ? `${aiAllSites.length} AI-capable extension${aiAllSites.length > 1 ? 's' : ''} can read every site you open`
    : ai.length
      ? `${ai.length} AI extension${ai.length > 1 ? 's' : ''} installed, none with all-site access`
      : 'No AI-capable extensions spotted in your browser profiles';

  return out;
}

export { AI_RE };
