import { createHash } from 'node:crypto';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { VERSION } from './constants.js';
import { randomId, nowIso } from './util.js';
import {
  getPlatformInfo,
  checkFirewall,
  checkDiskEncryption,
  checkHostsFile,
  listListeningPorts,
  listStartupItems,
  auditBrowserExtensions
} from './system.js';
import { checkKernelFirmwareIntegrity } from './integrity.js';
import { buildBrowserCompromiseReport } from './browserCompromise.js';
import DEFAULT_HASHES from '../data/malware-hashes.json' with { type: 'json' };

const SIGNATURES = Object.freeze({ ...DEFAULT_HASHES.hashes });

const SCRIPT_EXTENSIONS = new Set([
  'sh', 'bash', 'zsh', 'fish', 'command', 'ps1', 'psm1', 'bat', 'cmd', 'js', 'mjs', 'cjs', 'vbs',
  'vbe', 'wsf', 'wsh', 'hta', 'py', 'pl', 'rb', 'applescript', 'scpt', 'jar', 'reg'
]);

const RISKY_EXECUTABLE_EXTENSIONS = new Set([
  'exe', 'scr', 'msi', 'msp', 'bat', 'cmd', 'com', 'pif', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh',
  'ps1', 'ps2', 'hta', 'jar', 'apk', 'dmg', 'pkg', 'appimage', 'run', 'command', 'sh', 'bash', 'zsh',
  'py', 'pl', 'rb', 'lnk', 'reg'
]);

const DOUBLE_EXTENSION_RE = /\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|webp|txt|csv|zip|rar|7z|mp4|mp3|mov)\.(?:exe|scr|bat|cmd|com|pif|vbs|vbe|js|jse|wsf|wsh|ps1|msi|msp|lnk|hta|jar|apk)$/i;

const SKIP_DIRECTORIES = new Set([
  'node_modules', '.git', '.hg', '.svn', '.cache', '.npm', '.yarn', '.pnpm-store', '.cargo', '.rustup',
  '.gradle', '.m2', '.venv', 'venv', '__pycache__', 'Library', 'AppData', '.Trash', '.Trash-1000',
  'site-packages', '.next', '.nuxt', 'dist', 'build', 'coverage', '.DS_Store'
]);

const SKIP_DIRECTORY_RE = /\.(?:app|bundle|framework|plugin|kext|xcodeproj|xcworkspace|photoslibrary|aip|appcontent)$/i;

const CONTENT_RULES = Object.freeze([
  {
    re: /\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i,
    weight: 45,
    label: 'Pipes a downloaded script directly into a shell'
  },
  {
    re: /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,180}\|\s*(?:ba|z|da|k)?sh\b/i,
    weight: 40,
    label: 'Decodes an encoded payload and pipes it into a shell'
  },
  {
    re: /\b(?:powershell|pwsh)\b[^\n]{0,240}(?:-enc(?:odedcommand)?\b|frombase64string|downloadstring|invoke-expression|\biex\b)/i,
    weight: 45,
    label: 'Runs an encoded or downloaded PowerShell command'
  },
  {
    re: /\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(/i,
    weight: 35,
    label: 'Executes base64-obfuscated code'
  },
  {
    re: /\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+/i,
    weight: 45,
    label: 'Opens a raw TCP reverse shell'
  },
  {
    re: /\bnc(?:at)?\b[^\n]{0,80}\s-e\s+\/bin\/(?:ba|z|da)?sh/i,
    weight: 40,
    label: 'Opens a reverse shell through netcat'
  },
  {
    re: /(?:\b(?:login\.keychain|Login Data|Cookies|wallet\.dat|id_rsa|keychain-db)\b|\.aws[\\/]credentials)[\s\S]{0,360}?\b(?:curl|wget|https?:\/\/|net\.connect|requests\.post|XMLHttpRequest)\b/i,
    weight: 42,
    label: 'Touches stored credentials and a network destination together'
  }
]);

const DROP_FOLDER_RE = /(?:^|[\\/])(?:Downloads|Desktop|Temporary Items|Temp|tmp|var[\\/]tmp)(?:[\\/]|$)/i;

// A loose script on the Desktop or in Downloads is worth a mention, but source
// files inside a real development project (package.json, .git, pyproject, …)
// are normal working files, not droppers. Markers are only used to suppress
// that single folder-position signal; content, hash and name checks still run.
const PROJECT_MARKERS = [
  'package.json', 'pyproject.toml', 'requirements.txt', 'Cargo.toml', 'go.mod',
  'Gemfile', 'composer.json', 'pom.xml', 'build.gradle', '.git'
];

async function insideProjectDirectory(filePath, cache) {
  let dir = path.dirname(filePath);
  const visited = [];
  for (let depth = 0; depth < 6; depth += 1) {
    if (cache.has(dir)) {
      if (cache.get(dir)) return true;
      return false;
    }
    visited.push(dir);
    for (const marker of PROJECT_MARKERS) {
      try {
        await fsp.stat(path.join(dir, marker));
        for (const item of visited) cache.set(item, true);
        return true;
      } catch {
        // Marker not present; keep walking up.
      }
    }
    const parent = path.dirname(dir);
    if (!parent || parent === dir) break;
    dir = parent;
  }
  return false;
}

function extensionOf(name) {
  const base = name.startsWith('.') ? name.slice(1) : name;
  const index = base.lastIndexOf('.');
  return index > 0 ? base.slice(index + 1).toLowerCase() : '';
}

function isDropFolderPath(filePath, tmpRoot) {
  const resolved = path.resolve(filePath);
  if (tmpRoot && (resolved === tmpRoot || resolved.startsWith(tmpRoot + path.sep))) return true;
  return DROP_FOLDER_RE.test(filePath);
}

/** Score a script's text with transparent, local-only heuristics. */
export function scoreScriptContent(text) {
  const value = String(text || '');
  let score = 0;
  const reasons = [];
  for (const rule of CONTENT_RULES) {
    if (rule.re.test(value)) {
      score += rule.weight;
      reasons.push(rule.label);
    }
  }
  return { score: Math.min(100, score), reasons };
}

/** Scan files and folders for known hashes, deceptive names and risky script patterns. */
export async function scanFileTargets(options = {}) {
  const tmpRoot = path.resolve(options.tmpDir || os.tmpdir());
  const targets = (options.targets || [path.join(os.homedir(), 'Downloads')])
    .map((target) => path.resolve(typeof target === 'string' ? target : target.path))
    .filter(Boolean);
  const maxFiles = options.maxFiles ?? 3000;
  const maxDepth = options.maxDepth ?? 5;
  const maxHashBytes = options.maxHashBytes ?? 12 * 1024 * 1024;
  const maxContentBytes = options.maxContentBytes ?? 512 * 1024;
  const timeBudgetMs = options.timeBudgetMs ?? 15_000;
  const signatures = options.signatures || SIGNATURES;
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const started = Date.now();
  const deadline = started + timeBudgetMs;

  const findings = [];
  const queue = [];
  const seenDirs = new Set();
  const projectDirs = new Map();
  for (const target of targets) {
    try {
      const stat = await fsp.stat(target);
      if (stat.isDirectory()) {
        const resolved = path.resolve(target);
        if (!seenDirs.has(resolved)) {
          seenDirs.add(resolved);
          queue.push({ dir: resolved, depth: 0 });
        }
      } else if (stat.isFile()) {
        queue.push({ file: target, depth: 0, size: stat.size, mode: stat.mode });
      }
    } catch {
      // Target does not exist; skip it.
    }
  }

  let filesScanned = 0;
  let bytesHashed = 0;
  let bytesReadForContent = 0;
  let truncated = false;
  let truncationReason = '';
  let skippedLarge = 0;
  let highCount = 0;
  let mediumCount = 0;
  const MAX_FINDINGS = 80;

  const considerFile = async (filePath, sizeHint, modeHint) => {
    filesScanned += 1;
    if (onProgress && filesScanned % 100 === 0) {
      onProgress({ filesScanned, current: filePath });
    }
    const name = path.basename(filePath);
    const ext = extensionOf(name);
    const dropFolder = isDropFolderPath(filePath, tmpRoot);
    let score = 0;
    const reasons = [];
    let knownLabel = '';
    let fileStat = null;
    const getStat = async () => {
      if (!fileStat) fileStat = await fsp.lstat(filePath).catch(() => null);
      return fileStat;
    };

    const stat = await getStat();
    if (!stat || !stat.isFile()) return;
    const size = typeof sizeHint === 'number' ? sizeHint : stat.size;
    const mode = typeof modeHint === 'number' ? modeHint : stat.mode;

    let buffer = null;
    if (size <= maxHashBytes) {
      buffer = await fsp.readFile(filePath).catch(() => null);
      if (buffer) {
        bytesHashed += buffer.length;
        const digest = createHash('sha256').update(buffer).digest('hex');
        if (Object.prototype.hasOwnProperty.call(signatures, digest)) {
          score += 100;
          knownLabel = String(signatures[digest]);
          reasons.push(`Hash matches a known malicious test signature (${knownLabel})`);
        }
      }
    } else {
      skippedLarge += 1;
    }

    if (DOUBLE_EXTENSION_RE.test(name)) {
      score += 55;
      reasons.push('Double file extension disguises an executable as a document or archive');
    }
    if (dropFolder && RISKY_EXECUTABLE_EXTENSIONS.has(ext)) {
      const projectSource = await insideProjectDirectory(filePath, projectDirs);
      if (!projectSource) {
        score += 25;
        reasons.push(`Executable or script (.${ext}) sitting in a download, desktop or temp folder`);
      }
    }
    if (name.startsWith('.') && (RISKY_EXECUTABLE_EXTENSIONS.has(ext) || SCRIPT_EXTENSIONS.has(ext))) {
      score += 30;
      reasons.push('Hidden executable or script');
    }
    if (process.platform !== 'win32' && (mode & 0o4000) !== 0) {
      score += 40;
      reasons.push('File has the setuid bit set');
    }

    const looksLikeScript = SCRIPT_EXTENSIONS.has(ext) || (!ext && name.startsWith('.'));
    if (looksLikeScript && size <= 2 * 1024 * 1024) {
      let textBuffer = buffer;
      if (!textBuffer) {
        const handle = await fsp.open(filePath, 'r').catch(() => null);
        if (handle) {
          try {
            const length = Math.min(size, maxContentBytes);
            textBuffer = Buffer.alloc(length);
            await handle.read(textBuffer, 0, length, 0);
          } catch {
            textBuffer = null;
          } finally {
            await handle.close().catch(() => {});
          }
        }
      }
      if (textBuffer) {
        const prefix = textBuffer.subarray(0, Math.min(textBuffer.length, maxContentBytes));
        if (ext || prefix.subarray(0, 2).toString('utf8') === '#!') {
          bytesReadForContent += prefix.length;
          const check = scoreScriptContent(prefix.toString('utf8'));
          if (check.score > 0) {
            score += check.score;
            reasons.push(...check.reasons);
          }
        }
      }
    }

    if (score < 25 || reasons.length === 0) return;
    const clamped = Math.min(100, score);
    const severity = clamped >= 50 ? 'high' : 'medium';
    if (severity === 'high') highCount += 1;
    else mediumCount += 1;
    if (findings.length < MAX_FINDINGS) {
      findings.push({
        path: filePath,
        name,
        size,
        severity,
        score: clamped,
        reasons: [...new Set(reasons)]
      });
    } else {
      truncated = true;
      truncationReason = truncationReason || 'finding-limit';
    }
  };

  outer: while (queue.length > 0) {
    if (Date.now() > deadline) {
      truncated = true;
      truncationReason = 'time-budget';
      break;
    }
    if (filesScanned >= maxFiles) {
      truncated = true;
      truncationReason = 'file-limit';
      break;
    }
    const item = queue.shift();
    if (item.file) {
      try {
        await considerFile(item.file, item.size, item.mode);
      } catch {
        // Unreadable file: skip.
      }
      if (Date.now() > deadline) {
        truncated = true;
        truncationReason = truncationReason || 'time-budget';
        break;
      }
      continue;
    }
    let entries;
    try {
      entries = await fsp.readdir(item.dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (filesScanned >= maxFiles) {
        truncated = true;
        truncationReason = 'file-limit';
        break outer;
      }
      if (Date.now() > deadline) {
        truncated = true;
        truncationReason = 'time-budget';
        break outer;
      }
      if (entry.isSymbolicLink()) continue;
      const full = path.join(item.dir, entry.name);
      if (entry.isDirectory()) {
        if (item.depth >= maxDepth) continue;
        if (SKIP_DIRECTORIES.has(entry.name) || SKIP_DIRECTORY_RE.test(entry.name)) continue;
        const resolved = path.resolve(full);
        if (seenDirs.has(resolved)) continue;
        seenDirs.add(resolved);
        queue.push({ dir: resolved, depth: item.depth + 1 });
      } else if (entry.isFile()) {
        try {
          await considerFile(full);
        } catch {
          // Unreadable file: skip.
        }
      }
    }
  }

  findings.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  const durationMs = Date.now() - started;
  const status = highCount > 0 ? 'fail' : mediumCount > 0 ? 'warn' : 'pass';
  let summary;
  if (highCount > 0) summary = `${highCount} high-risk file${highCount > 1 ? 's' : ''} matched malware or deception patterns`;
  else if (mediumCount > 0) summary = `${mediumCount} file${mediumCount > 1 ? 's' : ''} need${mediumCount > 1 ? '' : 's'} a second look`;
  else summary = `${filesScanned} file${filesScanned === 1 ? '' : 's'} checked, nothing suspicious matched`;

  return {
    status,
    summary,
    detail: 'Checks use SHA-256 signatures, deceptive filename rules and script-content heuristics. This is a fast triage layer, not a replacement for real-time antivirus.',
    remediation: highCount + mediumCount > 0
      ? 'Do not open flagged files. If you did not expect one, move it out of your downloads, delete it, and verify with a second security tool.'
      : '',
    targets,
    scannedFiles: filesScanned,
    findings,
    highCount,
    mediumCount,
    findingLimitHit: findings.length >= MAX_FINDINGS,
    truncated,
    truncationReason,
    skippedLarge,
    bytesHashed,
    bytesReadForContent,
    durationMs
  };
}

function severityForStatus(status) {
  if (status === 'fail') return 'high';
  if (status === 'warn') return 'medium';
  if (status === 'unknown') return 'info';
  return null;
}

function gradeFor(score) {
  if (score >= 90) return { grade: 'A', label: 'Strong posture' };
  if (score >= 75) return { grade: 'B', label: 'Good posture' };
  if (score >= 60) return { grade: 'C', label: 'Needs attention' };
  if (score >= 40) return { grade: 'D', label: 'At risk' };
  return { grade: 'F', label: 'Act now' };
}

/**
 * Run the complete local posture scan: browser shield, firewall, disk
 * encryption, open ports, startup items, browser extensions, files and hosts.
 */
export async function scanSystem(options = {}) {
  const mode = options.mode === 'full' ? 'full' : 'quick';
  const platform = options.platform || process.platform;
  const home = options.home || os.homedir();
  const env = options.env || process.env;
  const tmpDir = options.tmpDir || os.tmpdir();
  const extensionConnected = typeof options.extensionConnected === 'boolean'
    ? options.extensionConnected
    : Boolean(options.store?.isExtensionConnected?.());
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const started = Date.now();
  const startedAt = nowIso();
  const progress = async (phase, label) => {
    if (!onProgress) return;
    try {
      await onProgress({ phase, label, at: new Date().toISOString() });
    } catch {
      // UI progress callbacks must never break a scan.
    }
  };

  const platformInfo = await getPlatformInfo(platform);
  const checks = [];
  let ports = null;
  let startup = null;
  let browserAudit = null;
  let fileScan = null;

  const addCheck = ({ id, name, weight, status, summary, detail = '', remediation = '', evidence = null }) => {
    checks.push({
      id,
      name,
      weight,
      status,
      summary,
      detail,
      remediation,
      severity: severityForStatus(status),
      evidence
    });
  };

  await progress('shield', 'Checking browser shield');
  addCheck({
    id: 'browser-shield',
    name: 'Browser Shield',
    weight: 12,
    status: extensionConnected ? 'pass' : 'warn',
    summary: extensionConnected ? 'Browser Shield is connected' : 'Browser Shield is not connected',
    detail: extensionConnected
      ? 'The Matrix Protector extension checked in recently and is applying your web protections.'
      : 'The dashboard works on its own, but ad blocking, popup blocking, fingerprint cloaking and suspicious-site warnings need the browser extension.',
    remediation: extensionConnected ? '' : 'Open Web Shield → Connect your browser and load the bundled extension in Chrome, Edge, Brave or Chromium.'
  });

  await progress('firewall', 'Checking firewall');
  const firewall = await checkFirewall(platform);
  addCheck({
    id: 'firewall',
    name: 'Firewall',
    weight: 16,
    status: firewall.status,
    summary: firewall.summary,
    detail: firewall.detail,
    remediation: firewall.remediation
  });

  await progress('disk', 'Checking disk encryption');
  const encryption = await checkDiskEncryption(platform);
  addCheck({
    id: 'disk-encryption',
    name: 'Disk Encryption',
    weight: 14,
    status: encryption.status,
    summary: encryption.summary,
    detail: encryption.detail,
    remediation: encryption.remediation
  });

  await progress('ports', 'Inspecting listening ports');
  ports = await listListeningPorts(platform);
  if (ports.status === 'ok') {
    addCheck({
      id: 'network-exposure',
      name: 'Network Exposure',
      weight: 10,
      status: ports.publicCount > 0 ? 'warn' : 'pass',
      summary: ports.summary,
      detail: ports.publicCount > 0
        ? `${ports.detail} ${ports.ports.filter((p) => p.exposure !== 'loopback').slice(0, 6).map((p) => `${p.process || 'unknown'}:${p.port}`).join(', ')}`
        : ports.detail,
      remediation: ports.publicCount > 0
        ? 'Stop services you do not need, bind local dev servers to 127.0.0.1, and keep the firewall enabled.'
        : '',
      evidence: { total: ports.total, publicCount: ports.publicCount, loopbackCount: ports.loopbackCount }
    });
  } else {
    addCheck({
      id: 'network-exposure',
      name: 'Network Exposure',
      weight: 10,
      status: 'unknown',
      summary: ports.summary,
      detail: ports.detail,
      remediation: 'Run `lsof -nP -iTCP -sTCP:LISTEN` (macOS/Linux) or `netstat -ano` (Windows) to inspect listeners manually.'
    });
  }

  await progress('startup', 'Reviewing startup items');
  startup = await listStartupItems({ platform, home, env });
  addCheck({
    id: 'startup-items',
    name: 'Startup & Persistence',
    weight: 10,
    status: startup.suspiciousCount > 0 ? 'warn' : 'pass',
    summary: startup.summary,
    detail: startup.detail,
    remediation: startup.suspiciousCount > 0
      ? 'Open Login Items / startup folders, confirm each flagged item is something you installed, and remove anything unfamiliar.'
      : '',
    evidence: { count: startup.count, suspiciousCount: startup.suspiciousCount }
  });

  await progress('extensions', 'Auditing browser extensions');
  browserAudit = await auditBrowserExtensions({ platform, home, env });
  addCheck({
    id: 'browser-extensions',
    name: 'AI Peek Guard',
    weight: 16,
    status: browserAudit.status,
    summary: browserAudit.summary,
    detail: `${browserAudit.aiSummary}. ${browserAudit.browsersFound.length ? `Profiles checked: ${browserAudit.browsersFound.join(', ')}.` : 'No Chrome, Edge, Brave, Chromium, Vivaldi, Arc or Firefox profile was found.'} Extensions with all-site access can read page content; AI assistants add another layer of exposure.`,
    remediation: browserAudit.status === 'pass'
      ? ''
      : 'Review the flagged extensions in AI Peek Guard. Remove ones you do not use and restrict each extension to specific sites in your browser settings.',
    evidence: {
      browsersChecked: browserAudit.browsersChecked,
      extensionCount: browserAudit.extensions.length,
      high: browserAudit.extensions.filter((e) => e.risk === 'high').length,
      medium: browserAudit.extensions.filter((e) => e.risk === 'medium').length,
      aiCount: browserAudit.aiCount,
      aiAllSitesCount: browserAudit.aiAllSitesCount
    }
  });

  await progress('browser-compromise', 'Checking for browser compromise indicators');
  const browserCompromise = buildBrowserCompromiseReport({ platform, home, env });
  addCheck({
    id: 'browser-compromise',
    name: 'Browser Compromise Audit',
    weight: 10,
    status: browserCompromise.status,
    summary: browserCompromise.summary,
    detail: browserCompromise.detail,
    remediation: browserCompromise.status === 'pass'
      ? 'No browser compromise indicators detected.'
      : 'Review the flagged items above. Remove suspicious extensions, reset browser policies, and restore default settings.',
    evidence: browserCompromise.evidence
  });

  await progress('files', mode === 'full' ? 'Scanning home folder' : 'Scanning downloads, desktop and temp');
  if (Array.isArray(options.targets)) {
    fileScan = await scanFileTargets({
      targets: options.targets,
      maxFiles: options.maxFiles ?? 3000,
      maxDepth: options.maxDepth ?? 5,
      timeBudgetMs: options.timeBudgetMs ?? 15_000,
      signatures: options.signatures,
      tmpDir: options.tmpDir || tmpDir,
      onProgress: (info) => progress('files', `Scanning files (${info.filesScanned} checked)`)
    });
  } else if (mode === 'full') {
    fileScan = await scanFileTargets({
      targets: [{ path: home }],
      maxFiles: options.maxFiles ?? 15000,
      maxDepth: options.maxDepth ?? 8,
      timeBudgetMs: options.timeBudgetMs ?? 60_000,
      signatures: options.signatures,
      tmpDir,
      onProgress: (info) => progress('files', `Scanning home folder (${info.filesScanned} checked)`)
    });
  } else {
    const targets = [
      path.join(home, 'Downloads'),
      path.join(home, 'Desktop'),
      tmpDir
    ];
    fileScan = await scanFileTargets({
      targets: [...new Set(targets)],
      maxFiles: options.maxFiles ?? 3000,
      maxDepth: options.maxDepth ?? 5,
      timeBudgetMs: options.timeBudgetMs ?? 15_000,
      signatures: options.signatures,
      tmpDir,
      onProgress: (info) => progress('files', `Scanning files (${info.filesScanned} checked)`)
    });
  }
  addCheck({
    id: 'file-scan',
    name: 'Malware & Spyware Triage',
    weight: 16,
    status: fileScan.status,
    summary: fileScan.summary,
    detail: `${fileScan.detail}${fileScan.truncated ? ' The scan hit its time or file limit, so coverage was partial.' : ''}`,
    remediation: fileScan.remediation,
    evidence: {
      scannedFiles: fileScan.scannedFiles,
      high: fileScan.highCount,
      medium: fileScan.mediumCount,
      truncated: fileScan.truncated
    }
  });

  await progress('hosts', 'Checking hosts file');
  const hosts = await checkHostsFile(platform);
  addCheck({
    id: 'hosts-file',
    name: 'Hosts File Integrity',
    weight: 6,
    status: hosts.status,
    summary: hosts.summary,
    detail: hosts.detail,
    remediation: hosts.remediation
  });

  await progress('integrity', 'Checking kernel/firmware integrity');
  const integrity = await checkKernelFirmwareIntegrity({ platform, runner, fsRoot: '' });
  addCheck({
    id: 'kernel-firmware-integrity',
    name: 'Kernel & Firmware Integrity',
    weight: 10,
    status: integrity.status,
    summary: integrity.summary,
    detail: integrity.detail,
    remediation: integrity.remediation,
    evidence: integrity.evidence
  });

  await progress('score', 'Scoring your posture');
  const weightTotal = checks.reduce((sum, check) => sum + check.weight, 0);
  const earned = checks.reduce((sum, check) => {
    if (check.status === 'pass') return sum + check.weight;
    if (check.status === 'warn' || check.status === 'unknown') return sum + check.weight * 0.5;
    return sum;
  }, 0);
  const scoreValue = Math.round((earned / weightTotal) * 100);
  const grade = gradeFor(scoreValue);

  const counts = {
    pass: checks.filter((c) => c.status === 'pass').length,
    warn: checks.filter((c) => c.status === 'warn').length,
    fail: checks.filter((c) => c.status === 'fail').length,
    unknown: checks.filter((c) => c.status === 'unknown').length
  };
  const findings = checks
    .filter((check) => check.status === 'fail' || check.status === 'warn')
    .map((check) => ({
      id: check.id,
      checkId: check.id,
      title: check.summary,
      detail: check.detail,
      remediation: check.remediation,
      severity: check.severity,
      status: check.status
    }));

  const finishedAt = nowIso();
  return {
    id: randomId('scan'),
    version: VERSION,
    mode,
    startedAt,
    finishedAt,
    durationMs: Date.now() - started,
    platform: platformInfo,
    extensionConnected,
    score: { value: scoreValue, ...grade },
    summary: {
      checks: checks.length,
      ...counts,
      highFindings: checks.filter((c) => c.severity === 'high').length,
      mediumFindings: checks.filter((c) => c.severity === 'medium').length,
      filesScanned: fileScan.scannedFiles
    },
    checks,
    findings,
    fileScan,
    browserAudit,
    ports,
    startup
  };
}

/** Read system DNS configuration from /etc/resolv.conf or equivalent. */
export async function checkSecureDNS(platform = process.platform) {
  if (platform === 'darwin') {
    // On macOS, check /etc/resolv.conf for known DNS servers
    // and whether using Cloudflare/Google DNS vs ISP defaults
    const res = await run('cat', ['/etc/resolv.conf'], { timeout: 2000 });
    if (res.missing) {
      return {
        status: 'unknown',
        summary: 'Could not read DNS configuration',
        detail: 'Could not read /etc/resolv.conf.',
        remediation: 'Check System Settings → Network → DNS or contact your network administrator.'
      };
    }
    const dnsServers = res.stdout.match(/nameserver\s+([^\s]+)/gi);
    if (!dnsServers || dnsServers.length === 0) {
      return {
        status: 'unknown',
        summary: 'No nameservers found in resolv.conf',
        detail: 'No DNS servers configured.',
        remediation: 'Configure DNS servers in System Settings → Network → DNS.'
      };
    }
    const secureServers = ['1.1.1.1', '1.1.1.2', '8.8.8.8', '9.9.9.9'].some((s) =>
      dnsServers.some((d) => d.includes(s))
    );
    if (secureServers) {
      return {
        status: 'pass',
        summary: 'Secure DNS servers detected',
        detail: 'System using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS.',
        remediation: ''
      };
    }
    return {
      status: 'warn',
      summary: 'Using ISP DNS servers',
      detail: 'System is using DNS servers provided by your Internet Service Provider.',
      remediation: 'Consider using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS for improved privacy.'
    };
  }
  if (platform === 'linux') {
    const res = await run('resolvectl', ['status'], { timeout: 3000 });
    if (res.missing) {
      // Fall back to /etc/resolv.conf
      const res2 = await run('cat', ['/etc/resolv.conf'], { timeout: 2000 });
      if (res2.missing) {
        return {
          status: 'unknown',
          summary: 'Could not determine DNS configuration',
          detail: 'Neither resolvectl nor /etc/resolv.conf is available.',
          remediation: 'Check your network configuration.'
        };
      }
      const dnsServers = res2.stdout.match(/nameserver\s+([^\s]+)/gi);
      if (!dnsServers || dnsServers.length === 0) {
        return {
          status: 'unknown',
          summary: 'No nameservers found in resolv.conf',
          detail: 'No DNS servers configured.',
          remediation: 'Configure DNS servers in /etc/resolv.conf.'
        };
      }
      const secureServers = ['1.1.1.1', '1.1.1.2', '8.8.8.8', '9.9.9.9'].some((s) =>
        dnsServers.some((d) => d.includes(s))
      );
      if (secureServers) {
        return {
          status: 'pass',
          summary: 'Secure DNS servers detected',
          detail: 'System using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS.',
          remediation: ''
        };
      }
      return {
        status: 'warn',
        summary: 'Using ISP DNS servers',
        detail: 'System is using DNS servers provided by your Internet Service Provider.',
        remediation: 'Consider using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS for improved privacy.'
      };
    }
    // resolvectl available
    const dnsLine = res.stdout.match(/DNS Servers: (.+)/);
    if (dnsLine) {
      const dnsServers = dnsLine[1].split(',').map((s) => s.trim());
      const secureServers = ['1.1.1.1', '1.1.1.2', '8.8.8.8', '9.9.9.9'].some((s) =>
        dnsServers.some((d) => d.includes(s))
      );
      if (secureServers) {
        return {
          status: 'pass',
          summary: 'Secure DNS servers detected',
          detail: 'System using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS.',
          remediation: ''
        };
      }
    }
    return {
      status: 'warn',
      summary: 'DNS configuration via systemd-resolved',
      detail: 'System DNS configured but not identified as secure.',
      remediation: 'Consider switching to Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS.'
    };
  }
  if (platform === 'win32') {
    // On Windows, check via ipconfig /all
    const res = await run('ipconfig', ['/all'], { timeout: 8000 });
    if (res.missing) {
      return {
        status: 'unknown',
        summary: 'Could not read DNS configuration',
        detail: 'ipconfig not available.',
        remediation: 'Check Network and Sharing Center → Adapter Settings → IPv4 DNS.'
      };
    }
    const dnsServers = res.stdout.match(/DNS Servers\.\s+\(\[\d+\.\d+\.\d+\.\d+\]\)\s+([^\s]+)/gi);
    if (!dnsServers || dnsServers.length === 0) {
      return {
        status: 'unknown',
        summary: 'No DNS servers found',
        detail: 'No DNS servers configured.',
        remediation: 'Set DNS servers in Network Adapter Settings.'
      };
    }
    const secureServers = ['1.1.1.1', '1.1.1.2', '8.8.8.8', '9.9.9.9'].some((s) =>
      dnsServers.some((d) => d.includes(s))
    );
    if (secureServers) {
      return {
        status: 'pass',
        summary: 'Secure DNS servers detected',
        detail: 'System using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS.',
        remediation: ''
      };
    }
    return {
      status: 'warn',
      summary: 'Using ISP DNS servers',
      detail: 'System is using DNS servers provided by your Internet Service Provider.',
      remediation: 'Consider using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS for improved privacy.'
    };
  }
  return {
    status: 'unknown',
    summary: 'DNS check not implemented for this platform',
    detail: `DNS security check is not implemented for ${platform}.`,
    remediation: 'Check your DNS settings manually.'
  };
}
