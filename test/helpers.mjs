import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export async function makeTempDir(prefix = 'matrix-protector-test-') {
  return fsp.mkdtemp(path.join(os.tmpdir(), prefix));
}

export async function removeDir(dir) {
  if (dir) await fsp.rm(dir, { recursive: true, force: true });
}

export async function writeFile(file, content, mode) {
  await fsp.mkdir(path.dirname(file), { recursive: true });
  await fsp.writeFile(file, content, mode === undefined ? undefined : { mode });
}

export function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export async function waitFor(predicate, { timeout = 3000, interval = 10 } = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
  throw new Error('waitFor timed out');
}

function gradeFor(value) {
  if (value >= 90) return { grade: 'A', label: 'Strong posture' };
  if (value >= 75) return { grade: 'B', label: 'Good posture' };
  if (value >= 60) return { grade: 'C', label: 'Needs attention' };
  if (value >= 40) return { grade: 'D', label: 'At risk' };
  return { grade: 'F', label: 'Act now' };
}

/** Build a well-formed scan report for tests that stub the scanner. */
export function makeFakeReport({
  mode = 'quick',
  value = 88,
  extensionConnected = false,
  findings = null,
  browserAudit = null
} = {}) {
  const effectiveFindings = findings ?? [
    {
      id: 'network-exposure',
      checkId: 'network-exposure',
      title: 'Network Exposure',
      detail: '2 listening services reachable beyond this device.',
      remediation: 'Stop services you do not need and bind dev servers to 127.0.0.1.',
      severity: 'medium',
      status: 'warn'
    }
  ];
  const grade = gradeFor(value);
  const fileScan = {
    status: 'pass',
    summary: '12 files checked, nothing suspicious matched',
    detail: 'Hash lookup, filename deception rules and script heuristics.',
    remediation: '',
    targets: [],
    scannedFiles: 12,
    findings: [],
    highCount: 0,
    mediumCount: 0,
    findingLimitHit: false,
    truncated: false,
    truncationReason: '',
    skippedLarge: 0,
    bytesHashed: 0,
    bytesReadForContent: 0,
    durationMs: 3
  };
  const checks = [
    {
      id: 'browser-shield',
      name: 'Browser Shield',
      weight: 12,
      status: extensionConnected ? 'pass' : 'warn',
      summary: extensionConnected ? 'Browser Shield is connected' : 'Browser Shield is not connected',
      detail: '',
      remediation: extensionConnected ? '' : 'Load the bundled extension in your browser.',
      severity: extensionConnected ? null : 'medium'
    },
    {
      id: 'network-exposure',
      name: 'Network Exposure',
      weight: 10,
      status: effectiveFindings.some((f) => f.checkId === 'network-exposure') ? 'warn' : 'pass',
      summary: effectiveFindings.some((f) => f.checkId === 'network-exposure')
        ? '2 listening services reachable beyond this device'
        : 'No network-exposed listening services found',
      detail: 'Listening TCP sockets inspected.',
      remediation: effectiveFindings.some((f) => f.checkId === 'network-exposure') ? 'Stop unused services.' : '',
      severity: effectiveFindings.some((f) => f.checkId === 'network-exposure') ? 'medium' : null
    },
    {
      id: 'file-scan',
      name: 'Malware & Spyware Triage',
      weight: 16,
      status: 'pass',
      summary: fileScan.summary,
      detail: fileScan.detail,
      remediation: '',
      severity: null
    },
    {
      id: 'kernel-firmware-integrity',
      name: 'Kernel & Firmware Integrity',
      weight: 10,
      status: 'warn',
      summary: 'Kernel and firmware integrity could not be verified',
      detail: 'Check your OS boot security settings manually.',
      remediation: 'Review your kernel lockdown mode, Secure Boot settings, and loaded kernel extensions.',
      severity: 'info'
    },
    {
      id: 'browser-compromise',
      name: 'Browser Compromise Audit',
      weight: 10,
      status: 'pass',
      summary: 'No browser compromise indicators detected',
      detail: 'No suspicious policies, sideloading, or risky policies detected.',
      remediation: '',
      severity: null
    }
  ];
  // Note: makeFakeReport now has 5 checks (added kernel-firmware-integrity and browser-compromise).
  // Bot test expectations below have been updated to match.
  const audit = browserAudit ?? {
    browsersFound: ['Chrome'],
    browsersChecked: 1,
    extensions: [],
    byBrowser: { Chrome: 0 },
    summary: '1 browser found, no extensions installed',
    status: 'pass',
    aiCount: 0,
    aiAllSitesCount: 0,
    aiSummary: 'No AI-capable extensions spotted in your browser profiles'
  };
  const now = new Date().toISOString();
  return {
    id: `scan_fake_${mode}_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
    version: '1.0.0',
    mode,
    startedAt: now,
    finishedAt: now,
    durationMs: 5,
    platform: { platform: 'test', release: 'test', arch: 'test' },
    extensionConnected,
    score: { value, ...grade },
    summary: {
      checks: checks.length,
      pass: checks.filter((c) => c.status === 'pass').length,
      warn: checks.filter((c) => c.status === 'warn').length,
      fail: checks.filter((c) => c.status === 'fail').length,
      unknown: checks.filter((c) => c.status === 'unknown').length,
      highFindings: effectiveFindings.filter((f) => f.severity === 'high').length,
      mediumFindings: effectiveFindings.filter((f) => f.severity === 'medium').length,
      filesScanned: fileScan.scannedFiles
    },
    checks,
    findings: effectiveFindings,
    fileScan,
    browserAudit: audit,
    ports: { status: 'ok', total: 0, publicCount: 0, loopbackCount: 0, ports: [] },
    startup: { count: 0, suspiciousCount: 0, items: [] }
  };
}
