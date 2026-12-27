import fsp from 'node:fs/promises';
import path from 'node:path';
import { run } from './system.js';

/**
 * Kernel and firmware integrity checks.
 *
 * These read local indicators that do not require elevation: macOS SIP /
 * authenticated root / loaded third-party kexts, Linux kernel taint, lockdown
 * and Secure Boot variables, and Windows Secure Boot / BCD / Device Guard.
 * They can expose tampering or weak boot settings, but a clean result is not
 * proof that a kernel, bootloader or firmware is uncompromised.
 */

const LINUX_TAINT_FLAGS = Object.freeze([
  { bit: 0, code: 'G/P', label: 'Proprietary kernel module was loaded', risk: 'high' },
  { bit: 1, code: 'F', label: 'Kernel module was force-loaded', risk: 'high' },
  { bit: 2, code: 'S', label: 'Kernel is running on an out-of-specification system', risk: 'medium' },
  { bit: 3, code: 'R', label: 'Kernel module was force-unloaded', risk: 'high' },
  { bit: 4, code: 'M', label: 'Processor reported a machine-check exception', risk: 'medium' },
  { bit: 5, code: 'B', label: 'Bad page was referenced', risk: 'medium' },
  { bit: 6, code: 'U', label: 'Taint was requested by a userspace application', risk: 'low' },
  { bit: 7, code: 'D', label: 'Kernel oops or BUG occurred', risk: 'high' },
  { bit: 8, code: 'A', label: 'ACPI table was overridden by the user', risk: 'low' },
  { bit: 9, code: 'W', label: 'Kernel issued a warning', risk: 'low' },
  { bit: 10, code: 'C', label: 'Staging driver was loaded', risk: 'low' },
  { bit: 11, code: 'I', label: 'Workaround for a platform-firmware bug was applied', risk: 'low' },
  { bit: 12, code: 'O', label: 'Out-of-tree kernel module was loaded', risk: 'high' },
  { bit: 13, code: 'E', label: 'Unsigned kernel module was loaded', risk: 'high' },
  { bit: 14, code: 'L', label: 'Soft lockup occurred', risk: 'medium' },
  { bit: 15, code: 'K', label: 'Kernel was live-patched', risk: 'low' },
  { bit: 16, code: 'X', label: 'Auxiliary distribution taint is set', risk: 'low' },
  { bit: 17, code: 'T', label: 'Kernel was built with the struct-randomization plugin', risk: 'low' },
  { bit: 18, code: 'N', label: 'An in-kernel test was run', risk: 'low' },
  { bit: 19, code: 'J', label: 'Userspace used a mutating fwctl debug operation', risk: 'low' }
]);

/** Decode the bitmask from /proc/sys/kernel/tainted (Linux kernel docs). */
export function decodeLinuxTaint(input) {
  const text = String(input ?? '').trim();
  if (!/^\d+$/.test(text)) {
    return { value: null, flags: [], notable: [], unknownBits: [] };
  }
  const value = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(value) || value < 0) {
    return { value: null, flags: [], notable: [], unknownBits: [] };
  }
  const flags = [];
  const unknownBits = [];
  for (let bit = 0; bit < 32; bit += 1) {
    if ((value & 2 ** bit) === 0) continue;
    const known = LINUX_TAINT_FLAGS.find((flag) => flag.bit === bit);
    if (known) flags.push({ ...known });
    else unknownBits.push(bit);
  }
  return {
    value,
    flags,
    notable: flags.filter((flag) => flag.risk !== 'low'),
    unknownBits
  };
}

/** Parse /sys/kernel/security/lockdown, where the active mode is bracketed. */
export function parseLockdownMode(text) {
  const value = String(text ?? '');
  const bracketed = value.match(/\[([^\]]+)\]/);
  const candidate = (bracketed ? bracketed[1] : value).trim().toLowerCase();
  if (!candidate) return null;
  if (candidate.includes('confidentiality')) return 'confidentiality';
  if (candidate.includes('integrity')) return 'integrity';
  if (candidate === 'none' || candidate.includes('none')) return 'none';
  return null;
}

/**
 * Parse the UEFI SecureBoot efivar. The file starts with 4 attribute bytes and
 * the value byte follows. A plain-text "0"/"1" fixture is accepted for tests.
 */
export function parseEfiSecureBoot(input) {
  if (input === null || input === undefined) return null;
  const raw = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  const trimmed = raw.toString('utf8').trim();
  if (raw.length <= 2 && (trimmed === '0' || trimmed === '1')) return trimmed === '1';
  if (raw.length >= 5) {
    if (raw[4] === 1) return true;
    if (raw[4] === 0) return false;
  }
  return null;
}

function signal(id, label, status, detail) {
  return { id, label, status, detail };
}

function joinDetails(signals) {
  return signals
    .filter((item) => item.detail)
    .map((item) => `${item.label}: ${item.detail}`)
    .join(' ');
}

function summarizeIssues(issues, fallback) {
  if (!issues.length) return fallback;
  const head = issues.slice(0, 2).map((item) => item.summary).join('; ');
  return issues.length > 2 ? `${head} (+${issues.length - 2} more)` : head;
}

/* ------------------------------------------------------------------ */
/* Linux                                                              */
/* ------------------------------------------------------------------ */

export function evaluateLinuxIntegrity({ taintText = null, lockdownText = null, secureBoot = null } = {}) {
  const signals = [];
  const issues = [];
  const taint = taintText === null || taintText === undefined
    ? { value: null, flags: [], notable: [], unknownBits: [] }
    : decodeLinuxTaint(taintText);

  if (taint.value === null) {
    signals.push(signal('kernel-taint', 'Kernel taint', 'unknown', '/proc/sys/kernel/tainted could not be read.'));
  } else if (taint.notable.length) {
    const labels = taint.notable.map((flag) => `${flag.label} (bit ${flag.bit})`).join('; ');
    signals.push(signal('kernel-taint', 'Kernel taint', 'warn', `Tainted with value ${taint.value}: ${labels}.`));
    issues.push({ status: 'warn', summary: `Kernel reports ${taint.notable.length} security-relevant taint flag${taint.notable.length === 1 ? '' : 's'}` });
  } else {
    const extra = taint.flags.length
      ? ` Low-risk flags: ${taint.flags.map((flag) => `${flag.label} (bit ${flag.bit})`).join('; ')}.`
      : '';
    signals.push(signal('kernel-taint', 'Kernel taint', 'pass', `Kernel taint is ${taint.value}; no security-relevant flags are set.${extra}`));
  }

  const lockdown = parseLockdownMode(lockdownText);
  if (lockdown === null) {
    signals.push(signal('kernel-lockdown', 'Kernel lockdown', 'unknown', 'Kernel lockdown mode could not be read (the securityfs file is often unavailable in containers or minimal kernels).'));
  } else if (lockdown === 'none') {
    signals.push(signal('kernel-lockdown', 'Kernel lockdown', 'warn', 'Kernel lockdown is set to none.'));
    issues.push({ status: 'warn', summary: 'Kernel lockdown is off' });
  } else {
    signals.push(signal('kernel-lockdown', 'Kernel lockdown', 'pass', `Kernel lockdown is active (${lockdown}).`));
  }

  if (secureBoot === null || secureBoot === undefined) {
    signals.push(signal('secure-boot', 'UEFI Secure Boot', 'unknown', 'Secure Boot state was not exposed by firmware variables on this system.'));
  } else if (secureBoot === true) {
    signals.push(signal('secure-boot', 'UEFI Secure Boot', 'pass', 'Firmware reports Secure Boot enabled.'));
  } else {
    signals.push(signal('secure-boot', 'UEFI Secure Boot', 'warn', 'Firmware reports Secure Boot disabled.'));
    issues.push({ status: 'warn', summary: 'UEFI Secure Boot is off' });
  }

  const verified = [taint.value !== null, lockdown !== null, typeof secureBoot === 'boolean'].filter(Boolean).length;
  const status = issues.length ? 'warn' : verified ? 'pass' : 'unknown';
  const cleanSummary = lockdown !== null && typeof secureBoot === 'boolean'
    ? 'Kernel taint is clean and boot protections look intact'
    : taint.value !== null && taint.notable.length === 0
      ? 'Kernel taint is clean; some boot protections could not be verified'
      : 'Linux kernel integrity could not be verified';

  const remediationParts = [];
  if (taint.notable.length) {
    remediationParts.push('Review loaded modules with `lsmod`, remove unsigned, out-of-tree or forced modules you did not intend to load, then reboot. Taint can come from legitimate drivers; it is not proof of compromise.');
  }
  if (lockdown === 'none') {
    remediationParts.push('Consider enabling kernel lockdown with the boot parameter `lockdown=integrity` (follow your distribution’s guidance).');
  }
  if (secureBoot === false) {
    remediationParts.push('Enable UEFI Secure Boot in firmware setup if your OS installation supports it.');
  }

  return {
    status,
    summary: summarizeIssues(issues, cleanSummary),
    detail: `Linux kernel and boot indicators. ${joinDetails(signals)}`,
    remediation: remediationParts.join(' '),
    signals,
    evidence: {
      kernel: 'linux',
      taintValue: taint.value,
      taintCodes: taint.flags.map((flag) => flag.code).join(''),
      taintFlags: taint.flags.map((flag) => flag.label),
      unknownTaintBits: taint.unknownBits,
      lockdown,
      secureBoot
    }
  };
}

/* ------------------------------------------------------------------ */
/* macOS                                                              */
/* ------------------------------------------------------------------ */

export function parseCsrutilStatus(text) {
  const match = String(text ?? '').match(/\b(enabled|disabled)\b/i);
  return match ? match[1].toLowerCase() : null;
}

/** Loaded kernel extension bundle identifiers from `kmutil showloaded`. */
export function parseLoadedKernelExtensions(output) {
  const ids = new Set();
  for (const line of String(output ?? '').split(/\r?\n/)) {
    const match = line.match(/^\s*\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+\(/);
    if (match) ids.add(match[1]);
  }
  return { ids: [...ids], thirdParty: [...ids].filter((id) => !/^com\.apple\./i.test(id)) };
}

/** Active third-party system extensions from `systemextensionsctl list`. */
export function parseSystemExtensions(output) {
  const text = String(output ?? '');
  if (!text.trim()) return { active: null, ids: [] };
  const ids = [];
  for (const line of text.split(/\r?\n/)) {
    if (!/\[[^\]]*activated[^\]]*enabled[^\]]*\]/i.test(line) && !/\[[^\]]*enabled[^\]]*activated[^\]]*\]/i.test(line)) continue;
    const match = line.match(/([a-z0-9][a-z0-9._-]*\.[a-z0-9][a-z0-9._-]*)\s+\(/i);
    if (match && !ids.includes(match[1])) ids.push(match[1]);
    else if (!match) ids.push('unnamed system extension');
  }
  if (ids.length) return { active: ids.length, ids };
  if (/^\s*0 extension\(s\)/im.test(text)) return { active: 0, ids: [] };
  return { active: null, ids: [] };
}

const DANGEROUS_BOOT_ARGS = [
  { re: /\bkext-dev-mode=1\b/i, label: 'kext-dev-mode=1' },
  { re: /\bamfi_get_out_of_my_way(?:=1)?\b/i, label: 'amfi_get_out_of_my_way' },
  { re: /\bcs_enforcement_disable(?:=1)?\b/i, label: 'cs_enforcement_disable' },
  { re: /\bcs_allow_invalid\b/i, label: 'cs_allow_invalid' },
  { re: /\bamfi=0x80\b/i, label: 'amfi=0x80' }
];

export function parseDangerousBootArgs(text) {
  const value = String(text ?? '');
  return DANGEROUS_BOOT_ARGS.filter((entry) => entry.re.test(value)).map((entry) => entry.label);
}

/** Best-effort parse of `bputil -d`; it normally needs root, so null is common. */
export function parseBputilSecurityMode(text) {
  const value = String(text ?? '');
  const match = value.match(/(?:current\s+)?security\s+mode\s*:\s*([^\r\n]+)/i);
  if (!match) return null;
  const mode = match[1].trim().toLowerCase();
  if (mode.includes('full')) return 'full';
  if (mode.includes('reduced')) return 'reduced';
  if (mode.includes('permissive')) return 'permissive';
  return null;
}

export function evaluateMacIntegrity({
  sip = null,
  authenticatedRoot = null,
  loadedExtensions = null,
  systemExtensions = null,
  bootArgs = [],
  securityMode = null
} = {}) {
  const signals = [];
  const issues = [];

  if (sip === 'enabled') {
    signals.push(signal('sip', 'System Integrity Protection', 'pass', 'SIP is enabled.'));
  } else if (sip === 'disabled') {
    signals.push(signal('sip', 'System Integrity Protection', 'fail', 'SIP is disabled.'));
    issues.push({ status: 'fail', summary: 'System Integrity Protection (SIP) is disabled' });
  } else {
    signals.push(signal('sip', 'System Integrity Protection', 'unknown', 'SIP status could not be read.'));
  }

  if (authenticatedRoot === 'enabled') {
    signals.push(signal('authenticated-root', 'Authenticated root', 'pass', 'Authenticated root is enabled.'));
  } else if (authenticatedRoot === 'disabled') {
    signals.push(signal('authenticated-root', 'Authenticated root', 'fail', 'Authenticated root is disabled.'));
    issues.push({ status: 'fail', summary: 'Authenticated root is disabled' });
  } else {
    signals.push(signal('authenticated-root', 'Authenticated root', 'unknown', 'Authenticated root status could not be read (it may not be supported on this Mac).'));
  }

  if (loadedExtensions === null || loadedExtensions === undefined) {
    signals.push(signal('kernel-extensions', 'Loaded kernel extensions', 'unknown', 'Loaded kernel extensions could not be listed.'));
  } else if (loadedExtensions.thirdParty.length) {
    const list = loadedExtensions.thirdParty.slice(0, 6).join(', ');
    const more = loadedExtensions.thirdParty.length > 6 ? `, +${loadedExtensions.thirdParty.length - 6} more` : '';
    signals.push(signal('kernel-extensions', 'Loaded kernel extensions', 'warn', `Third-party kernel extensions loaded: ${list}${more}.`));
    issues.push({ status: 'warn', summary: `${loadedExtensions.thirdParty.length} third-party kernel extension${loadedExtensions.thirdParty.length === 1 ? '' : 's'} loaded` });
  } else {
    signals.push(signal('kernel-extensions', 'Loaded kernel extensions', 'pass', `Only Apple kernel extensions are loaded (${loadedExtensions.ids.length} total).`));
  }

  if (systemExtensions === null || systemExtensions === undefined || systemExtensions.active === null) {
    signals.push(signal('system-extensions', 'System extensions', 'unknown', 'Active third-party system extensions could not be listed.'));
  } else if (systemExtensions.active > 0) {
    const list = systemExtensions.ids.slice(0, 4).join(', ');
    signals.push(signal('system-extensions', 'System extensions', 'warn', `${systemExtensions.active} third-party system extension${systemExtensions.active === 1 ? '' : 's'} active${list ? `: ${list}` : ''}.`));
    issues.push({ status: 'warn', summary: `${systemExtensions.active} third-party system extension${systemExtensions.active === 1 ? '' : 's'} active` });
  } else {
    signals.push(signal('system-extensions', 'System extensions', 'pass', 'No active third-party system extensions reported.'));
  }

  if (Array.isArray(bootArgs) && bootArgs.length) {
    signals.push(signal('boot-args', 'macOS boot arguments', 'fail', `Unsafe boot arguments are set: ${bootArgs.join(', ')}.`));
    issues.push({ status: 'fail', summary: 'Unsafe macOS boot arguments are set' });
  } else {
    signals.push(signal('boot-args', 'macOS boot arguments', 'pass', 'No known unsafe boot arguments are set.'));
  }

  if (securityMode === 'full') {
    signals.push(signal('boot-security', 'Boot security policy', 'pass', 'Boot security mode reports Full Security.'));
  } else if (securityMode === 'reduced' || securityMode === 'permissive') {
    signals.push(signal('boot-security', 'Boot security policy', 'warn', `Boot security mode reports ${securityMode} security.`));
    issues.push({ status: 'warn', summary: `Boot security is set to ${securityMode}` });
  } else {
    signals.push(signal('boot-security', 'Boot security policy', 'unknown', 'Boot security mode could not be read (bputil usually needs root). Secure Boot on Apple Silicon was not verified.'));
  }

  const verifiedPass = signals.filter((item) => item.status === 'pass').length;
  const fail = issues.some((item) => item.status === 'fail');
  const status = fail ? 'fail' : issues.length ? 'warn' : verifiedPass >= 2 ? 'pass' : 'unknown';
  const cleanSummary = securityMode === 'full'
    ? 'Kernel and boot protections look intact'
    : 'SIP and core kernel protections look intact; boot security policy was partly unverified';

  const remediationParts = [];
  if (sip === 'disabled') remediationParts.push('Restart into macOS Recovery, open Terminal, run `csrutil enable`, then reboot.');
  if (authenticatedRoot === 'disabled') remediationParts.push('Re-enable authenticated root from Recovery (`csrutil authenticated-root enable`); investigate how it was disabled.');
  if (Array.isArray(bootArgs) && bootArgs.length) remediationParts.push('Review `nvram boot-args` and remove unsafe debugging flags (for example `sudo nvram -d boot-args`), then reboot.');
  if (loadedExtensions?.thirdParty?.length) remediationParts.push('Confirm you installed and trust each listed kernel extension; remove old ones with their uninstaller or `kmutil`.');
  if (systemExtensions?.active > 0) remediationParts.push('Open System Settings → General → Login Items & Extensions → Driver Extensions and remove anything you do not recognise.');
  if (securityMode === 'reduced' || securityMode === 'permissive') remediationParts.push('Open System Settings → Privacy & Security → Security and set Secure Boot to Full Security if you do not need reduced security.');

  return {
    status,
    summary: summarizeIssues(issues, cleanSummary),
    detail: `macOS kernel and boot integrity indicators. ${joinDetails(signals)}`,
    remediation: remediationParts.join(' '),
    signals,
    evidence: {
      kernel: 'darwin',
      sip,
      authenticatedRoot,
      thirdPartyKernelExtensions: loadedExtensions?.thirdParty ?? [],
      systemExtensionsActive: systemExtensions?.active ?? null,
      bootArgs: Array.isArray(bootArgs) ? [...bootArgs] : [],
      securityMode
    }
  };
}

async function safeRun(runner, command, args, options = { timeout: 5000 }) {
  try {
    const result = await runner(command, args, options);
    return result || { ok: false, stdout: '', stderr: '', missing: true };
  } catch (error) {
    return { ok: false, stdout: '', stderr: String(error?.message || error), missing: false };
  }
}

async function checkMacIntegrity(runner) {
  const [sipRes, rootRes, kextRes, sysExtRes, bootArgsRes, bputilRes] = await Promise.all([
    safeRun(runner, '/usr/bin/csrutil', ['status']),
    safeRun(runner, '/usr/bin/csrutil', ['authenticated-root', 'status']),
    safeRun(runner, '/usr/bin/kmutil', ['showloaded'], { timeout: 6000 }),
    safeRun(runner, '/usr/bin/systemextensionsctl', ['list'], { timeout: 5000 }),
    safeRun(runner, '/usr/sbin/nvram', ['boot-args'], { timeout: 4000 }),
    safeRun(runner, '/usr/bin/bputil', ['-d'], { timeout: 4000 })
  ]);

  const sip = parseCsrutilStatus(`${sipRes.stdout} ${sipRes.stderr}`);
  const authenticatedRoot = parseCsrutilStatus(`${rootRes.stdout} ${rootRes.stderr}`);

  let loadedExtensions = null;
  if (!kextRes.missing && kextRes.stdout) {
    const parsed = parseLoadedKernelExtensions(kextRes.stdout);
    if (parsed.ids.length) loadedExtensions = parsed;
  }

  let systemExtensions = null;
  if (!sysExtRes.missing && sysExtRes.stdout) {
    const parsed = parseSystemExtensions(sysExtRes.stdout);
    if (parsed.active !== null) systemExtensions = parsed;
  }

  // `nvram boot-args` exits non-zero when the variable is unset, which is clean.
  const bootArgsText = bootArgsRes.ok ? bootArgsRes.stdout : '';
  const bootArgs = parseDangerousBootArgs(bootArgsText);
  const securityMode = parseBputilSecurityMode(`${bputilRes.stdout} ${bputilRes.stderr}`);

  return evaluateMacIntegrity({
    sip,
    authenticatedRoot,
    loadedExtensions,
    systemExtensions,
    bootArgs,
    securityMode
  });
}

/* ------------------------------------------------------------------ */
/* Windows                                                            */
/* ------------------------------------------------------------------ */

export function parseWindowsSecureBoot(text) {
  const value = String(text ?? '').trim().toLowerCase();
  if (/^(?:true|secure boot(?: is)? enabled|enabled)$/.test(value)) return true;
  if (/^(?:false|secure boot(?: is)? disabled|disabled)$/.test(value)) return false;
  return null;
}

export function parseWindowsBcd(text) {
  const value = String(text ?? '');
  const read = (key) => {
    const match = value.match(new RegExp(`^\\s*${key}\\s+(Yes|No)\\b`, 'im'));
    return match ? /^yes$/i.test(match[1]) : null;
  };
  const testsigning = read('testsigning');
  const nointegritychecks = read('nointegritychecks');
  const disableelamdrivers = read('disableelamdrivers');
  const available = [testsigning, nointegritychecks, disableelamdrivers].some((entry) => entry !== null);
  return { available, testsigning, nointegritychecks, disableelamdrivers };
}

function toIntegerArray(value) {
  if (Array.isArray(value)) return value.map((entry) => Number(entry)).filter(Number.isInteger);
  if (value === null || value === undefined) return [];
  const number = Number(value);
  return Number.isInteger(number) ? [number] : [];
}

export function parseWindowsDeviceGuard(text) {
  const raw = String(text ?? '').trim();
  if (!raw) return null;
  let parsed;
  try {
    const start = raw.indexOf('{');
    const end = raw.lastIndexOf('}');
    if (start === -1 || end < start) return null;
    parsed = JSON.parse(raw.slice(start, end + 1));
  } catch {
    return null;
  }
  const data = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!data || typeof data !== 'object') return null;
  const vbsRaw = Number(data.VirtualizationBasedSecurityStatus);
  const vbsStatus = Number.isInteger(vbsRaw) ? vbsRaw : null;
  const ciRaw = Number(data.UsermodeCodeIntegrityPolicyEnforcementStatus ?? data.CodeIntegrityPolicyEnforcementStatus);
  const ciStatus = Number.isInteger(ciRaw) ? ciRaw : null;
  const running = toIntegerArray(data.SecurityServicesRunning);
  const configured = toIntegerArray(data.SecurityServicesConfigured);
  if (vbsStatus === null && ciStatus === null && !running.length && !configured.length) return null;
  return { vbsStatus, running, configured, ciStatus };
}

export function evaluateWindowsIntegrity({ secureBoot = null, bcd = null, deviceGuard = null } = {}) {
  const signals = [];
  const issues = [];

  if (secureBoot === true) {
    signals.push(signal('secure-boot', 'UEFI Secure Boot', 'pass', 'Firmware reports Secure Boot enabled.'));
  } else if (secureBoot === false) {
    signals.push(signal('secure-boot', 'UEFI Secure Boot', 'warn', 'Firmware reports Secure Boot disabled.'));
    issues.push({ status: 'warn', summary: 'UEFI Secure Boot is off' });
  } else {
    signals.push(signal('secure-boot', 'UEFI Secure Boot', 'unknown', 'Secure Boot state could not be read (legacy BIOS, VM or permission limit).'));
  }

  if (!bcd || bcd.available === false) {
    signals.push(signal('boot-config', 'Boot configuration', 'unknown', 'bcdedit test-signing or integrity flags could not be read (it may need an elevated prompt).'));
  } else if (bcd.nointegritychecks) {
    signals.push(signal('boot-config', 'Boot configuration', 'fail', 'Boot configuration disables kernel code-integrity checks (nointegritychecks).'));
    issues.push({ status: 'fail', summary: 'Kernel code-integrity checks are disabled in the boot configuration' });
  } else if (bcd.testsigning || bcd.disableelamdrivers) {
    const labels = [
      bcd.testsigning ? 'test signing is enabled' : '',
      bcd.disableelamdrivers ? 'early-launch antimalware drivers are disabled' : ''
    ].filter(Boolean).join('; ');
    signals.push(signal('boot-config', 'Boot configuration', 'warn', `Unsafe boot setting: ${labels}.`));
    issues.push({ status: 'warn', summary: `Boot configuration has a weakened integrity setting (${labels})` });
  } else {
    signals.push(signal('boot-config', 'Boot configuration', 'pass', 'No test-signing or integrity-disabling flags are set.'));
  }

  if (!deviceGuard) {
    signals.push(signal('device-guard', 'Device Guard / memory integrity', 'unknown', 'Windows Device Guard status could not be read.'));
  } else {
    if (deviceGuard.ciStatus === 2) {
      signals.push(signal('code-integrity', 'Code integrity policy', 'pass', 'Code-integrity policy enforcement reports enforced.'));
    } else if (deviceGuard.ciStatus === 1 || deviceGuard.ciStatus === 0) {
      signals.push(signal('code-integrity', 'Code integrity policy', 'warn', `Code-integrity policy enforcement is ${deviceGuard.ciStatus === 1 ? 'audit-only' : 'off'}.`));
      issues.push({ status: 'warn', summary: `Code-integrity policy is ${deviceGuard.ciStatus === 1 ? 'audit-only' : 'off'}` });
    }
    if (deviceGuard.running.includes(2)) {
      signals.push(signal('memory-integrity', 'Memory integrity (HVCI)', 'pass', 'Memory integrity is running.'));
    } else if (deviceGuard.vbsStatus === 2) {
      signals.push(signal('memory-integrity', 'Memory integrity (HVCI)', 'warn', 'VBS is running, but memory integrity (HVCI) is not in the running services list.'));
      issues.push({ status: 'warn', summary: 'Memory integrity (HVCI) is off' });
    } else if (deviceGuard.vbsStatus === 1) {
      signals.push(signal('memory-integrity', 'Memory integrity (HVCI)', 'warn', 'Virtualization-based security is enabled but not running.'));
      issues.push({ status: 'warn', summary: 'Virtualization-based security is enabled but not running' });
    } else if (deviceGuard.vbsStatus === 0) {
      signals.push(signal('memory-integrity', 'Memory integrity (HVCI)', 'warn', 'Virtualization-based security is off.'));
      issues.push({ status: 'warn', summary: 'Virtualization-based security and memory integrity are off' });
    } else {
      signals.push(signal('memory-integrity', 'Memory integrity (HVCI)', 'unknown', 'VBS/HVCI state could not be determined.'));
    }
  }

  const verified = signals.filter((item) => item.status !== 'unknown').length;
  const fail = issues.some((item) => item.status === 'fail');
  const status = fail ? 'fail' : issues.length ? 'warn' : verified ? 'pass' : 'unknown';
  const cleanSummary = signals.some((item) => item.status === 'unknown')
    ? 'No Windows kernel integrity red flags found; some protections were unverified'
    : 'Secure Boot, boot integrity flags and VBS protections look intact';

  const remediationParts = [];
  if (bcd?.nointegritychecks || bcd?.testsigning) remediationParts.push('Open an elevated Command Prompt, run `bcdedit /set nointegritychecks off` and `bcdedit /set testsigning off`, then reboot.');
  if (bcd?.testsigning) remediationParts.push('Disable test signing unless you are actively developing signed kernel drivers.');
  if (bcd?.disableelamdrivers) remediationParts.push('Re-enable early-launch antimalware drivers with `bcdedit /set disableelamdrivers no` if your security software needs them.');
  if (secureBoot === false) remediationParts.push('Enable UEFI Secure Boot in firmware setup if your Windows installation supports it.');
  if (deviceGuard && !deviceGuard.running.includes(2)) remediationParts.push('In Windows Security → Device security → Core isolation details, turn Memory integrity on if your hardware and drivers support it.');
  if (deviceGuard && (deviceGuard.ciStatus === 0 || deviceGuard.ciStatus === 1)) remediationParts.push('Check Windows Defender Application Control / Intune policy so code-integrity enforcement is on rather than audit-only.');

  return {
    status,
    summary: summarizeIssues(issues, cleanSummary),
    detail: `Windows kernel and boot integrity indicators. ${joinDetails(signals)}`,
    remediation: remediationParts.join(' '),
    signals,
    evidence: {
      kernel: 'win32',
      secureBoot,
      testsigning: bcd?.testsigning ?? null,
      nointegritychecks: bcd?.nointegritychecks ?? null,
      disableelamdrivers: bcd?.disableelamdrivers ?? null,
      vbsStatus: deviceGuard?.vbsStatus ?? null,
      securityServicesRunning: deviceGuard?.running ?? [],
      codeIntegrityStatus: deviceGuard?.ciStatus ?? null
    }
  };
}

async function checkWindowsIntegrity(runner) {
  const powershell = 'powershell.exe';
  const [secureBootRes, bcdRes, dgRes] = await Promise.all([
    safeRun(runner, powershell, ['-NoProfile', '-NonInteractive', '-Command', "try { (Confirm-SecureBootUEFI).ToString() } catch { 'Unavailable' }"], { timeout: 7000 }),
    safeRun(runner, 'bcdedit', ['/enum', '{current}'], { timeout: 5000 }),
    safeRun(runner, powershell, ['-NoProfile', '-NonInteractive', '-Command', 'Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root/Microsoft/Windows/DeviceGuard -ErrorAction SilentlyContinue | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning,SecurityServicesConfigured,UsermodeCodeIntegrityPolicyEnforcementStatus,CodeIntegrityPolicyEnforcementStatus | ConvertTo-Json -Compress'], { timeout: 7000 })
  ]);
  const secureBoot = parseWindowsSecureBoot(secureBootRes.stdout);
  const bcd = bcdRes.ok ? parseWindowsBcd(bcdRes.stdout) : { available: false, testsigning: null, nointegritychecks: null, disableelamdrivers: null };
  const deviceGuard = dgRes.ok ? parseWindowsDeviceGuard(dgRes.stdout) : null;
  return evaluateWindowsIntegrity({ secureBoot, bcd, deviceGuard });
}

/* ------------------------------------------------------------------ */
/* Filesystem probes for Linux                                       */
/* ------------------------------------------------------------------ */

function rootPath(fsRoot, absolute) {
  if (!fsRoot || fsRoot === path.sep) return absolute;
  return path.join(fsRoot, absolute.replace(/^[/\\]+/, ''));
}

async function readTextProbe(fsRoot, absolute, maxBytes = 64 * 1024) {
  try {
    const file = rootPath(fsRoot, absolute);
    const stat = await fsp.stat(file);
    if (!stat.isFile() || stat.size > maxBytes) return null;
    return await fsp.readFile(file, 'utf8');
  } catch {
    return null;
  }
}

async function readBufferProbe(fsRoot, absolute, maxBytes = 16 * 1024) {
  try {
    const file = rootPath(fsRoot, absolute);
    const stat = await fsp.stat(file);
    if (!stat.isFile() || stat.size > maxBytes) return null;
    return await fsp.readFile(file);
  } catch {
    return null;
  }
}

async function readLinuxSecureBoot(fsRoot) {
  const dir = rootPath(fsRoot, '/sys/firmware/efi/efivars');
  let names = [];
  try {
    names = await fsp.readdir(dir);
  } catch {
    names = [];
  }
  const name = names.find((entry) => entry.startsWith('SecureBoot-'));
  if (!name) return null;
  const buffer = await readBufferProbe(fsRoot, `/sys/firmware/efi/efivars/${name}`);
  return buffer ? parseEfiSecureBoot(buffer) : null;
}

/** Run kernel and firmware integrity probes for the current platform. */
export async function checkKernelFirmwareIntegrity({
  platform = process.platform,
  runner = run,
  fsRoot = '',
  env = process.env
} = {}) {
  void env;
  if (platform === 'linux') {
    const [taintText, lockdownText, secureBoot] = await Promise.all([
      readTextProbe(fsRoot, '/proc/sys/kernel/tainted'),
      readTextProbe(fsRoot, '/sys/kernel/security/lockdown'),
      readLinuxSecureBoot(fsRoot)
    ]);
    return evaluateLinuxIntegrity({ taintText, lockdownText, secureBoot });
  }
  if (platform === 'darwin') return checkMacIntegrity(runner);
  if (platform === 'win32') return checkWindowsIntegrity(runner);
  return {
    status: 'unknown',
    summary: `Kernel and firmware integrity checks are not implemented for ${platform}`,
    detail: '',
    remediation: 'Check your OS boot security settings manually.',
    signals: [],
    evidence: { kernel: platform }
  };
}

export { LINUX_TAINT_FLAGS };
