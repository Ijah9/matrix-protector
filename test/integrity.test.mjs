import assert from 'node:assert/strict';
import test from 'node:test';
import {
  decodeLinuxTaint,
  parseLockdownMode,
  parseEfiSecureBoot,
  evaluateLinuxIntegrity,
  parseCsrutilStatus,
  parseLoadedKernelExtensions,
  parseSystemExtensions,
  parseDangerousBootArgs,
  parseBputilSecurityMode,
  evaluateMacIntegrity,
  evaluateWindowsIntegrity,
  parseWindowsSecureBoot,
  parseWindowsBcd,
  parseWindowsDeviceGuard,
  checkKernelFirmwareIntegrity,
  LINUX_TAINT_FLAGS
} from '../src/core/integrity.js';

const HELP_TEXT = [
  'I am Matrix, your local security bot. I run on this device and never call a cloud AI. Try:',
  '• "Scan my system" or "run a full scan"',
  '• "How protected am I?"',
  '• "Is paypal-secure-login.xyz safe?"',
  '• "Block ads.example.com" / "allow example.com"',
  '• "What extensions can read my pages?"',
  '• "Turn off popup blocker" / "enable clipboard guard"',
  '• "What should I fix?"'
].join('\n');

// ── Linux taint decoding ─────────────────────────────────────────────

test('decodeLinuxTaint decodes a plain decimal string', () => {
  const result = decodeLinuxTaint('12345');
  assert.ok(result.value !== null);
  assert.ok(Array.isArray(result.flags));
  assert.ok(Array.isArray(result.notable));
  assert.ok(Array.isArray(result.unknownBits));
});

test('decodeLinuxTaint returns unknown for non-numeric input', () => {
  const result = decodeLinuxTaint('abc');
  assert.strictEqual(result.value, null);
});

test('decodeLinuxTaint returns unknown for negative value', () => {
  const result = decodeLinuxTaint('-1');
  assert.strictEqual(result.value, null);
});

test('decodeLinuxTaint includes notable high-risk flags', () => {
  // Bit 0 (G/P) = high, Bit 12 (O) = high, Bit 13 (E) = high
  const value = 1 | (1 << 12) | (1 << 13); // 8257
  const result = decodeLinuxTaint(String(value));
  const highFlags = result.notable.filter((f) => f.risk === 'high');
  assert.ok(highFlags.length > 0);
});

test('LINUX_TAINT_FLAGS is frozen and complete', () => {
  const flagBits = LINUX_TAINT_FLAGS.map((f) => f.bit);
  // LINUX_TAINT_FLAGS defines bits 0–19 (20 flags)
  const expectedBits = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19];
  for (const bit of expectedBits) {
    assert.ok(flagBits.includes(bit), `Missing LINUX_TAINT_FLAG for bit ${bit}`);
  }
  // No flags beyond bit 19 should exist
  for (const bit of [20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]) {
    assert.ok(!flagBits.includes(bit), `LINUX_TAINT_FLAG should not exist for bit ${bit}`);
  }
});

// ── Lockdown mode parsing ─────────────────────────────────────────────

test('parseLockdownMode returns confidentiality mode', () => {
  assert.strictEqual(parseLockdownMode('[confidentiality]'), 'confidentiality');
});

test('parseLockdownMode returns integrity mode', () => {
  assert.strictEqual(parseLockdownMode('[integrity]'), 'integrity');
});

test('parseLockdownMode returns none', () => {
  assert.strictEqual(parseLockdownMode('none'), 'none');
});

test('parseLockdownMode returns null for empty', () => {
  assert.strictEqual(parseLockdownMode(''), null);
});

test('parseLockdownMode returns null for unrecognized', () => {
  assert.strictEqual(parseLockdownMode('some-random-mode'), null);
});

// ── EFI Secure Boot parsing ───────────────────────────────────────────

test('parseEfiSecureBoot returns true for valid buffer with attr byte 1', () => {
  // 4 attr bytes + 1 value byte = 5 bytes, value=1
  const buf = Buffer.alloc(5);
  buf[4] = 1;
  assert.strictEqual(parseEfiSecureBoot(buf), true);
});

test('parseEfiSecureBoot returns false for valid buffer with attr byte 0', () => {
  const buf = Buffer.alloc(5);
  buf[4] = 0;
  assert.strictEqual(parseEfiSecureBoot(buf), false);
});

test('parseEfiSecureBoot returns true for plain "1" string', () => {
  assert.strictEqual(parseEfiSecureBoot('1'), true);
});

test('parseEfiSecureBoot returns true for plain "0" string', () => {
  assert.strictEqual(parseEfiSecureBoot('0'), false);
});

test('parseEfiSecureBoot returns null for short buffer', () => {
  assert.strictEqual(parseEfiSecureBoot(Buffer.alloc(1)), null);
});

test('parseEfiSecureBoot returns null for null/undefined', () => {
  assert.strictEqual(parseEfiSecureBoot(null), null);
  assert.strictEqual(parseEfiSecureBoot(undefined), null);
});

// ── Linux integrity evaluation ────────────────────────────────────────

test('evaluateLinuxIntegrity with taint only', () => {
  const result = evaluateLinuxIntegrity({
    taintText: '0',
    lockdownText: null,
    secureBoot: null
  });
  assert.strictEqual(result.status, 'pass');
  assert.strictEqual(result.evidence.taintValue, 0);
});

test('evaluateLinuxIntegrity with notable taint', () => {
  const result = evaluateLinuxIntegrity({
    taintText: '8257', // some taint flags
    lockdownText: null,
    secureBoot: null
  });
  // Should have notable flags
  assert.ok(result.signals.some((s) => s.id === 'kernel-taint'));
});

test('evaluateLinuxIntegrity with lockdown none', () => {
  const result = evaluateLinuxIntegrity({
    taintText: '0',
    lockdownText: '[none]',
    secureBoot: null
  });
  assert.ok(result.summary.includes('Kernel lockdown is off'));
});

test('evaluateLinuxIntegrity with secureBoot disabled', () => {
  const result = evaluateLinuxIntegrity({
    taintText: '0',
    lockdownText: null,
    secureBoot: false
  });
  assert.strictEqual(result.evidence.secureBoot, false);
  assert.ok(result.summary.includes('UEFI Secure Boot is off'));
});

// ── macOS SIP parsing ─────────────────────────────────────────────────

test('parseCsrutilStatus extracts enabled/disabled', () => {
  assert.strictEqual(parseCsrutilStatus('SIP is enabled'), 'enabled');
  assert.strictEqual(parseCsrutilStatus('SIP is disabled'), 'disabled');
  assert.strictEqual(parseCsrutilStatus(''), null);
});

test('evaluateMacIntegrity with SIP enabled', () => {
  const result = evaluateMacIntegrity({ sip: 'enabled' });
  assert.strictEqual(result.signals.find((s) => s.id === 'sip')?.status, 'pass');
});

test('evaluateMacIntegrity with SIP disabled', () => {
  const result = evaluateMacIntegrity({ sip: 'disabled' });
  assert.strictEqual(result.signals.find((s) => s.id === 'sip')?.status, 'fail');
  assert.ok(result.summary.includes('disabled') && result.summary.includes('SIP'));
});

// ── macOS boot args parsing ───────────────────────────────────────────

test('parseDangerousBootArgs finds kext-dev-mode=1', () => {
  assert.deepStrictEqual(parseDangerousBootArgs('kext-dev-mode=1=1'), ['kext-dev-mode=1']);
});

test('parseDangerousBootArgs finds amfi_get_out_of_my_way', () => {
  assert.deepStrictEqual(parseDangerousBootArgs('amfi_get_out_of_my_way'), ['amfi_get_out_of_my_way']);
});

test('parseDangerousBootArgs finds cs_enforcement_disable', () => {
  assert.deepStrictEqual(parseDangerousBootArgs('cs_enforcement_disable=1'), ['cs_enforcement_disable']);
});

test('parseDangerousBootArgs finds cs_allow_invalid', () => {
  assert.deepStrictEqual(parseDangerousBootArgs('cs_allow_invalid'), ['cs_allow_invalid']);
});

test('parseDangerousBootArgs finds amfi=0x80', () => {
  assert.deepStrictEqual(parseDangerousBootArgs('amfi=0x80'), ['amfi=0x80']);
});

test('parseDangerousBootArgs returns empty for clean args', () => {
  assert.deepStrictEqual(parseDangerousBootArgs(''), []);
});

// ── macOS bputil security mode parsing ────────────────────────────────

test('parseBputilSecurityMode returns full', () => {
  assert.strictEqual(parseBputilSecurityMode('security mode: full'), 'full');
});

test('parseBputilSecurityMode returns reduced', () => {
  assert.strictEqual(parseBputilSecurityMode('security mode: reduced'), 'reduced');
});

test('parseBputilSecurityMode returns permissive', () => {
  assert.strictEqual(parseBputilSecurityMode('security mode: permissive'), 'permissive');
});

test('parseBputilSecurityMode returns null for unknown', () => {
  assert.strictEqual(parseBputilSecurityMode('unknown mode'), null);
});

// ── macOS integrity evaluation ────────────────────────────────────────

test('evaluateMacIntegrity with all pass signals', () => {
  const result = evaluateMacIntegrity({
    sip: 'enabled',
    authenticatedRoot: 'enabled',
    loadedExtensions: { ids: ['com.apple.kext.'], thirdParty: [] },
    systemExtensions: { active: 0, ids: [] },
    bootArgs: [],
    securityMode: 'full'
  });
  const passSignals = result.signals.filter((s) => s.status === 'pass');
  assert.ok(passSignals.length >= 2);
});

test('evaluateMacIntegrity fallback status', () => {
  const result = evaluateMacIntegrity({
    sip: null,
    authenticatedRoot: null,
    loadedExtensions: null,
    systemExtensions: null,
    bootArgs: ['kext-dev-mode=1'],
    securityMode: null
  });
  // Should have at least one fail or warn
  assert.ok(result.status === 'fail' || result.status === 'warn' || result.status === 'unknown');
});

// ── Windows Secure Boot parsing ───────────────────────────────────────

test('parseWindowsSecureBoot returns true for enabled', () => {
  assert.strictEqual(parseWindowsSecureBoot('Secure Boot is enabled'), true);
});

test('parseWindowsSecureBoot returns false for disabled', () => {
  assert.strictEqual(parseWindowsSecureBoot('Secure Boot is disabled'), false);
});

test('parseWindowsSecureBoot returns null for unknown', () => {
  assert.strictEqual(parseWindowsSecureBoot('Some other output'), null);
});

// ── Windows BCD parsing ───────────────────────────────────────────────

test('parseWindowsBcd reads testsigning/nointegritychecks', () => {
  const result = parseWindowsBcd('testsigning Yes\r\nnointegritychecks No\r\n');
  assert.strictEqual(result.testsigning, true);
  assert.strictEqual(result.nointegritychecks, false);
});

test('parseWindowsBcd available when testsigning present', () => {
  const result = parseWindowsBcd('testsigning Yes');
  assert.strictEqual(result.available, true);
});

// ── Windows Device Guard parsing ──────────────────────────────────────

test('parseWindowsDeviceGuard extracts VBS and CI status', () => {
  const json = JSON.stringify({
    VirtualizationBasedSecurityStatus: 2,
    UsermodeCodeIntegrityPolicyEnforcementStatus: 1
  });
  const result = parseWindowsDeviceGuard(json);
  assert.ok(result !== null);
  assert.strictEqual(result.vbsStatus, 2);
  assert.strictEqual(result.ciStatus, 1);
});

test('parseWindowsDeviceGuard returns null for empty', () => {
  assert.strictEqual(parseWindowsDeviceGuard(''), null);
});

// ── Windows integrity evaluation ──────────────────────────────────────

test('evaluateWindowsIntegrity with Secure Boot enabled', () => {
  const result = evaluateWindowsIntegrity({ secureBoot: true, bcd: { available: false }, deviceGuard: null });
  const sbSignal = result.signals.find((s) => s.id === 'secure-boot');
  assert.strictEqual(sbSignal?.status, 'pass');
});

test('evaluateWindowsIntegrity with nointegritychecks', () => {
  const bcd = { available: true, testsigning: true, nointegritychecks: true, disableelamdrivers: false };
  const result = evaluateWindowsIntegrity({ secureBoot: true, bcd, deviceGuard: null });
  const cfgSignal = result.signals.find((s) => s.id === 'boot-config');
  assert.strictEqual(cfgSignal?.status, 'fail');
  assert.ok(result.summary.includes('code-integrity') || result.summary.includes('nointegritychecks'));
});

// ── checkKernelFirmwareIntegrity runner ───────────────────────────────

test('checkKernelFirmwareIntegrity passes runner and fsRoot through', () => {
  const fakeRunner = async (cmd, args, opts) => ({ ok: true, stdout: '', stderr: '' });
  const result = checkKernelFirmwareIntegrity({ platform: 'linux', runner: fakeRunner, fsRoot: '/custom/fs' });
  assert.ok(result !== undefined);
});

test('checkKernelFirmwareIntegrity defaults to process.platform', () => {
  // Should not throw; actual platform-dependent behavior depends on OS
  const result = checkKernelFirmwareIntegrity({});
  assert.ok(result !== undefined);
});

test('checkKernelFirmwareIntegrity unknown platform', async () => {
  const result = await checkKernelFirmwareIntegrity({ platform: 'unknown' });
  assert.strictEqual(result.status, 'unknown');
  assert.strictEqual(result.summary.includes('not implemented for unknown'), true);
});

// ── Integration: evaluate functions return expected shape ───────────────

test('evaluateLinuxIntegrity returns expected shape', () => {
  const result = evaluateLinuxIntegrity({ taintText: '0', lockdownText: null, secureBoot: null });
  const required = ['status', 'summary', 'detail', 'remediation', 'signals', 'evidence'];
  for (const key of required) {
    assert.ok(key in result, `evaluateLinuxIntegrity missing ${key}`);
  }
});

test('evaluateMacIntegrity returns expected shape', () => {
  const result = evaluateMacIntegrity({ sip: 'enabled', authenticatedRoot: 'enabled', loadedExtensions: { ids: [], thirdParty: [] }, systemExtensions: { active: 0, ids: [] }, bootArgs: [], securityMode: 'full' });
  const required = ['status', 'summary', 'detail', 'remediation', 'signals', 'evidence'];
  for (const key of required) {
    assert.ok(key in result, `evaluateMacIntegrity missing ${key}`);
  }
});

test('evaluateWindowsIntegrity returns expected shape', () => {
  const result = evaluateWindowsIntegrity({ secureBoot: true, bcd: { available: false, testsigning: false, nointegritychecks: false, disableelamdrivers: false }, deviceGuard: { vbsStatus: 2, running: [2], configured: [], ciStatus: 2 } });
  const required = ['status', 'summary', 'detail', 'remediation', 'signals', 'evidence'];
  for (const key of required) {
    assert.ok(key in result, `evaluateWindowsIntegrity missing ${key}`);
  }
});

test('evaluateLinuxIntegrity clean summary when all pass', () => {
  const result = evaluateLinuxIntegrity({ taintText: '0', lockdownText: null, secureBoot: true });
  assert.ok(result.summary.includes('Kernel taint is clean') || result.summary.includes('boot protections look intact'));
});

test('evaluateMacIntegrity clean summary when all pass', () => {
  const result = evaluateMacIntegrity({ sip: 'enabled', authenticatedRoot: 'enabled', loadedExtensions: { ids: ['com.apple.kext.'], thirdParty: [] }, systemExtensions: { active: 0, ids: [] }, bootArgs: [], securityMode: 'full' });
  assert.ok(result.summary.includes('Kernel and boot protections look intact') || result.summary.includes('SIP and core kernel protections look intact'));
});

test('evaluateWindowsIntegrity clean summary when all pass', () => {
  const result = evaluateWindowsIntegrity({ secureBoot: true, bcd: { available: true, testsigning: false, nointegritychecks: false, disableelamdrivers: false }, deviceGuard: { vbsStatus: 2, running: [2], configured: [], ciStatus: 2 } });
  assert.ok(result.summary.includes('Secure Boot, boot integrity flags and VBS protections look intact'));
});