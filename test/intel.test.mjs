import assert from 'node:assert/strict';
import test from 'node:test';
import {
  classifyUrl,
  extractHost,
  isBuiltinDomain,
  isValidDomain,
  matchesDomainList,
  normalizeDomain,
  isSubdomainOf,
  toCheckableUrl
} from '../src/core/intel.js';
import { BUILTIN_BLOCKLIST, BUILTIN_BY_CATEGORY } from '../src/data/builtin-blocklist.js';

test('normalizeDomain accepts URLs, bare hosts and IP literals', () => {
  assert.equal(normalizeDomain('HTTPS://WWW.Example.COM./Path?q=1'), 'example.com');
  assert.equal(normalizeDomain('www.example.com'), 'example.com');
  assert.equal(normalizeDomain(' sub.example.co.uk '), 'sub.example.co.uk');
  assert.equal(normalizeDomain('1.2.3.4'), '1.2.3.4');
  assert.equal(normalizeDomain('localhost'), 'localhost');
  assert.equal(normalizeDomain('xn--pypal-4ve.com'), 'xn--pypal-4ve.com');
});

test('normalizeDomain rejects empty, single-label and malformed hosts', () => {
  for (const value of ['', '   ', 'notadomain', 'bad_domain.com', '-bad.example.com', 'example..com', '42', '127.1', '0x7f.1', 42, null, undefined]) {
    assert.equal(normalizeDomain(value), '', `expected empty for ${String(value)}`);
  }
  // Ports and paths on valid hostnames are stripped during normalization.
  assert.equal(normalizeDomain('example.com:8080/path'), 'example.com');
  assert.equal(normalizeDomain('127.0.0.1:47831'), '127.0.0.1');
  assert.equal(normalizeDomain('http://[::1]:47831/'), '[::1]');
});

test('extractHost and toCheckableUrl behave consistently', () => {
  assert.equal(extractHost('https://www.Example.com./path'), 'example.com');
  assert.equal(extractHost('nonsense'), '');
  assert.equal(extractHost('example.com/login'), 'example.com');
  assert.equal(toCheckableUrl('example.com/login').href, 'https://example.com/login');
  assert.equal(toCheckableUrl('  '), null);
  assert.equal(toCheckableUrl(undefined), null);
});

test('isValidDomain requires an already-normalized valid domain', () => {
  assert.equal(isValidDomain('example.com'), true);
  assert.equal(isValidDomain('sub.example.co.uk'), true);
  assert.equal(isValidDomain('xn--pypal-4ve.com'), true);
  assert.equal(isValidDomain('www.example.com'), false);
  assert.equal(isValidDomain('bad_domain.com'), false);
});

test('built-in list is well-formed and categories add up', () => {
  assert.ok(BUILTIN_BLOCKLIST.length >= 100);
  const domains = new Set();
  for (const entry of BUILTIN_BLOCKLIST) {
    assert.equal(typeof entry.domain, 'string');
    assert.ok(isValidDomain(entry.domain), `built-in domain should be valid: ${entry.domain}`);
    assert.equal(typeof entry.category, 'string');
    assert.ok(entry.category.length > 0);
    assert.equal(domains.has(entry.domain), false, `duplicate built-in domain: ${entry.domain}`);
    domains.add(entry.domain);
  }
  const total = Object.values(BUILTIN_BY_CATEGORY).reduce((sum, count) => sum + count, 0);
  assert.equal(total, BUILTIN_BLOCKLIST.length);
});

test('isSubdomainOf, matchesDomainList and isBuiltinDomain handle subdomains correctly', () => {
  assert.equal(isSubdomainOf('ads.doubleclick.net', 'doubleclick.net'), true);
  assert.equal(isSubdomainOf('doubleclick.net', 'doubleclick.net'), true);
  assert.equal(isSubdomainOf('notdoubleclick.net', 'doubleclick.net'), false);
  assert.equal(isSubdomainOf('doubleclick.net.evil.example', 'doubleclick.net'), false);
  assert.equal(matchesDomainList('a.b.example.com', ['example.com']), true);
  assert.equal(matchesDomainList('example.org', ['example.com']), false);
  assert.equal(matchesDomainList('example.com', null), false);
  assert.equal(isBuiltinDomain('doubleclick.net'), true);
  assert.equal(isBuiltinDomain('ads.doubleclick.net'), true);
  assert.equal(isBuiltinDomain('NOTDOUBLECLICK.NET'), false);
  assert.equal(isBuiltinDomain('bad domain'), false);
});

test('official brand host with no other signals is safe', () => {
  const result = classifyUrl('https://www.paypal.com/');
  assert.equal(result.host, 'paypal.com');
  assert.equal(result.verdict, 'safe');
  assert.equal(result.risk, 'none');
  assert.equal(result.score, 0);
  assert.deepEqual(result.reasons, []);
  assert.equal(result.blockedBy, null);
});

test('brand impersonation with a login lure is dangerous and high risk', () => {
  const result = classifyUrl('https://paypal-secure-login.xyz/verify');
  assert.equal(result.host, 'paypal-secure-login.xyz');
  assert.equal(result.verdict, 'dangerous');
  assert.equal(result.risk, 'high');
  assert.ok(result.score >= 45 && result.score <= 100);
  assert.equal(result.blockedBy, null);
  const codes = result.reasons.map((reason) => reason.code);
  assert.ok(codes.includes('brand-impersonation'));
  assert.ok(codes.includes('urgency-language'));
  assert.equal(result.reasons.find((r) => r.code === 'brand-impersonation').label, 'Possible paypal impersonation');
  assert.match(result.summary, /High-risk signs/);
});

test('built-in tracker domains get the tracker verdict and builtin source', () => {
  const result = classifyUrl('https://doubleclick.net/ad');
  assert.equal(result.host, 'doubleclick.net');
  assert.equal(result.verdict, 'tracker');
  assert.equal(result.blockedBy, 'builtin');
  assert.equal(result.risk, 'high');
  assert.equal(result.reasons[0].code, 'builtin-tracker');
  assert.equal(result.reasons[0].weight, 45);

  const sub = classifyUrl('https://stats.g.doubleclick.net/collect');
  assert.equal(sub.blockedBy, 'builtin');
  assert.equal(sub.verdict, 'tracker');
});

test('allowlist overrides built-in tracker rules', () => {
  const result = classifyUrl('https://doubleclick.net/ad', { allowlist: ['doubleclick.net'] });
  assert.equal(result.verdict, 'allowed');
  assert.equal(result.risk, 'none');
  assert.equal(result.blockedBy, null);
  assert.equal(result.reasons[0].code, 'allowlisted');
});

test('allowlist takes precedence over the user blocklist', () => {
  const options = { userBlocklist: ['example.com'], allowlist: ['example.com'] };
  assert.equal(classifyUrl('https://www.example.com/', options).verdict, 'allowed');
  assert.equal(classifyUrl('https://www.example.com/', { userBlocklist: ['example.com'] }).verdict, 'blocked');
});

test('user blocklist covers subdomains and reports high risk', () => {
  const result = classifyUrl('https://deep.sub.example.com/page', { userBlocklist: ['example.com'] });
  assert.equal(result.verdict, 'blocked');
  assert.equal(result.blockedBy, 'user');
  assert.equal(result.risk, 'high');
  assert.equal(result.score, 100);
  assert.equal(result.reasons[0].code, 'user-blocked');
});

test('non-web schemes are dangerous and never parsed as hosts', () => {
  for (const input of ['javascript:alert(1)', 'data:text/html,<script>alert(1)</script>', 'file:///etc/passwd', 'mailto:user@example.com']) {
    const result = classifyUrl(input);
    assert.equal(result.verdict, 'dangerous', input);
    assert.equal(result.risk, 'high', input);
    assert.equal(result.reasons[0].code, 'unsafe-protocol', input);
    assert.equal(result.host, '', input);
  }
});

test('unparseable input is caution with an invalid-url reason', () => {
  const result = classifyUrl('not a url');
  assert.equal(result.verdict, 'caution');
  assert.equal(result.risk, 'low');
  assert.equal(result.score, 0);
  assert.equal(result.reasons[0].code, 'invalid-url');
  assert.equal(result.reasons[0].weight, 0);
});

test('individual URL signals score in transparent bands', () => {
  const puny = classifyUrl('https://xn--pypal-4ve.com/');
  assert.equal(puny.verdict, 'caution');
  assert.equal(puny.risk, 'medium');
  assert.equal(puny.reasons.find((r) => r.code === 'punycode').weight, 38);

  const exe = classifyUrl('https://example.com/setup.exe');
  assert.equal(exe.verdict, 'caution');
  assert.equal(exe.reasons.find((r) => r.code === 'executable-download').weight, 28);

  const creds = classifyUrl('https://user:pass@example.com/');
  assert.equal(creds.verdict, 'dangerous');
  assert.equal(creds.risk, 'high');
  assert.equal(creds.reasons[0].code, 'embedded-credentials');

  const low = classifyUrl('https://bit.ly/abc');
  assert.equal(low.verdict, 'low');
  assert.equal(low.risk, 'low');
  assert.equal(low.reasons[0].code, 'shortener');

  const rawIp = classifyUrl('https://192.168.1.1/admin');
  assert.equal(rawIp.verdict, 'caution');
  assert.ok(rawIp.reasons.some((r) => r.code === 'ip-literal'));
});

test('private and loopback hostnames are safe, not rated as phishing', () => {
  for (const input of ['http://localhost:3000/x', 'http://printer.local/', 'http://router.lan/admin', 'http://service.internal/']) {
    const result = classifyUrl(input);
    assert.equal(result.verdict, 'safe', input);
    assert.equal(result.risk, 'low', input);
    assert.equal(result.score, 0, input);
  }
});

test('classifyUrl never mutates lists and deterministic for the same input', () => {
  const userBlocklist = ['example.com'];
  const allowlist = ['doubleclick.net'];
  const before = JSON.stringify([userBlocklist, allowlist]);
  const first = classifyUrl('https://paypal-secure-login.xyz/verify', { userBlocklist, allowlist });
  const second = classifyUrl('https://paypal-secure-login.xyz/verify', { userBlocklist, allowlist });
  assert.deepEqual(first, second);
  assert.equal(JSON.stringify([userBlocklist, allowlist]), before);
});
