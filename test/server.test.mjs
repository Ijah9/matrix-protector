import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { startServer } from '../src/server.js';
import { DEFAULT_PORT, VERSION } from '../src/core/constants.js';
import { makeFakeReport, makeTempDir, removeDir, deferred} from './helpers.mjs';

async function withServer(t, handlerOptions = {}) {
  const dataDir = await makeTempDir('mp-server-');
  const calls = [];
  const { scanner: injectedScanner, ...rest } = handlerOptions;
  const scanner = async (options) => {
    calls.push(options);
    if (injectedScanner) return injectedScanner(options);
    return makeFakeReport({ mode: options.mode, extensionConnected: options.extensionConnected });
  };
  const started = await startServer({
    dataDir,
    port: 0,
    quiet: true,
    ...rest,
    scanner
  });
  t.after(async () => {
    await started.close();
    await removeDir(dataDir);
  });
  return { ...started, dataDir, calls };
}

function request(baseUrl, pathname, { method = 'GET', token, headers = {}, body } = {}) {
  const finalHeaders = { ...headers };
  if (token) finalHeaders['X-Matrix-Token'] = token;
  const init = { method, headers: finalHeaders };
  if (body !== undefined) {
    if (!('Content-Type' in finalHeaders) && !('content-type' in finalHeaders)) finalHeaders['Content-Type'] = 'application/json';
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  return fetch(`${baseUrl}${pathname}`, init);
}

async function json(response) {
  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`Expected JSON, got: ${text.slice(0, 200)}`);
  }
}

test('session, health and authentication boundaries are enforced', async (t) => {
  const { baseUrl, token, extensionPath, packageFile } = await withServer(t);
  assert.equal(token.length >= 32, true);
  assert.match(baseUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(path.isAbsolute(extensionPath), true);

  const health = await request(baseUrl, '/api/health');
  assert.equal(health.status, 200);
  assert.deepEqual(await json(health), { ok: true, app: 'Matrix Protector', version: VERSION });

  const session = await request(baseUrl, '/api/session');
  assert.equal(session.status, 200);
  assert.equal(session.headers.get('cache-control'), 'no-store');
  const sessionBody = await json(session);
  assert.equal(sessionBody.token, token);
  assert.equal(sessionBody.tokenHeader, 'X-Matrix-Token');
  assert.equal(sessionBody.app, 'Matrix Protector');
  assert.equal(sessionBody.version, VERSION);
  assert.equal(sessionBody.extensionPath, extensionPath);

  let packageExists = true;
  try {
    packageExists = (await fsp.stat(packageFile)).isFile();
  } catch {
    packageExists = false;
  }
  assert.equal(sessionBody.extensionPackageAvailable, packageExists);
  assert.equal(sessionBody.extensionPackageName, packageExists ? path.basename(packageFile) : null);

  for (const pathname of ['/api/status', '/api/extension/snapshot', '/api/export']) {
    const noToken = await request(baseUrl, pathname);
    assert.equal(noToken.status, 401, pathname);
    assert.equal((await json(noToken)).error.code, 'unauthorized');
    const wrongToken = await request(baseUrl, pathname, { token: 'x'.repeat(token.length) });
    assert.equal(wrongToken.status, 401, pathname);
    const shortToken = await request(baseUrl, pathname, { token: 'x' });
    assert.equal(shortToken.status, 401, pathname);
  }

  const foreign = await request(baseUrl, '/api/session', { headers: { Origin: 'https://evil.example' } });
  assert.equal(foreign.status, 403);
  assert.equal((await json(foreign)).error.code, 'forbidden-origin');
  assert.equal(foreign.headers.get('access-control-allow-origin'), null);

  // Foreign origins are rejected even for auth-free routes.
  const foreignHealth = await request(baseUrl, '/api/health', { headers: { Origin: 'http://127.0.0.1:1' } });
  assert.equal(foreignHealth.status, 403);

  const sameOrigin = await request(baseUrl, '/api/status', { token, headers: { Origin: baseUrl } });
  assert.equal(sameOrigin.status, 200);

  const extOrigin = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
  const preflight = await request(baseUrl, '/api/extension/snapshot', {
    method: 'OPTIONS',
    headers: {
      Origin: extOrigin,
      'Access-Control-Request-Method': 'GET',
      'Access-Control-Request-Headers': 'x-matrix-token'
    }
  });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('access-control-allow-origin'), extOrigin);
  assert.equal(preflight.headers.get('access-control-allow-headers'), 'Content-Type, X-Matrix-Token, X-Matrix-Client');
  assert.equal(preflight.headers.get('access-control-allow-origin'), extOrigin);
  assert.equal((await request(baseUrl, '/api/session', { headers: { Origin: 'moz-extension://1111-2222' } })).headers.get('access-control-allow-origin'), 'moz-extension://1111-2222');
  assert.equal((await request(baseUrl, '/api/session', { headers: { Origin: 'chrome-extension://not valid!' } })).status, 403);
});

test('static dashboard and brand assets are served with hardened headers and no traversal', async (t) => {
  const { baseUrl } = await withServer(t);

  const index = await request(baseUrl, '/');
  assert.equal(index.status, 200);
  assert.equal(index.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.equal(index.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(index.headers.get('x-frame-options'), 'DENY');
  assert.equal(index.headers.get('referrer-policy'), 'no-referrer');
  assert.match(index.headers.get('content-security-policy'), /default-src 'self'/);
  assert.match(index.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(index.headers.get('cache-control'), 'no-store');
  const html = await index.text();
  assert.match(html, /Matrix Protector/);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, 'dashboard has no inline scripts');

  const app = await request(baseUrl, '/app.js');
  assert.equal(app.status, 200);
  assert.equal(app.headers.get('content-type'), 'text/javascript; charset=utf-8');
  assert.equal(app.headers.get('x-content-type-options'), 'nosniff');

  const head = await request(baseUrl, '/', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');

  const brand = await request(baseUrl, '/brand/logo-mark.svg');
  assert.equal(brand.status, 200);
  assert.equal(brand.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
  assert.match(await brand.text(), /<svg/);

  for (const bad of [
    '/../package.json',
    '/%2e%2e/package.json',
    '/%2e%2e%2fpackage.json',
    '/..%2f..%2fpackage.json',
    '/brand/../../package.json',
    '/brand/%2e%2e/%2e%2e/package.json',
    '/missing-file.js',
    '/.env',
    '/%00index.html'
  ]) {
    const response = await request(baseUrl, bad);
    assert.equal(response.status, 404, bad);
    assert.equal((await response.text()).includes('"name": "matrix-protector"'), false, bad);
  }

  const postStatic = await request(baseUrl, '/', { method: 'POST' });
  assert.equal(postStatic.status, 405);
});

test('POST routes require JSON content type, token and valid bodies', async (t) => {
  const { baseUrl, token } = await withServer(t);

  const noType = await request(baseUrl, '/api/classify', {
    method: 'POST', token, headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ url: 'https://example.com' })
  });
  assert.equal(noType.status, 415);
  assert.equal((await json(noType)).error.code, 'unsupported-media-type');

  const noToken = await request(baseUrl, '/api/classify', { method: 'POST', body: { url: 'https://example.com' } });
  assert.equal(noToken.status, 401);

  const malformed = await request(baseUrl, '/api/classify', {
    method: 'POST', token, headers: { 'Content-Type': 'application/json' }, body: '{not json'
  });
  assert.equal(malformed.status, 400);
  assert.equal((await json(malformed)).error.code, 'invalid-json');

  const arrayBody = await request(baseUrl, '/api/classify', {
    method: 'POST', token, headers: { 'Content-Type': 'application/json' }, body: '[]'
  });
  assert.equal(arrayBody.status, 400);

  const huge = await request(baseUrl, '/api/classify', {
    method: 'POST', token, body: JSON.stringify({ url: 'x'.repeat(70 * 1024) })
  });
  assert.equal(huge.status, 413);

  const missingUrl = await request(baseUrl, '/api/classify', { method: 'POST', token, body: {} });
  assert.equal(missingUrl.status, 400);
  assert.equal((await json(missingUrl)).error.code, 'missing-url');

  const missingMessage = await request(baseUrl, '/api/bot', { method: 'POST', token, body: { message: '   ' } });
  assert.equal(missingMessage.status, 400);

  const badSetting = await request(baseUrl, '/api/settings', { method: 'POST', token, body: { patch: { popupBlocker: 'yes' } } });
  assert.equal(badSetting.status, 400);
  const unknownSetting = await request(baseUrl, '/api/settings', { method: 'POST', token, body: { patch: { shield: true } } });
  assert.equal(unknownSetting.status, 400);
  const noSettings = await request(baseUrl, '/api/settings', { method: 'POST', token, body: { patch: [] } });
  assert.equal(noSettings.status, 400);

  const badBlock = await request(baseUrl, '/api/shield/block', { method: 'POST', token, body: { domain: 'not a domain' } });
  assert.equal(badBlock.status, 400);
  assert.equal((await json(badBlock)).error.code, 'invalid-domain');

  const badEvent = await request(baseUrl, '/api/extension/event', { method: 'POST', token, body: { kind: 'made-up' } });
  assert.equal(badEvent.status, 400);
  assert.equal((await json(badEvent)).error.code, 'invalid-event');

  const unknownRoute = await request(baseUrl, '/api/does-not-exist', { method: 'POST', token, body: {} });
  assert.equal(unknownRoute.status, 404);
  assert.equal((await json(unknownRoute)).error.code, 'not-found');
});

test('shield block/allow flows update status, snapshot, activity and classification', async (t) => {
  const { baseUrl, token } = await withServer(t);

  const initial = await json(await request(baseUrl, '/api/status', { token }));
  assert.equal(initial.shield.builtinCount, 165);
  assert.deepEqual(initial.shield.settings, {
    adTrackerBlocking: true,
    popupBlocker: true,
    fingerprintCloak: true,
    clipboardGuard: true,
    suspiciousSiteWarnings: true,
    queryParamStrip: true,
    referrerTrim: true
  });
  assert.equal(initial.privacy.localOnly, true);
  assert.equal(initial.privacy.telemetry, false);
  assert.equal(initial.privacy.cloudAi, false);
  assert.equal(initial.extensionPath, (await json(await request(baseUrl, '/api/session'))).extensionPath);

  const blocked = await request(baseUrl, '/api/shield/block', { method: 'POST', token, body: { domain: 'https://www.Tracker.Example.com/x' } });
  assert.equal(blocked.status, 200);
  const blockedBody = await json(blocked);
  assert.deepEqual(blockedBody.result, { domain: 'tracker.example.com', already: false, wasAllowed: false, changed: true });
  assert.deepEqual(blockedBody.status.shield.blocklist, ['tracker.example.com']);

  const classifyBlocked = await json(await request(baseUrl, '/api/classify', { method: 'POST', token, body: { url: 'https://a.tracker.example.com/path' } }));
  assert.equal(classifyBlocked.result.verdict, 'blocked');
  assert.equal(classifyBlocked.result.blockedBy, 'user');

  const allowed = await json(await request(baseUrl, '/api/shield/allow', { method: 'POST', token, body: { domain: 'doubleclick.net' } }));
  assert.deepEqual(allowed.result, { domain: 'doubleclick.net', already: false, wasBlocked: false, changed: true });
  const classifyAllowed = await json(await request(baseUrl, '/api/classify', { method: 'POST', token, body: { url: 'https://doubleclick.net/ad' } }));
  assert.equal(classifyAllowed.result.verdict, 'allowed');

  const snapshot = await json(await request(baseUrl, '/api/extension/snapshot', { token }));
  assert.deepEqual(snapshot.blocklist, ['tracker.example.com']);
  assert.deepEqual(snapshot.allowlist, ['doubleclick.net']);
  assert.equal(snapshot.builtinCount, 165);
  assert.equal(snapshot.blockBuiltin, true);
  assert.equal(snapshot.appVersion, VERSION);

  const unallowed = await json(await request(baseUrl, '/api/shield/unallow', { method: 'POST', token, body: { domain: 'doubleclick.net' } }));
  assert.deepEqual(unallowed.result, { domain: 'doubleclick.net', removed: true });
  const trackerAgain = await json(await request(baseUrl, '/api/classify', { method: 'POST', token, body: { url: 'https://doubleclick.net/ad' } }));
  assert.equal(trackerAgain.result.verdict, 'tracker');

  const unblocked = await json(await request(baseUrl, '/api/shield/unblock', { method: 'POST', token, body: { domain: 'tracker.example.com' } }));
  assert.deepEqual(unblocked.result, { domain: 'tracker.example.com', removed: true });
  assert.deepEqual(unblocked.status.shield.blocklist, []);

  const updated = await json(await request(baseUrl, '/api/settings', { method: 'POST', token, body: { patch: { fingerprintCloak: false } } }));
  assert.equal(updated.result.changed, true);
  assert.equal(updated.result.settings.fingerprintCloak, false);
  assert.equal(updated.status.shield.settings.fingerprintCloak, false);

  const dangerous = await json(await request(baseUrl, '/api/classify', { method: 'POST', token, body: { url: 'https://paypal-secure-login.xyz/verify' } }));
  assert.equal(dangerous.result.verdict, 'dangerous');
  assert.ok(dangerous.result.reasons.some((reason) => reason.code === 'brand-impersonation'));

  const activity = (await json(await request(baseUrl, '/api/status', { token }))).activity;
  assert.ok(activity.length >= 5);
  assert.ok(activity.some((event) => event.title === 'Blocked tracker.example.com'));
  assert.ok(activity.some((event) => event.title === 'Allowed doubleclick.net'));
  assert.ok(activity.some((event) => event.title === 'Removed doubleclick.net from allow list'));
  assert.ok(activity.some((event) => event.title === 'Unblocked tracker.example.com'));
  assert.ok(activity.some((event) => event.title === 'Web Shield settings updated' && /Fingerprint cloak off/.test(event.detail)));

  const exported = await request(baseUrl, '/api/export', { token });
  assert.equal(exported.status, 200);
  assert.match(exported.headers.get('content-disposition'), /^attachment; filename="matrix-protector-report-\d{4}-\d{2}-\d{2}\.json"$/);
  const exportBody = await json(exported);
  assert.equal(exportBody.format, 'matrix-protector-export-v1');
  assert.equal(exportBody.status.shield.settings.fingerprintCloak, false);

  const cleared = await json(await request(baseUrl, '/api/activity/clear', { method: 'POST', token, body: {} }));
  assert.deepEqual(cleared, { ok: true });
  const afterClear = await json(await request(baseUrl, '/api/status', { token }));
  assert.deepEqual(afterClear.activity, []);
  assert.deepEqual(afterClear.shield.blocklist, []);
  assert.equal(afterClear.shield.settings.fingerprintCloak, false);
});

test('extension heartbeat marks the shield connected and events update stats and activity', async (t) => {
  const { baseUrl, token } = await withServer(t);

  const before = await json(await request(baseUrl, '/api/status', { token }));
  assert.equal(before.extension.connected, false);

  const beat = await json(await request(baseUrl, '/api/extension/heartbeat', {
    method: 'POST', token, body: { version: '1.0.0', browser: 'Brave', extra: 'ignored' }
  }));
  assert.equal(beat.ok, true);
  assert.equal(beat.connected, true);
  assert.equal(beat.firstSeen, true);

  const second = await json(await request(baseUrl, '/api/extension/heartbeat', {
    method: 'POST', token, body: { version: '1.0.1', browser: 'Brave' }
  }));
  assert.equal(second.firstSeen, false);
  assert.equal(second.wasConnected, true);

  const afterBeat = await json(await request(baseUrl, '/api/status', { token }));
  assert.equal(afterBeat.extension.connected, true);
  assert.equal(afterBeat.extension.version, '1.0.1');
  assert.equal(afterBeat.extension.browser, 'Brave');
  assert.ok(!Number.isNaN(Date.parse(afterBeat.extension.lastSeen)));

  const popup = await json(await request(baseUrl, '/api/extension/event', {
    method: 'POST', token, body: { kind: 'popup-blocked', url: 'https://news.example.com/story' }
  }));
  assert.equal(popup.ok, true);
  assert.equal(popup.stats.popupsBlocked, 1);

  const clip = await json(await request(baseUrl, '/api/extension/event', {
    method: 'POST', token, body: { kind: 'clipboard-blocked', url: 'javascript:alert(1)' }
  }));
  assert.equal(clip.stats.clipboardReadsBlocked, 1);

  const warning = await json(await request(baseUrl, '/api/extension/event', {
    method: 'POST', token,
    body: { kind: 'site-warning', url: 'https://paypal-secure-login.xyz/verify', reasons: ['Brand impersonation', 'Urgency wording'] }
  }));
  assert.equal(warning.stats.sitesWarned, 1);

  const bypass = await json(await request(baseUrl, '/api/extension/event', {
    method: 'POST', token, body: { kind: 'bypass-warning', url: 'https://paypal-secure-login.xyz/verify', host: 'paypal-secure-login.xyz' }
  }));
  assert.equal(bypass.ok, true);

  const status = await json(await request(baseUrl, '/api/status', { token }));
  assert.equal(status.stats.popupsBlocked, 1);
  assert.equal(status.stats.clipboardReadsBlocked, 1);
  assert.equal(status.stats.sitesWarned, 1);
  const titles = status.activity.map((event) => event.title);
  assert.ok(titles.includes('Browser Shield connected'));
  assert.ok(titles.includes('Blocked a popup'));
  assert.ok(titles.includes('Blocked a silent clipboard read'));
  assert.ok(titles.includes('Warned before paypal-secure-login.xyz'));
  assert.ok(titles.includes('Bypassed warning on paypal-secure-login.xyz'));
  const warningEvent = status.activity.find((event) => event.title.startsWith('Warned before'));
  assert.equal(warningEvent.detail, 'Brand impersonation; Urgency wording');
  assert.equal(warningEvent.severity, 'warning');
});

test('scan route runs the scanner, reports progress through status and blocks overlap', async (t) => {
  const gate = deferred();
  let call = 0;
  const scanner = async (options) => {
    call += 1;
    if (options.mode === 'full') await gate.promise;
    return makeFakeReport({ mode: options.mode, extensionConnected: options.extensionConnected, value: options.mode === 'full' ? 74 : 88 });
  };
  const { baseUrl, token, calls } = await withServer(t, { scanner });

  const quick = await json(await request(baseUrl, '/api/scan', { method: 'POST', token, body: { mode: 'quick' } }));
  assert.equal(quick.report.mode, 'quick');
  assert.equal(quick.report.score.value, 88);
  assert.equal(quick.status.latestScan.id, quick.report.id);
  assert.equal(quick.status.stats.scansRun, 1);
  assert.equal(quick.status.scanning, false);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].extensionConnected, false);
  assert.equal(calls[0].mode, 'quick');

  const fullPromise = request(baseUrl, '/api/scan', { method: 'POST', token, body: { mode: 'full' } });
  while (calls.length < 2) await new Promise((resolve) => setTimeout(resolve, 5));
  const during = await json(await request(baseUrl, '/api/status', { token }));
  assert.equal(during.scanning, true);

  const overlap = await request(baseUrl, '/api/scan', { method: 'POST', token, body: { mode: 'quick' } });
  assert.equal(overlap.status, 409);
  assert.equal((await json(overlap)).error.code, 'scan-in-progress');

  gate.resolve();
  const full = await json(await fullPromise);
  assert.equal(full.report.mode, 'full');
  assert.equal(full.status.stats.scansRun, 2);
  assert.equal(full.status.latestScan.score.value, 74);
  assert.equal(full.status.latestScan.extensionConnected, false);
  assert.equal(full.status.activity[0].title, 'Full scan — score 74/100 (C)');

  // Unknown modes fall back to quick.
  const fallback = await json(await request(baseUrl, '/api/scan', { method: 'POST', token, body: { mode: 'weird' } }));
  assert.equal(fallback.report.mode, 'quick');
});

test('bot route returns deterministic local replies and actions', async (t) => {
  const { baseUrl, token } = await withServer(t);

  const hello = await json(await request(baseUrl, '/api/bot', { method: 'POST', token, body: { message: 'hello' } }));
  assert.match(hello.reply, /local security bot/);
  assert.ok(Array.isArray(hello.actions) && hello.actions.length >= 2);

  const scan = await json(await request(baseUrl, '/api/bot', { method: 'POST', token, body: { message: 'scan my system' } }));
  assert.equal(scan.refresh, true);
  assert.equal(scan.scan.mode, 'quick');
  assert.match(scan.reply, /posture score 88\/100/);

  const block = await json(await request(baseUrl, '/api/bot', { method: 'POST', token, body: { message: 'block ads.example.com' } }));
  assert.match(block.reply, /ads\.example\.com is now blocked/);
  assert.equal(block.refresh, true);

  const snapshot = await json(await request(baseUrl, '/api/extension/snapshot', { token }));
  assert.deepEqual(snapshot.blocklist, ['ads.example.com']);
});

test('extension package route serves the built zip or a clear 404', async (t) => {
  const { baseUrl, token, packageFile } = await withServer(t);
  let exists = false;
  try {
    exists = (await fsp.stat(packageFile)).isFile();
  } catch {
    exists = false;
  }
  const response = await request(baseUrl, '/api/extension/package', { token });
  if (exists) {
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-type'), 'application/zip');
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    const zip = Buffer.from(await response.arrayBuffer());
    assert.equal(zip.subarray(0, 4).toString('hex'), '504b0304', 'ZIP local file header');
    assert.equal(zip.length, (await fsp.stat(packageFile)).size);
  } else {
    assert.equal(response.status, 404);
    assert.equal((await json(response)).error.code, 'package-missing');
  }
  assert.equal((await request(baseUrl, '/api/extension/package')).status, 401);
});

test('server defaults to the extension-compatible port constant', () => {
  assert.equal(DEFAULT_PORT, 47831);
});
