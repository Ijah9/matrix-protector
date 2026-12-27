import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { DEFAULT_PORT, SETTING_KEYS } from '../src/core/constants.js';
import { BUILTIN_BLOCKLIST } from '../src/data/builtin-blocklist.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXT = path.join(ROOT, 'extension');

async function readJson(relative) {
  return JSON.parse(await fsp.readFile(path.join(EXT, relative), 'utf8'));
}

async function readText(relative) {
  return fsp.readFile(path.join(EXT, relative), 'utf8');
}

test('manifest is a self-contained MV3 extension with least-privilege permissions', async () => {
  const manifest = await readJson('manifest.json');
  const pkg = JSON.parse(await fsp.readFile(path.join(ROOT, 'package.json'), 'utf8'));

  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, pkg.version);
  assert.equal(manifest.background.service_worker, 'src/background.js');
  assert.equal(manifest.background.type, 'module');
  assert.deepEqual([...manifest.permissions].sort(), ['alarms', 'declarativeNetRequest', 'scripting', 'storage']);
  assert.deepEqual(manifest.host_permissions, ['<all_urls>', 'http://127.0.0.1/*', 'http://localhost/*']);
  assert.equal(manifest.content_security_policy.extension_pages, "script-src 'self'; object-src 'self'");
  assert.ok(Number(manifest.minimum_chrome_version) >= 110);
  assert.equal(manifest.content_scripts.length, 1);
  assert.deepEqual(manifest.content_scripts[0].js, ['src/content.js']);

  const files = [
    manifest.action.default_popup,
    manifest.background.service_worker,
    ...manifest.content_scripts.flatMap((script) => [...(script.js || []), ...(script.css || [])]),
    ...Object.values(manifest.icons),
    ...Object.values(manifest.action.default_icon),
    ...manifest.declarative_net_request.rule_resources.map((resource) => resource.path)
  ];
  for (const file of new Set(files)) {
    const stat = await fsp.stat(path.join(EXT, file));
    assert.ok(stat.isFile() && stat.size > 0, `${file} should exist and be non-empty`);
  }

  for (const size of ['16', '32', '48', '128']) {
    const icon = await fsp.readFile(path.join(EXT, 'icons', `icon${size}.png`));
    assert.equal(icon.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', `icon${size}.png is a PNG`);
    assert.equal(icon.readUInt32BE(16), Number(size), `icon${size}.png width`);
    assert.equal(icon.readUInt32BE(20), Number(size), `icon${size}.png height`);
  }
});

test('static declarativeNetRequest ruleset mirrors the curated built-in list exactly', async () => {
  const manifest = await readJson('manifest.json');
  const resources = manifest.declarative_net_request.rule_resources;
  assert.equal(resources.length, 1);
  assert.equal(resources[0].id, 'ad_trackers');
  assert.equal(resources[0].enabled, true);

  const rules = await readJson(resources[0].path);
  assert.equal(rules.length, BUILTIN_BLOCKLIST.length);
  const seenIds = new Set();
  for (let index = 0; index < rules.length; index += 1) {
    const rule = rules[index];
    assert.equal(rule.id, index + 1);
    assert.equal(seenIds.has(rule.id), false);
    seenIds.add(rule.id);
    assert.equal(rule.priority, 1);
    assert.deepEqual(rule.action, { type: 'block' });
    assert.deepEqual(rule.condition.requestDomains, [BUILTIN_BLOCKLIST[index].domain]);
    for (const type of ['main_frame', 'sub_frame', 'script', 'image', 'xmlhttprequest']) {
      assert.ok(rule.condition.resourceTypes.includes(type), `rule ${rule.id} covers ${type}`);
    }
    assert.equal('urlFilter' in rule.condition, false, 'rules match domains, not substrings');
    assert.equal('regexFilter' in rule.condition, false);
  }
});

test('extension sources only talk to the local bot and never embed remote resources', async () => {
  const files = [
    'manifest.json',
    'src/background.js',
    'src/content.js',
    'src/popup.html',
    'src/popup.js',
    'src/popup.css',
    'src/guard/fingerprint.js',
    'src/guard/popup.js',
    'src/guard/clipboard.js'
  ];
  const allowedUrl = /^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/|$)/;
  const namespaceUrls = new Set(['http://www.w3.org/2000/svg', 'http://www.w3.org/1999/xlink']);

  for (const file of files) {
    const source = await readText(file);
    for (const match of source.matchAll(/https?:\/\/[^\s"'<>`)\\]*/gi)) {
      const url = match[0];
      if (namespaceUrls.has(url) || url.includes('*')) continue; // match patterns like http://*/*
      assert.match(url, allowedUrl, `${file} references non-local URL ${url}`);
    }
    assert.equal(/<script[^>]*\bsrc\s*=\s*["']https?:/i.test(source), false, `${file} has no remote scripts`);
    assert.equal(/<link[^>]*\bhref\s*=\s*["']https?:/i.test(source), false, `${file} has no remote stylesheets`);
    assert.equal(/\beval\s*\(|\bnew Function\s*\(/.test(source), false, `${file} does not use dynamic code evaluation`);
  }

  const background = await readText('src/background.js');
  assert.match(background, new RegExp(`const API_BASE = 'http://127\\.0\\.0\\.1:${DEFAULT_PORT}';`));
  assert.match(background, /const EVENT_KINDS = new Set\(\['popup-blocked', 'clipboard-blocked', 'site-warning', 'bypass-warning'\]\);/);
  assert.equal(/XMLHttpRequest|WebSocket|EventSource|sendBeacon/.test(background), false, 'background uses only local fetch');
  assert.equal(/chrome\.(?:tabs|cookies|history|webRequest|debugger|management)\b/.test(background), false, 'background uses no extra privileged APIs');
});

test('popup controls map to every shield setting and reference existing DOM ids', async () => {
  const html = await readText('src/popup.html');
  const js = await readText('src/popup.js');

  const keys = [...html.matchAll(/data-key="([^"]+)"/g)].map((match) => match[1]);
  assert.deepEqual(keys.sort(), [...SETTING_KEYS].sort());

  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
  const used = [...js.matchAll(/el\('([^']+)'\)/g)].map((match) => match[1]);
  assert.ok(used.length > 0);
  for (const id of used) assert.ok(ids.has(id), `popup.js references missing id ${id}`);

  const messageTypes = new Set([...js.matchAll(/type:\s*'(mp:[a-zA-Z]+)'/g)].map((match) => match[1]));
  assert.deepEqual([...messageTypes].sort(), ['mp:getPopupState', 'mp:refresh', 'mp:setSetting']);
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML/.test(js), false, 'popup renders with textContent only');
  assert.ok(html.includes('<script src="popup.js"></script>'));
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, 'popup has no inline script');
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, 'popup has no inline event handlers');
});

test('MAIN-world guards implement gesture-gated popup, clipboard and fingerprint protections safely', async () => {
  const popup = await readText('src/guard/popup.js');
  assert.ok(popup.includes('window.open = function patchedOpen'));
  assert.ok(popup.includes('GESTURE_WINDOW_MS = 3000'));
  assert.ok(popup.includes("target === '_blank' || /^javascript:/i.test(href)"));
  assert.ok(popup.includes("destination.protocol !== 'http:' && destination.protocol !== 'https:'"));
  assert.ok(popup.includes('__matrixProtectorPopup'), 'guard is idempotent');
  assert.ok(popup.includes("source: 'matrix-protector'"));

  const clipboard = await readText('src/guard/clipboard.js');
  assert.ok(clipboard.includes("for (const method of ['read', 'readText'])"));
  assert.ok(clipboard.includes("String(command).toLowerCase() === 'paste' && !userActivated()"));
  assert.ok(clipboard.includes('NotAllowedError'));
  assert.equal(/clipboard\.(?:read|readText)\(\)\.then|navigator\.clipboard\s*=/.test(clipboard), false, 'guard never reads clipboard content itself');
  assert.ok(clipboard.includes('__matrixProtectorClipboard'));

  const fingerprint = await readText('src/guard/fingerprint.js');
  for (const api of ['getImageData', 'toDataURL', 'getParameter', 'hardwareConcurrency', 'deviceMemory', 'webdriver']) {
    assert.ok(fingerprint.includes(api), `fingerprint guard touches ${api}`);
  }
  assert.ok(fingerprint.includes('__matrixProtectorFingerprint'));
  assert.equal(/XMLHttpRequest|fetch\s*\(|sendBeacon/.test(fingerprint), false, 'guards never exfiltrate data');

  const content = await readText('src/content.js');
  assert.ok(content.includes("result && result.verdict === 'dangerous'"), 'overlay only for dangerous verdicts');
  assert.ok(content.includes('attachShadow({ mode: \'closed\' })'), 'warning overlay uses a closed shadow root');
  assert.equal(/innerHTML\s*\+?=/.test(content), false, 'content script does not inject HTML strings');
  assert.ok(content.includes("loopback.has(location.hostname)"));
  assert.ok(content.includes("event.source !== window"), 'page messages must come from this window');
  assert.ok(content.includes("data.source !== 'matrix-protector'"), 'page messages must carry the guard marker');
});
