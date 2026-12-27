import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { MatrixProtectorService } from '../src/core/service.js';
import { extractUrlCandidate } from '../src/core/bot.js';
import { makeFakeReport, makeTempDir, removeDir, writeFile } from './helpers.mjs';

async function withService(t, { scanner, platform = 'linux' } = {}) {
  const dataDir = await makeTempDir('mp-bot-data-');
  const home = await makeTempDir('mp-bot-home-');
  const calls = [];
  const service = new MatrixProtectorService({
    dataDir,
    platform,
    home,
    env: {},
    scanner: scanner || (async (options) => {
      calls.push(options);
      return makeFakeReport({ mode: options.mode, extensionConnected: options.extensionConnected, value: options.mode === 'full' ? 71 : 88 });
    })
  });
  await service.init();
  t.after(async () => {
    await removeDir(dataDir);
    await removeDir(home);
  });
  return { service, calls, home, dataDir };
}

test('extractUrlCandidate pulls a single URL/domain out of natural language', () => {
  assert.equal(extractUrlCandidate('Is paypal-secure-login.xyz safe?'), 'paypal-secure-login.xyz');
  assert.equal(extractUrlCandidate('check https://www.paypal.com/path?q=1 now'), 'https://www.paypal.com/path?q=1');
  assert.equal(extractUrlCandidate('http://example.com/a).'), 'http://example.com/a');
  assert.equal(extractUrlCandidate('block ads.example.com'), 'ads.example.com');
  assert.equal(extractUrlCandidate('scan my system'), null);
  assert.equal(extractUrlCandidate(''), null);
});

test('greetings, help and identity replies are local and deterministic', async (t) => {
  const { service } = await withService(t);

  const empty = await service.botMessage('   ');
  assert.match(empty.reply, /Ask me to scan/);
  assert.equal(empty.actions.length, 2);

  const hi = await service.botMessage('Hello!');
  assert.match(hi.reply, /local security bot/);
  assert.match(hi.reply, /leaves this computer/);

  const help = await service.botMessage('what can you do?');
  assert.match(help.reply, /I am Matrix, your local security bot/);
  assert.match(help.reply, /Scan my system/);
  assert.match(help.reply, /Block ads\.example\.com/);
  assert.match(help.reply, /never call a cloud AI/i);

  const about = await service.botMessage('are you an AI?');
  assert.match(about.reply, /deterministic, rule-based and fully local/);
  assert.match(about.reply, /no cloud AI/);
  assert.equal(about.reply, (await service.botMessage('are you an AI?')).reply);
  assert.equal(about.refresh, undefined);
});

test('shortcut replies stay grounded before any scan exists', async (t) => {
  const { service } = await withService(t);

  const status = await service.botMessage('how protected am I?');
  assert.match(status.reply, /No full posture scan has run yet/);
  assert.match(status.reply, /Browser Shield: not connected/);
  assert.match(status.reply, /0 custom domains \+ 165 built-in tracker domains/);
  assert.match(status.reply, /0 popups, 0 risky site warnings, 0 silent clipboard reads/);
  assert.deepEqual(status.actions.map((action) => action.send), ['scan my system', 'what extensions can read my pages?']);

  const fix = await service.botMessage('what should I fix?');
  assert.match(fix.reply, /I do not have a scan to work from yet/);

  const blockList = await service.botMessage('show my blocklist');
  assert.match(blockList.reply, /Built-in tracker & ad domains: 165/);
  assert.match(blockList.reply, /Your custom blocks: none yet/);
  assert.match(blockList.reply, /Your allow list: none/);
});

test('scan intents run quick/full scans, persist the report and summarize priorities', async (t) => {
  const { service, calls } = await withService(t);

  const quick = await service.botMessage('scan my system');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].mode, 'quick');
  assert.equal(calls[0].extensionConnected, false);
  assert.equal(quick.refresh, true);
  assert.equal(quick.scan.mode, 'quick');
  assert.match(quick.reply, /posture score 88\/100 \(B, good posture\)/);
  assert.match(quick.reply, /2 checks passed, 3 warned, 0 failed, 0 could not be verified/);
  assert.match(quick.reply, /Top priorities:/);
  assert.match(quick.reply, /Network Exposure/);
  assert.deepEqual(quick.actions.map((action) => action.send), ['what should I fix?', 'how protected am I?']);

  const full = await service.botMessage('please run a full scan');
  assert.equal(calls.length, 2);
  assert.equal(calls[1].mode, 'full');
  assert.equal(full.scan.mode, 'full');
  assert.match(full.reply, /posture score 71\/100 \(C, needs attention\)/);

  const status = await service.botMessage('status');
  assert.match(status.reply, /Posture score: 71\/100 \(C — Needs attention\)/);
  assert.match(status.reply, /Last full scan:/);
  assert.match(status.reply, /Browser Shield: not connected/);
  assert.match(status.reply, /Open items:/);

  const fix = await service.botMessage('what should I fix?');
  assert.match(fix.reply, /Your top fixes from the last full scan \(score 71\/100\)/);
  assert.match(fix.reply, /1\. Network Exposure/);
  assert.match(fix.reply, /→ Stop services you do not need and bind dev servers to 127\.0\.0\.1\./);
});

test('scan replies mention truncation and use clean wording when nothing needs fixing', async (t) => {
  const scanner = async (options) => {
    const report = makeFakeReport({ mode: options.mode, value: 100, findings: [] });
    report.fileScan.truncated = true;
    report.fileScan.truncationReason = 'file-limit';
    report.summary.warn = 0;
    return report;
  };
  const { service } = await withService(t, { scanner });

  const scan = await service.botMessage('scan my system');
  assert.match(scan.reply, /3 checks passed, 0 warned, 0 failed, 0 could not be verified/);
  assert.match(scan.reply, /No actionable issues surfaced in this pass\./);
  assert.match(scan.reply, /file scan hit its coverage limit, so it was partial/);
  assert.deepEqual(scan.actions.map((action) => action.send), ['how protected am I?', 'what extensions can read my pages?']);

  const fix = await service.botMessage('what should I fix?');
  assert.match(fix.reply, /Nothing is asking for a fix from the last scan \(score 100\/100\)/);
});

test('URL checks report verdicts from the local URL classifier and respect user lists', async (t) => {
  const { service } = await withService(t);

  const danger = await service.botMessage('Is paypal-secure-login.xyz safe?');
  assert.match(danger.reply, /^High risk — paypal-secure-login\.xyz \(risk score \d+\/100\)\./);
  assert.match(danger.reply, /Possible paypal impersonation/);
  assert.match(danger.reply, /Do not enter passwords, payment details or one-time codes on this site\./);
  assert.match(danger.reply, /You can also say “block paypal-secure-login\.xyz”\./);
  assert.deepEqual(danger.actions.map((action) => action.send), ['block paypal-secure-login.xyz', 'help']);

  const safe = await service.botMessage('is https://www.paypal.com/ safe?');
  assert.match(safe.reply, /^No local warning signs — paypal\.com \(risk score 0\/100\)\./);
  assert.doesNotMatch(safe.reply, /Do not enter passwords/);

  const tracker = await service.botMessage('check https://doubleclick.net/ad');
  assert.match(tracker.reply, /^Tracker \/ ad network — doubleclick\.net/);
  assert.deepEqual(tracker.actions.map((action) => action.send), ['block doubleclick.net', 'help']);

  await service.botMessage('block tracker.example.com');
  const blocked = await service.botMessage('is https://a.tracker.example.com/page safe?');
  assert.match(blocked.reply, /^On your block list — a\.tracker\.example\.com/);
  assert.match(blocked.reply, /Do not enter passwords/);
  assert.doesNotMatch(blocked.reply, /You can also say/);

  const unreadable = await service.botMessage('is http://example.com:99999/ safe?');
  assert.match(unreadable.reply, /I could not read/);
});

test('block, unblock, allow and unallow commands mutate the shield lists with clear replies', async (t) => {
  const { service } = await withService(t);

  const block = await service.botMessage('block ads.example.com');
  assert.match(block.reply, /ads\.example\.com is now blocked in the Browser Shield\. Subdomains are covered too\. Sync happens within about a minute/);
  assert.equal(block.refresh, true);
  assert.deepEqual(block.actions, [
    { label: 'Check ads.example.com', send: 'is ads.example.com safe?' },
    { label: 'Allow ads.example.com', send: 'allow ads.example.com' }
  ]);

  const again = await service.botMessage('block ads.example.com');
  assert.match(again.reply, /ads\.example\.com was already on your block list\./);

  const vague = await service.botMessage('block the ads');
  assert.match(vague.reply, /I need a specific domain to block/);

  const allowBlocked = await service.botMessage('allow ads.example.com');
  assert.match(allowBlocked.reply, /ads\.example\.com is now on your allow list and was removed from your block list\./);
  let status = await service.status();
  assert.deepEqual(status.shield.blocklist, []);
  assert.deepEqual(status.shield.allowlist, ['ads.example.com']);

  const allowBuiltin = await service.botMessage('allow doubleclick.net');
  assert.match(allowBuiltin.reply, /doubleclick\.net is now on your allow list\./);
  assert.deepEqual((await service.status()).shield.allowlist, ['doubleclick.net', 'ads.example.com']);

  const unallow = await service.botMessage('unallow doubleclick.net');
  assert.match(unallow.reply, /doubleclick\.net is off your allow list\. The built-in rules apply to it again\./);
  assert.equal(unallow.refresh, true);

  const unallowMissing = await service.botMessage('unallow missing.example');
  assert.match(unallowMissing.reply, /missing\.example was not on your allow list\./);

  const badUnallow = await service.botMessage('unallow notadomain');
  assert.match(badUnallow.reply, /That does not look like a valid domain/);

  await service.botMessage('block custom.example');
  const unblock = await service.botMessage('unblock custom.example');
  assert.match(unblock.reply, /custom\.example was removed from your block list\./);
  assert.equal(unblock.refresh, true);

  const unblockAgain = await service.botMessage('unblock custom.example');
  assert.match(unblockAgain.reply, /custom\.example was not on your block list\./);

  const unblockBuiltin = await service.botMessage('unblock doubleclick.net');
  assert.match(unblockBuiltin.reply, /doubleclick\.net is part of the built-in advertising list/);
  assert.match(unblockBuiltin.reply, /I added it to your allow list instead/);
  status = await service.status();
  assert.deepEqual(status.shield.allowlist, ['doubleclick.net', 'ads.example.com']);
  assert.deepEqual(unblockBuiltin.actions.map((action) => action.send), ['unallow doubleclick.net']);

  const badBlock = await service.botMessage('block bad_domain');
  assert.match(badBlock.reply, /I need a specific domain to block/);

  await service.botMessage('block custom.example');
  const list = await service.botMessage('what is on my block list?');
  assert.match(list.reply, /Your custom blocks: custom\.example/);
  assert.match(list.reply, /Your allow list: doubleclick\.net, ads\.example\.com/);
});

test('toggle commands change settings and acknowledge extension connectivity', async (t) => {
  const { service } = await withService(t);

  const off = await service.botMessage('turn off popup blocker');
  assert.match(off.reply, /Popup blocking is now off\. The Browser Shield is not connected yet, so this will apply once you load the extension\./);
  assert.equal(off.refresh, true);
  assert.equal((await service.status()).shield.settings.popupBlocker, false);

  await service.recordHeartbeat({ version: '1.0.0', browser: 'Brave' });
  const on = await service.botMessage('enable fingerprint cloak');
  assert.match(on.reply, /Fingerprint cloaking is now on\. The extension will apply it within about a minute, or immediately from its popup\./);
  assert.equal((await service.status()).shield.settings.fingerprintCloak, true);

  const disableClipboard = await service.botMessage('turn off clipboard guard');
  assert.match(disableClipboard.reply, /Clipboard peek guard is now off/);
  assert.equal((await service.status()).shield.settings.clipboardGuard, false);

  const disableAds = await service.botMessage('disable ads');
  assert.match(disableAds.reply, /Ad and tracker blocking is now off/);
  assert.equal((await service.status()).shield.settings.adTrackerBlocking, false);

  const fallback = await service.botMessage('turn off the lights');
  assert.match(fallback.reply, /I did not catch a command/);
  assert.equal((await service.status()).shield.settings.suspiciousSiteWarnings, true);
});

test('privacy replies summarize all five shield features and stay honest about limits', async (t) => {
  const { service } = await withService(t);

  const privacy = await service.botMessage('how does fingerprint protection work?');
  assert.match(privacy.reply, /How Matrix Protector reduces your web exposure:/);
  assert.match(privacy.reply, /Ad & tracker blocking is on — blocks 165\+ known ad/);
  assert.match(privacy.reply, /Popup blocker is on/);
  assert.match(privacy.reply, /Fingerprint cloak is on/);
  assert.match(privacy.reply, /Clipboard peek guard is on/);
  assert.match(privacy.reply, /Suspicious-site warnings are on/);
  assert.match(privacy.reply, /There is no telemetry, no account and no cloud AI\./);
  assert.match(privacy.reply, /cannot make you anonymous/);
  assert.deepEqual(privacy.actions, [
    { label: 'Turn off fingerprint cloak', send: 'turn off fingerprint cloak' },
    { label: 'How protected am I?', send: 'how protected am I?' }
  ]);

  await service.updateSettings({ fingerprintCloak: false, popupBlocker: false });
  const updated = await service.botMessage('privacy');
  assert.match(updated.reply, /Popup blocker is off/);
  assert.match(updated.reply, /Fingerprint cloak is off/);
});

test('extension audit replies list risky extensions and never offer to disable them', async (t) => {
  const { service, home } = await withService(t);

  const none = await service.botMessage('what extensions can read my pages?');
  assert.match(none.reply, /No AI-capable extensions spotted/);
  assert.match(none.reply, /could not find a supported browser profile/);

  const root = path.join(home, '.config', 'google-chrome', 'Default', 'Extensions', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '1.0_0');
  await writeFile(path.join(root, 'manifest.json'), JSON.stringify({
    name: 'ChatGPT Page Assistant',
    description: 'AI assistant sidebar',
    permissions: ['storage', 'tabs'],
    host_permissions: ['<all_urls>'],
    content_scripts: [{ matches: ['<all_urls>'] }]
  }));

  const audit = await service.botMessage('review my browser extensions');
  assert.match(audit.reply, /1 AI-capable extension can read every site you open\./);
  assert.match(audit.reply, /1 extension audited across Chrome\./);
  assert.match(audit.reply, /1\. ChatGPT Page Assistant \(Chrome\) — high risk, score 60\/100\. AI assistant that can read every page you open\. Flagged as AI-capable\./);
  assert.match(audit.reply, /Matrix only audits; it never disables extensions for you\./);
  assert.deepEqual(audit.actions.map((action) => action.send), ['run a full scan', 'how protected am I?']);

  await service.updateSettings({ popupBlocker: false });
  const clean = await service.botMessage('extensions'); // none? still 1 high risk
  assert.match(clean.reply, /ChatGPT Page Assistant/);
  const rawAudit = await service.auditBrowsers();
  assert.equal(rawAudit.aiSummary, '1 AI-capable extension can read every site you open');
});

test('fallback reply is helpful and never pretends to be a general chatbot', async (t) => {
  const { service } = await withService(t);
  const fallback = await service.botMessage('tell me a joke about cats');
  assert.match(fallback.reply, /I did not catch a command in that\. I am a focused local bot, not a general chatbot — no cloud AI is involved\./);
  assert.deepEqual(fallback.actions.map((action) => action.send), ['scan my system', 'how protected am I?', 'what extensions can read my pages?', 'help']);
});
