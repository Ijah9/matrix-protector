import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { SETTING_KEYS, DEFAULT_SETTINGS } from '../src/core/constants.js';
import { Store, EXTENSION_CONNECTED_WINDOW_MS } from '../src/core/store.js';
import { makeTempDir, removeDir, writeFile } from './helpers.mjs';

async function withStore(fn) {
  const dir = await makeTempDir('mp-store-');
  try {
    const store = new Store(dir);
    await store.init();
    await fn(store, dir);
  } finally {
    await removeDir(dir);
  }
}

test('init creates private data files with defaults', async () => {
  await withStore(async (store, dir) => {
    assert.equal(store.dataDir, dir);
    assert.deepEqual(store.getSettings(), { ...DEFAULT_SETTINGS });
    assert.deepEqual(store.getConfig().blocklist, []);
    assert.deepEqual(store.getConfig().allowlist, []);
    assert.deepEqual(store.activity, []);
    assert.equal(store.latestScan, null);
    for (const file of ['config.json', 'activity.json']) {
      const stat = await fsp.stat(path.join(dir, file));
      assert.ok(stat.isFile());
      if (process.platform !== 'win32') {
        assert.equal(stat.mode & 0o777, 0o600, `${file} should be owner-only`);
        assert.equal((await fsp.stat(dir)).mode & 0o777, 0o700, 'data dir should be private');
      }
    }
    const config = JSON.parse(await fsp.readFile(path.join(dir, 'config.json'), 'utf8'));
    assert.equal(config.version, 1);
    assert.deepEqual(config.settings, { ...DEFAULT_SETTINGS });
  });
});

test('blockDomain normalizes, deduplicates and removes from the allow list', async () => {
  await withStore(async (store) => {
    const first = await store.blockDomain('HTTPS://www.Ads.Example.com/path');
    assert.deepEqual(first, { domain: 'ads.example.com', already: false, wasAllowed: false, changed: true });
    assert.deepEqual(store.getConfig().blocklist, ['ads.example.com']);

    const second = await store.blockDomain('ads.example.com');
    assert.equal(second.already, true);
    assert.equal(second.changed, false);
    assert.deepEqual(store.getConfig().blocklist, ['ads.example.com']);

    await store.allowDomain('ads.example.com');
    assert.deepEqual(store.getConfig().allowlist, ['ads.example.com']);

    const moved = await store.blockDomain('ads.example.com');
    assert.deepEqual(moved, { domain: 'ads.example.com', already: false, wasAllowed: true, changed: true });
    assert.deepEqual(store.getConfig().blocklist, ['ads.example.com']);
    assert.deepEqual(store.getConfig().allowlist, []);

    await assert.rejects(() => store.blockDomain('not a domain'), /valid domain/i);
  });
});

test('allowDomain, unallowDomain, unblockDomain move domains as documented', async () => {
  await withStore(async (store) => {
    const allowed = await store.allowDomain('Example.COM');
    assert.deepEqual(allowed, { domain: 'example.com', already: false, wasBlocked: false, changed: true });
    assert.deepEqual(store.getConfig().allowlist, ['example.com']);

    const again = await store.allowDomain('example.com');
    assert.equal(again.already, true);
    assert.equal(again.changed, false);

    const third = await store.allowDomain('example.org');
    assert.equal(third.changed, true);
    assert.equal(third.wasBlocked, false);
    assert.deepEqual(store.getConfig().allowlist, ['example.org', 'example.com']);

    const unallowed = await store.unallowDomain('example.com');
    assert.deepEqual(unallowed, { domain: 'example.com', removed: true });
    const unallowAgain = await store.unallowDomain('example.com');
    assert.deepEqual(unallowAgain, { domain: 'example.com', removed: false });

    await store.blockDomain('tracker.example');
    const blocked = await store.unblockDomain('tracker.example');
    assert.deepEqual(blocked, { domain: 'tracker.example', removed: true });
    const unblockAgain = await store.unblockDomain('tracker.example');
    assert.deepEqual(unblockAgain, { domain: 'tracker.example', removed: false });

    await assert.rejects(() => store.allowDomain('bad_domain'), /valid domain/i);
    await assert.rejects(() => store.unblockDomain(''), /valid domain/i);
    await assert.rejects(() => store.unallowDomain('nonsense'), /valid domain/i);
  });
});

test('updateSettings only applies known boolean keys', async () => {
  await withStore(async (store) => {
    const noChange = await store.updateSettings({ popupBlocker: true });
    assert.equal(noChange.changed, false);

    const patch = Object.fromEntries(SETTING_KEYS.map((key) => [key, false]));
    const result = await store.updateSettings({ ...patch, unknown: true, popupBlocker: false });
    assert.equal(result.changed, true);
    assert.deepEqual(result.settings, { ...patch });
    assert.equal('unknown' in store.getSettings(), false);

    const ignored = await store.updateSettings({ popupBlocker: 'yes', unknown: true });
    assert.equal(ignored.changed, false);
    assert.equal(store.getSettings().popupBlocker, false);
  });
});

test('activity entries dedupe recent identical events and respect no-dedupe', async () => {
  await withStore(async (store) => {
    await store.addActivity({ type: 'shield', title: 'Blocked a popup', detail: 'first', severity: 'info' });
    await store.addActivity({ type: 'shield', title: 'Blocked a popup', detail: 'second', severity: 'info' });
    assert.equal(store.activity.length, 1);
    assert.equal(store.activity[0].count, 2);
    assert.equal(store.activity[0].detail, 'first');

    await store.addActivity({ type: 'shield', title: 'Blocked a popup', detail: 'third', severity: 'info', dedupe: false });
    assert.equal(store.activity.length, 2);

    await store.addActivity({ type: 'scan', title: 'Quick scan', severity: 'info' });
    assert.equal(store.activity.length, 3);
    assert.equal(store.activity[0].title, 'Quick scan');
    assert.ok(store.activity[0].id.startsWith('evt_'));
    assert.ok(!Number.isNaN(Date.parse(store.activity[0].ts)));

    await store.addActivity({ type: 'scan', title: '' });
    assert.equal(store.activity.length, 3);

    await store.clearActivity();
    assert.deepEqual(store.activity, []);
    const onDisk = JSON.parse(await fsp.readFile(store.activityFile, 'utf8'));
    assert.deepEqual(onDisk, []);
  });
});

test('recordHeartbeat marks the extension connected for five minutes', async () => {
  await withStore(async (store) => {
    assert.equal(store.extensionState().connected, false);
    assert.equal(store.isExtensionConnected(), false);

    const first = await store.recordHeartbeat({ version: '1.2.3', browser: 'Brave' });
    assert.deepEqual(first, { connected: true, wasConnected: false, firstSeen: true });
    const state = store.extensionState();
    assert.equal(state.connected, true);
    assert.equal(state.version, '1.2.3');
    assert.equal(state.browser, 'Brave');
    assert.ok(state.lastSeen);

    const second = await store.recordHeartbeat({ version: '1.2.4', browser: 'Brave' });
    assert.equal(second.wasConnected, true);
    assert.equal(second.firstSeen, false);
    assert.equal(store.extensionState().version, '1.2.4');

    const last = Date.parse(store.extensionState().lastSeen);
    assert.equal(store.isExtensionConnected(last + EXTENSION_CONNECTED_WINDOW_MS - 1), true);
    assert.equal(store.isExtensionConnected(last + EXTENSION_CONNECTED_WINDOW_MS + 1), false);
  });
});

test('bumpStats adds only known numeric counters', async () => {
  await withStore(async (store) => {
    const stats = await store.bumpStats({ popupsBlocked: 2, sitesWarned: 1, bogus: 5, threatsFound: -4 });
    assert.equal(stats.popupsBlocked, 2);
    assert.equal(stats.sitesWarned, 1);
    assert.equal(stats.threatsFound, 0);
    assert.equal('bogus' in stats, false);
    assert.equal(stats.scansRun, 0);
  });
});

test('saveScan persists and refresh picks up external edits', async () => {
  await withStore(async (store) => {
    const report = { id: 'scan_1', score: { value: 91, grade: 'A', label: 'Strong posture' } };
    await store.saveScan(report);
    assert.deepEqual(store.latestScan, report);

    // Simulate the CLI running in another process and rewriting config + activity.
    const external = {
      version: 1,
      settings: { ...DEFAULT_SETTINGS, popupBlocker: false, bogus: true },
      blocklist: ['Example.com', 'example.com', 'bad_domain', 'tracker.example'],
      allowlist: ['allowed.example', 42],
      stats: { scansRun: 3, threatsFound: -2, popupsBlocked: 4, extra: 9 },
      extension: { lastSeen: '2026-01-01T00:00:00.000Z', version: 123, browser: ['x'] },
      unknownField: true
    };
    await writeFile(path.join(store.dataDir, 'config.json'), JSON.stringify(external), 0o600);
    await writeFile(path.join(store.dataDir, 'activity.json'), JSON.stringify([
      { id: 'evt_1', type: 'scan', title: 'External event', detail: 'ok', severity: 'info', ts: new Date().toISOString() },
      'garbage'
    ]), 0o600);
    await fsp.rm(store.scanFile);

    // Ensure mtimes differ even on filesystems with coarse timestamps.
    const future = Date.now() / 1000 + 5;
    await fsp.utimes(path.join(store.dataDir, 'config.json'), future, future);
    await fsp.utimes(path.join(store.dataDir, 'activity.json'), future, future);

    await store.refresh();
    const cfg = store.getConfig();
    assert.equal(cfg.settings.popupBlocker, false);
    assert.equal('bogus' in cfg.settings, false);
    assert.deepEqual(cfg.blocklist, ['example.com', 'tracker.example']);
    assert.deepEqual(cfg.allowlist, ['allowed.example']);
    assert.equal(cfg.stats.scansRun, 3);
    assert.equal(cfg.stats.threatsFound, 0);
    assert.equal(cfg.stats.popupsBlocked, 4);
    assert.equal(cfg.stats.extra, undefined);
    assert.equal(cfg.extension.lastSeen, '2026-01-01T00:00:00.000Z');
    assert.equal(cfg.extension.version, null);
    assert.equal(cfg.extension.browser, null);
    assert.equal(store.latestScan, null);
    assert.equal(store.activity.length, 1);
    assert.equal(store.activity[0].title, 'External event');
  });
});

test('corrupt JSON files fall back to safe defaults rather than crashing', async () => {
  const dir = await makeTempDir('mp-store-corrupt-');
  try {
    await writeFile(path.join(dir, 'config.json'), '{not json', 0o600);
    await writeFile(path.join(dir, 'activity.json'), '{nope', 0o600);
    await writeFile(path.join(dir, 'scan-latest.json'), '{nope', 0o600);
    const store = new Store(dir);
    await store.init();
    assert.deepEqual(store.getSettings(), { ...DEFAULT_SETTINGS });
    assert.deepEqual(store.activity, []);
    assert.equal(store.latestScan, null);
  } finally {
    await removeDir(dir);
  }
});
