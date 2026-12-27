#!/usr/bin/env node
/**
 * Generate the extension's static declarativeNetRequest ruleset from the
 * curated built-in block list and keep the manifest version in sync.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BUILTIN_BLOCKLIST } from '../src/data/builtin-blocklist.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RESOURCE_TYPES = [
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object',
  'xmlhttprequest', 'ping', 'media', 'websocket', 'other'
];

export async function buildExtension() {
  const pkg = JSON.parse(await fsp.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  const rules = BUILTIN_BLOCKLIST.map((entry, index) => ({
    id: index + 1,
    priority: 1,
    action: { type: 'block' },
    condition: {
      requestDomains: [entry.domain],
      resourceTypes: RESOURCE_TYPES
    }
  }));
  const rulesPath = path.join(ROOT, 'extension', 'rules', 'ad-trackers.json');
  await fsp.mkdir(path.dirname(rulesPath), { recursive: true });
  await fsp.writeFile(rulesPath, `${JSON.stringify(rules, null, 2)}\n`);

  const manifestPath = path.join(ROOT, 'extension', 'manifest.json');
  const manifest = JSON.parse(await fsp.readFile(manifestPath, 'utf8'));
  manifest.version = pkg.version;
  await fsp.writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  return { rules: rules.length, version: pkg.version };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await buildExtension();
  console.log(`Built extension ruleset: ${result.rules} curated ad/tracker domains (v${result.version}).`);
}
