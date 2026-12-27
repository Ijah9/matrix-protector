#!/usr/bin/env node
/**
 * Zero-dependency static checks: JS syntax, JSON validity, extension manifest
 * references, DNR ruleset shape, icons and generated rules freshness.
 */
import { spawnSync } from 'node:child_process';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BUILTIN_BLOCKLIST } from '../src/data/builtin-blocklist.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];
let checked = 0;

async function walk(dir, out = []) {
  let entries = [];
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (['node_modules', '.git', 'dist', '.ql', 'coverage'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) await walk(full, out);
    else out.push(full);
  }
  return out;
}

const allFiles = await walk(ROOT);
const jsFiles = allFiles.filter((file) => /\.(?:m?js)$/.test(file));
for (const file of jsFiles) {
  const result = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
  checked += 1;
  if (result.status !== 0) errors.push(`JS syntax: ${path.relative(ROOT, file)}\n${result.stderr.trim()}`);
}

const jsonFiles = allFiles.filter((file) => file.endsWith('.json'));
for (const file of jsonFiles) {
  checked += 1;
  try {
    JSON.parse(await fsp.readFile(file, 'utf8'));
  } catch (error) {
    errors.push(`JSON parse: ${path.relative(ROOT, file)} — ${error.message}`);
  }
}

const extDir = path.join(ROOT, 'extension');
const manifestPath = path.join(extDir, 'manifest.json');
let manifest = null;
try {
  manifest = JSON.parse(await fsp.readFile(manifestPath, 'utf8'));
} catch (error) {
  errors.push(`Extension manifest unreadable: ${error.message}`);
}

if (manifest) {
  const referenced = new Set();
  for (const size of Object.keys(manifest.icons || {})) referenced.add(manifest.icons[size]);
  for (const size of Object.keys(manifest.action?.default_icon || {})) referenced.add(manifest.action.default_icon[size]);
  if (manifest.action?.default_popup) referenced.add(manifest.action.default_popup);
  if (manifest.background?.service_worker) referenced.add(manifest.background.service_worker);
  for (const script of manifest.content_scripts || []) {
    for (const file of [...(script.js || []), ...(script.css || [])]) referenced.add(file);
  }
  for (const resource of manifest.declarative_net_request?.rule_resources || []) referenced.add(resource.path);
  for (const relative of referenced) {
    checked += 1;
    try {
      const stat = await fsp.stat(path.join(extDir, relative));
      if (!stat.isFile() || stat.size === 0) errors.push(`Extension reference missing or empty: ${relative}`);
    } catch {
      errors.push(`Extension reference missing: ${relative}`);
    }
  }
  for (const size of ['16', '32', '48', '128']) {
    const icon = await fsp.readFile(path.join(extDir, 'icons', `icon${size}.png`)).catch(() => null);
    if (!icon || icon.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
      errors.push(`Extension icon${size}.png is missing or not a PNG`);
    }
  }
  const pkg = JSON.parse(await fsp.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  if (manifest.version !== pkg.version) errors.push(`Manifest version ${manifest.version} does not match package version ${pkg.version}`);
}

const rulesPath = path.join(extDir, 'rules', 'ad-trackers.json');
try {
  const rules = JSON.parse(await fsp.readFile(rulesPath, 'utf8'));
  const ids = new Set();
  const domains = new Set();
  for (const rule of rules) {
    if (!Number.isInteger(rule.id) || rule.id < 1 || ids.has(rule.id)) errors.push(`DNR rule id invalid or duplicated: ${rule.id}`);
    ids.add(rule.id);
    if (rule.action?.type !== 'block') errors.push(`DNR rule ${rule.id} action must be block`);
    if (!Array.isArray(rule.condition?.requestDomains) || rule.condition.requestDomains.length !== 1) errors.push(`DNR rule ${rule.id} needs one requestDomains entry`);
    else domains.add(rule.condition.requestDomains[0]);
    if (!Array.isArray(rule.condition?.resourceTypes) || !rule.condition.resourceTypes.length) errors.push(`DNR rule ${rule.id} needs resourceTypes`);
  }
  for (const entry of BUILTIN_BLOCKLIST) {
    if (!domains.has(entry.domain)) errors.push(`DNR ruleset missing built-in domain: ${entry.domain}`);
  }
  checked += 1;
} catch (error) {
  errors.push(`DNR ruleset unreadable: ${error.message}`);
}

const requiredBrand = ['logo-mark.svg', 'icon-512.png', 'icon-1024.png'];
for (const name of requiredBrand) {
  const stat = await fsp.stat(path.join(ROOT, 'assets', 'brand', name)).catch(() => null);
  if (!stat || stat.size === 0) errors.push(`Brand asset missing: assets/brand/${name}`);
  checked += 1;
}

const webDir = path.join(ROOT, 'src', 'web');
for (const name of ['index.html', 'app.js', 'styles.css']) {
  const stat = await fsp.stat(path.join(webDir, name)).catch(() => null);
  if (!stat || stat.size === 0) errors.push(`Web asset missing: src/web/${name}`);
  checked += 1;
}

if (errors.length) {
  console.error(`Check failed with ${errors.length} problem${errors.length === 1 ? '' : 's'}:`);
  for (const error of errors) console.error(`  ✗ ${error}`);
  process.exit(1);
}
console.log(`Check passed: ${checked} static checks across ${jsFiles.length} scripts, ${jsonFiles.length} JSON files, extension references and DNR rules.`);
