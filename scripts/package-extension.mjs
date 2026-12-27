#!/usr/bin/env node
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildExtension } from './build-extension.mjs';
import { zipDirectory } from './zip.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(await fsp.readFile(path.join(ROOT, 'package.json'), 'utf8'));
await buildExtension();
const zipPath = path.join(ROOT, 'dist', `matrix-protector-extension-${pkg.version}.zip`);
const result = await zipDirectory(path.join(ROOT, 'extension'), zipPath);
console.log(`Packaged extension: ${path.relative(ROOT, result.zipPath)} (${result.entries} files, ${(result.bytes / 1024).toFixed(1)} KB)`);
