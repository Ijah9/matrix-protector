#!/usr/bin/env node
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { collectDirectory, createZip } from './zip.mjs';
import { buildExtension } from './build-extension.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(await fsp.readFile(path.join(ROOT, 'package.json'), 'utf8'));
await buildExtension();

// Keep the generated extension zip and release archives out of the source archive.
const entries = (await collectDirectory(ROOT, { prefix: 'matrix-protector/', exclude: ['node_modules', '.git', '.DS_Store', 'dist', '.ql', 'coverage', '.env'] }))
  .filter((entry) => !/\.(log|bak)$/.test(entry.name))
  .filter((entry) => !entry.name.startsWith('matrix-protector/dist/'));
const zipBuffer = createZip(entries);
const distDir = path.join(ROOT, 'dist');
await fsp.mkdir(distDir, { recursive: true });
const zipName = `matrix-protector-${pkg.version}.zip`;
const zipPath = path.join(distDir, zipName);
await fsp.writeFile(zipPath, zipBuffer);
console.log(`Packaged release: ${path.relative(ROOT, zipPath)} (${entries.length} files, ${(zipBuffer.length / 1024).toFixed(1)} KB)`);
