#!/usr/bin/env node
// Copies the files the browser extension and the website share with the app into extension/ and docs/.
// An extension can only load files from its own folder, and GitHub Pages serves only docs/, so these are real copies.
// Run with: npm run build:extension   (test/extension.test.mjs fails if a copy is stale)

import { copyFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

export const SHARED_FILES = [
  ['js/crypto.js', 'extension/lib/crypto.js'],
  ['assets/fonts/Geist-Variable.woff2', 'extension/fonts/Geist-Variable.woff2'],
  ['assets/fonts/GeistMono-Variable.woff2', 'extension/fonts/GeistMono-Variable.woff2'],
  ['assets/fonts/OFL.txt', 'extension/fonts/OFL.txt'],
  ['assets/PHOSPHOR-LICENSE.txt', 'extension/PHOSPHOR-LICENSE.txt'],
  ['assets/favicon.svg', 'docs/assets/favicon.svg'],
  ['assets/fonts/Geist-Variable.woff2', 'docs/assets/fonts/Geist-Variable.woff2'],
  ['assets/fonts/GeistMono-Variable.woff2', 'docs/assets/fonts/GeistMono-Variable.woff2'],
  ['assets/fonts/OFL.txt', 'docs/assets/fonts/OFL.txt'],
  ['assets/PHOSPHOR-LICENSE.txt', 'docs/assets/PHOSPHOR-LICENSE.txt'],
];

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const [from, to] of SHARED_FILES) {
    mkdirSync(path.dirname(path.join(ROOT, to)), { recursive: true });
    copyFileSync(path.join(ROOT, from), path.join(ROOT, to));
    console.log(`${from} -> ${to}`);
  }
}
