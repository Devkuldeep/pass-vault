#!/usr/bin/env node
// Renders the product screenshots and the social preview image used by the website in docs/.
// The vault shown is fictional sample data, restored into a throwaway browser profile.
// Run with: npm run build:site-images   (needs Chrome or Chromium, like the browser tests)

import { mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch } from '../test/e2e/cdp.mjs';
import { startEnvironment, sleep } from '../test/e2e/env.mjs';
import { createVault } from '../js/crypto.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const OUT = path.join(ROOT, 'docs', 'assets');
const MASTER = 'orbit maple velvet canyon 42'; // sample vault only

// Fixed "now" for the sample data, so relative dates in the screenshots read naturally.
const DAY = 864e5;
const ago = (days) => new Date(Date.now() - days * DAY).toISOString();
let seq = 0;
const login = (title, username, password, url, { created, updated = created, changed = updated, favorite = false, notes = '' }) => ({
  id: `sample-${String(++seq).padStart(4, '0')}-${title.toLowerCase().replace(/[^a-z]+/g, '')}`.slice(0, 60),
  title,
  username,
  password,
  url,
  notes,
  favorite,
  createdAt: ago(created),
  updatedAt: ago(updated),
  passwordChangedAt: ago(changed),
});

const SAMPLE = {
  version: 1,
  createdAt: ago(640),
  entries: [
    login('Northwind Bank', 'maya.okafor@lumenmail.com', 'vR4#tq8Lm!Wz2pKe7Yb', 'https://online.northwindbank.com/login', { created: 611, updated: 68, changed: 68, favorite: true, notes: 'Card ends in 4417. Branch: Elm Street.' }),
    login('Lumen Mail', 'maya.okafor@lumenmail.com', 'Gx9&hP2sNw!4cRtL', 'https://lumenmail.com', { created: 640, updated: 143, changed: 143, favorite: true }),
    login('Fernhill Energy', 'maya.okafor', 'Copper kettle 19', 'https://account.fernhillenergy.com', { created: 402, updated: 211, changed: 211 }),
    login('Marlowe Books', 'maya.o', 'Copper kettle 19', 'https://marlowebooks.com/signin', { created: 377, updated: 377, changed: 377 }),
    login('Cobalt Cloud Console', 'maya@okafor.studio', 'pL7!xQ3#nV9wZr2Ks8Ft', 'https://console.cobaltcloud.io', { created: 290, updated: 12, changed: 12 }),
    login('Tidewater Insurance', 'MOKAFOR83', 'Tide!water2023rocks', 'https://my.tidewaterinsurance.com', { created: 521, updated: 433, changed: 433, notes: 'Policy TW 0081 3365 2' }),
    login('Quill Notes', 'mayaokafor', 'quill123', 'https://quillnotes.app', { created: 96, updated: 96, changed: 96 }),
    login('Brightline Rail', 'maya.okafor@lumenmail.com', 'Ws5$eM8!kD3qYh6N', 'https://brightlinerail.com/account', { created: 188, updated: 31, changed: 31, favorite: true }),
    login('Harbor Credit Union', '40021973', 'Hc!8zT4wQ9#mV2xL', 'https://hcu.org/online', { created: 455, updated: 87, changed: 87 }),
    login('Home router', 'admin', 'kE9#vT2!pW7zQx', 'http://192.168.1.1', { created: 233, updated: 233, changed: 233 }),
  ],
  deleted: [],
  retiredSalts: [],
  settings: { autoLockMinutes: 5, lockOnHide: false, clipboardSeconds: 20, lastBackupAt: ago(6), syncEnabled: true },
};

async function shoot(page, file, { width, height, scale = 2, format = 'webp', quality = 88 }) {
  await page.cmd('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
  await sleep(700);
  const { data } = await page.cmd('Page.captureScreenshot', { format, quality: format === 'png' ? undefined : quality });
  writeFileSync(path.join(OUT, file), Buffer.from(data, 'base64'));
  console.log(`docs/assets/${file}`);
}

/** Serve docs/ the way GitHub Pages does, under /pass-vault/. */
async function serveDocs() {
  const docs = path.join(ROOT, 'docs');
  const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.webp': 'image/webp', '.png': 'image/png', '.woff2': 'font/woff2' };
  const server = http.createServer(async (req, res) => {
    let rel = decodeURIComponent(new URL(req.url, 'http://x').pathname).replace(/^\/pass-vault/, '');
    if (rel.endsWith('/')) rel += 'index.html';
    const file = path.join(docs, rel);
    if (!file.startsWith(docs)) return res.writeHead(403).end();
    try {
      const body = await readFile(file);
      res.writeHead(200, { 'Content-Type': types[path.extname(file)] ?? 'application/octet-stream' }).end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}/pass-vault/`, close: () => new Promise((resolve) => server.close(resolve)) };
}

mkdirSync(OUT, { recursive: true });
const env = await startEnvironment();
const browser = await launch({ scratch: env.scratch });
try {
  const backup = path.join(env.scratch, 'sample-backup.json');
  writeFileSync(backup, JSON.stringify((await createVault(MASTER, SAMPLE)).envelope));

  const page = await browser.newPage();
  await page.cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
  await page.cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 2, mobile: false });
  await page.goto(env.origin + '/');
  await page.waitFor(`document.body.dataset.screen === 'setup'`);
  await page.click('#screen-setup [data-action="restore-backup"]').catch(() => {});
  await page.setFiles('#file-input', [backup]);
  await page.evaluate(`document.querySelector('#file-input').dispatchEvent(new Event('change'))`);
  await page.waitFor(`document.querySelector('#dlg-backup').open`);
  await page.fill('#backup-password', MASTER);
  await page.click('#backup-submit');
  await page.waitFor(`document.body.dataset.screen === 'vault'`, 20000);
  await page.waitFor(`/Sync is on/.test(document.querySelector('#detail').textContent)`, 10000);
  const tidy = `(() => { const t = document.querySelector('#toasts'); t.replaceChildren(); if (t.matches(':popover-open')) t.hidePopover(); document.activeElement?.blur(); })()`;
  await sleep(500);
  await page.evaluate(tidy);
  await page.cmd('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1270, y: 790 });
  await shoot(page, 'vault-health.webp', { width: 1280, height: 800 });

  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find((r) => r.textContent.includes('Northwind Bank')).click()`);
  await page.waitFor(`document.querySelector('#detail-title')?.textContent === 'Northwind Bank'`);
  await page.evaluate(tidy);
  await page.cmd('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1270, y: 790 });
  await shoot(page, 'vault-detail.webp', { width: 1280, height: 800 });

  // Social preview: the top of the website itself.
  const site = await serveDocs();
  try {
    const card = await browser.newPage();
    await card.cmd('Emulation.setDeviceMetricsOverride', { width: 1200, height: 630, deviceScaleFactor: 1, mobile: false });
    await card.goto(site.url);
    await card.evaluate(`document.fonts.ready`);
    await card.evaluate(`document.documentElement.classList.add('capture')`);
    await shoot(card, 'og-image.png', { width: 1200, height: 630, scale: 1, format: 'png' });
  } finally {
    await site.close();
  }
} finally {
  await browser.close();
  await env.stop();
}
