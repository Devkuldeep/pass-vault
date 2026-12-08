// Timed protections in headless Chrome: auto lock, lock on hide, clipboard clearing,
// toasts wiped on lock, dialog dismissal, and the file:// fallback. Takes about 30 seconds.
// Run with: npm run test:e2e
import { launch } from './cdp.mjs';
import { startEnvironment, createChecker, sleep } from './env.mjs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const env = await startEnvironment();
const { origin: ORIGIN, scratch: SCRATCH } = env;
const { check, failures, finish } = createChecker();
const INDEX_FILE = pathToFileURL(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'index.html')).href;

// Test value only. It exists in a throwaway browser profile that is deleted afterwards.
const MASTER = 'orbit maple velvet canyon 42';

const browser = await launch({ scratch: SCRATCH });
await browser.send('Browser.grantPermissions', { origin: ORIGIN, permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] });
const page = await browser.newPage();
await page.cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
await page.viewport(1280, 800);
const text = (sel) => page.evaluate(`document.querySelector(${JSON.stringify(sel)})?.textContent ?? null`);
const screen = () => page.evaluate('document.body.dataset.screen');
const unlock = async () => { await page.fill('#unlock-password', MASTER); await page.press('Enter', 'Enter', 13); await page.waitFor(`document.body.dataset.screen === 'vault'`, 10000, 'unlock'); };
const setSelect = (id, value) => page.evaluate(`(() => { const s = document.querySelector('#${id}'); s.value = '${value}'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);

try {
  await page.goto(ORIGIN + '/');
  await page.waitFor(`document.body.dataset.screen === 'setup'`);
  await page.fill('#setup-password', MASTER); await page.fill('#setup-confirm', MASTER);
  await page.click('#setup-ack'); await page.press('Enter', 'Enter', 13);
  await page.waitFor(`document.body.dataset.screen === 'vault'`, 15000, 'vault');
  check('Enter submits the setup form', true);

  await page.click('.topbar [data-action="new-entry"]');
  await page.fill('#entry-title', 'Northwind Bank'); await page.fill('#entry-password', 'vJ7#mQ2x!Lp9@Zr4wT');
  await page.press('Enter', 'Enter', 13);
  await page.waitFor(`document.querySelectorAll('.entry-row').length === 1`, 4000, 'entry saved with Enter');

  console.log('\n# Toasts do not outlive the session');
  await page.waitFor(`/Northwind Bank/.test(document.querySelector('#toasts').textContent)`, 3000, 'saved toast');
  check('a toast naming the login is on screen', /Northwind Bank/.test(await text('#toasts')));
  await page.click('.topbar [data-action="lock"]');
  check('locking removes it immediately', (await text('#toasts')) === '' && !/Northwind/.test(await page.evaluate('document.documentElement.innerHTML')));
  await unlock();

  console.log('\n# Clipboard clearing');
  await page.click('.topbar [data-action="open-settings"]');
  await setSelect('set-clipboard', '10'); await setSelect('set-autolock', '1');
  await page.click('#dlg-settings [data-action="close-dialog"]');
  await page.click('.entry-row');
  await page.click('#detail [data-action="copy-field"][data-field="password"]');
  await sleep(300);
  check('password is on the clipboard', (await page.evaluate('navigator.clipboard.readText()')) === 'vJ7#mQ2x!Lp9@Zr4wT');
  await sleep(8000);
  check('still there before the timer ends', (await page.evaluate('navigator.clipboard.readText()')) === 'vJ7#mQ2x!Lp9@Zr4wT');
  await sleep(2500);
  check('clipboard is emptied after 10 seconds', (await page.evaluate('navigator.clipboard.readText()')) === '');

  await page.click('#detail [data-action="copy-field"][data-field="password"]');
  await sleep(300);
  await page.click('.topbar [data-action="lock"]');
  await sleep(300);
  check('locking empties the clipboard right away', (await page.evaluate('navigator.clipboard.readText()')) === '');
  await unlock();

  console.log('\n# Auto lock');
  check('unlocked and idle timer is set to 1 minute', (await screen()) === 'vault');
  await sleep(6000);
  check('stays unlocked while the minute has not passed', (await screen()) === 'vault');
  // Jump the clock 61 seconds forward instead of waiting.
  await page.evaluate(`(() => { const real = Date.now.bind(Date); const jump = 61_000; Date.now = () => real() + jump; })()`);
  await page.waitFor(`document.body.dataset.screen === 'unlock'`, 7000, 'auto lock');
  check('locks after a minute without activity', /Locked after 1 minute without activity/.test(await text('#unlock-notice')), await text('#unlock-notice'));
  await page.reload();
  await page.waitFor(`document.body.dataset.screen === 'unlock'`);
  await unlock();

  console.log('\n# Lock when hidden');
  await page.evaluate(`(() => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => true }); document.dispatchEvent(new Event('visibilitychange')); })()`);
  await sleep(100);
  check('off by default: hiding the tab does not lock', (await screen()) === 'vault');
  await page.evaluate(`delete document.hidden`);
  await page.click('.topbar [data-action="open-settings"]');
  await page.click('#set-lockhide');
  await page.click('#dlg-settings [data-action="close-dialog"]');
  await sleep(100);
  await page.evaluate(`(() => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => true }); document.dispatchEvent(new Event('visibilitychange')); })()`);
  await sleep(150);
  check('when enabled, hiding the tab locks at once', (await screen()) === 'unlock' && /tab was hidden/.test(await text('#unlock-notice')));
  await page.evaluate(`delete document.hidden`);
  await unlock();
  await page.click('.topbar [data-action="open-settings"]');
  check('settings were saved encrypted and restored', await page.evaluate(`document.querySelector('#set-lockhide').checked && document.querySelector('#set-clipboard').value === '10' && document.querySelector('#set-autolock').value === '1'`));

  console.log('\n# Backdrop and Escape');
  await page.clickAt(20, 400);
  await sleep(150);
  check('clicking the backdrop closes a dialog', !(await page.evaluate(`document.querySelector('#dlg-settings').open`)));
  await page.click('.topbar [data-action="new-entry"]');
  await page.fill('#entry-notes', 'some text to select');
  // A drag that starts inside the dialog and ends on the backdrop must not close it.
  await page.cmd('Input.dispatchMouseEvent', { type: 'mousePressed', x: 640, y: 580, button: 'left', clickCount: 1 });
  await page.cmd('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 100, y: 580, button: 'left' });
  await page.cmd('Input.dispatchMouseEvent', { type: 'mouseReleased', x: 100, y: 580, button: 'left', clickCount: 1 });
  await sleep(150);
  check('a text selection drag ending on the backdrop keeps the editor open', await page.evaluate(`document.querySelector('#dlg-entry').open`));
  await page.press('Escape', 'Escape', 27);

  check('no console errors, exceptions or CSP violations', page.problems.length === 0, page.problems.join(' | '));

  console.log('\n# Opened as a file instead of through the server');
  const filePage = await browser.newPage();
  await filePage.goto(INDEX_FILE);
  await sleep(5200);
  check('the app does not half run from file://', (await filePage.evaluate('document.body.dataset.screen')) === 'boot');
  check('a hint explains how to start it', await filePage.evaluate(`getComputedStyle(document.querySelector('.boot-hint')).opacity === '1' && /npm start/.test(document.querySelector('.boot-hint').textContent)`));
  await filePage.screenshot(path.join(env.shots, '19-file-url.png'));
} catch (err) {
  failures.push('script aborted: ' + err.message);
  console.log('\nABORTED: ' + err.stack + '\nproblems: ' + page.problems.join(' | '));
} finally {
  await browser.close();
  await env.stop();
}

process.exit(finish());
