// The app, sync, CSV import and the extension in headless Firefox, driven through geckodriver.
// Two Firefox instances with separate profiles stand in for two devices.
// Run with: npm run test:firefox   (skips with a message when geckodriver is not installed)
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchFirefox, firefoxUnavailable } from './webdriver.mjs';
import { startEnvironment, createChecker, sleep } from './env.mjs';
import { startFixtureSite } from './fixture-site.mjs';
import { unlockVault } from '../../js/crypto.js';
import { fillLogin } from '../../extension/fill.js';

const unavailable = firefoxUnavailable();
if (unavailable) {
  console.log(`Skipped the Firefox checks: ${unavailable}`);
  process.exit(0);
}

const EXTENSION_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'extension');
const env = await startEnvironment();
const { origin: ORIGIN, shots: SHOTS, syncFile: SYNC_FILE } = env;
const fixture = await startFixtureSite();
const { check, finish } = createChecker();

// Test value only. It exists in throwaway browser profiles that are deleted afterwards.
const MASTER = 'orbit maple velvet canyon 42';
const XSS_TITLE = '<img src=x onerror="window.__xss=1">';

function helpers(page) {
  const q = (sel) => JSON.stringify(sel);
  return {
    screen: () => page.evaluate('document.body.dataset.screen'),
    text: (sel) => page.evaluate(`document.querySelector(${q(sel)})?.textContent ?? null`),
    visible: (sel) => page.evaluate(`(() => { const el = document.querySelector(${q(sel)}); if (!el) return false; const r = el.getBoundingClientRect(); return !el.closest('[hidden]') && r.width > 0 && r.height > 0; })()`),
    titles: () => page.evaluate(`[...document.querySelectorAll('.entry-title')].map(t => t.textContent)`),
    waitToast: (pattern, label) => page.waitFor(`[...document.querySelectorAll('.toast')].some(t => ${pattern}.test(t.textContent))`, 10000, `toast ${label}`),
    waitTitles: (expected, label) =>
      page.waitFor(`JSON.stringify([...document.querySelectorAll('.entry-title')].map(t => t.textContent).sort()) === ${JSON.stringify(JSON.stringify([...expected].sort()))}`, 10000, label),
    async addLogin({ title, username = '', password = '', url = '' }) {
      await page.click('.topbar [data-action="new-entry"]');
      await page.waitFor(`document.querySelector('#dlg-entry').open`);
      await page.fill('#entry-title', title);
      if (username) await page.fill('#entry-username', username);
      if (password) await page.fill('#entry-password', password);
      if (url) await page.fill('#entry-url', url);
      await page.click('#entry-form [type="submit"]');
      await page.waitFor(`!document.querySelector('#dlg-entry').open`, 4000, `entry dialog closes for ${title}`);
    },
    selectLogin: (title) => page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.querySelector('.entry-title').textContent === ${q(title)}).click()`),
    closeDialogs: () => page.evaluate(`document.querySelectorAll('dialog[open]').forEach(d => d.close())`),
    nudge: () => page.evaluate(`window.dispatchEvent(new Event('focus'))`),
    /** What is stored in this browser: the raw IndexedDB record. */
    stored: () =>
      page.evaluate(`new Promise((resolve, reject) => { const open = indexedDB.open('pass-vault'); open.onerror = () => reject(open.error); open.onsuccess = () => { const get = open.result.transaction('vault').objectStore('vault').get('current'); get.onsuccess = () => resolve(JSON.stringify(get.result ?? null)); get.onerror = () => reject(get.error); }; })`),
  };
}

let A;
let B;
try {
  A = await launchFirefox();
  const a = helpers(A);

  console.log('\n# The app in Firefox');
  await A.goto(ORIGIN + '/');
  await A.waitFor(`document.body.dataset.screen === 'setup'`, 15000, 'setup screen');
  check('the app starts and shows setup', true);
  check('fonts load from the app itself', await A.evaluate(`document.fonts.ready.then(() => document.fonts.check('16px Geist') && document.fonts.check('16px "Geist Mono"'))`));
  await A.fill('#setup-password', 'password1234');
  await A.fill('#setup-confirm', 'password1234');
  await A.click('#setup-form [type="submit"]');
  await sleep(200);
  check('a weak master password is refused', (await a.screen()) === 'setup' && /easy to guess/.test(await a.text('#setup-password-error')));
  await A.fill('#setup-password', MASTER);
  await A.fill('#setup-confirm', MASTER);
  await A.click('#setup-ack');
  await A.click('#setup-form [type="submit"]');
  await A.waitFor(`document.body.dataset.screen === 'vault'`, 20000, 'vault opens');
  check('a vault is created', true);

  await a.addLogin({ title: 'Firefox bank', username: 'fay@bank.example', password: 'Fx-secret-pw-64!', url: 'bank.example/login' });
  await a.addLogin({ title: XSS_TITLE, username: 'x', password: 'Another-pw-19?', url: 'xss.example' });
  await a.waitTitles(['Firefox bank', XSS_TITLE], 'two logins listed');
  check('logins are saved and listed', true);
  // WebDriver reports undefined as null, so ask the page a yes or no question instead.
  const xssA = await A.evaluate(`({ ran: '__xss' in window, images: document.querySelectorAll('#entry-list img, #detail img').length, asText: [...document.querySelectorAll('.entry-title')].some(t => t.textContent === ${JSON.stringify(XSS_TITLE)}) })`);
  check('markup in a login name is shown as text and never runs', xssA.ran === false && xssA.images === 0 && xssA.asText === true, JSON.stringify(xssA));
  await sleep(300);
  const stored = await a.stored();
  check('browser storage holds ciphertext only', /"format":"pass-vault"/.test(stored) && !/Firefox bank|bank\.example|Fx-secret|fay@/.test(stored));

  await A.fill('#search', 'bank fay');
  await a.waitTitles(['Firefox bank'], 'search narrows the list');
  check('search filters logins', true);
  await A.evaluate(`document.querySelector('[data-action="clear-search"]')?.click() ?? (document.querySelector('#search').value = '', document.querySelector('#search').dispatchEvent(new Event('input')))`);
  await a.waitTitles(['Firefox bank', XSS_TITLE], 'search cleared');
  await a.selectLogin('Firefox bank');
  await A.waitFor(`document.querySelector('#detail-title')?.textContent === 'Firefox bank'`);
  check('the password is masked until revealed', !/Fx-secret/.test(await a.text('#detail')));
  await A.click('#detail [data-action="reveal-password"]');
  check('reveal shows the password', (await a.text('#detail-password')) === 'Fx-secret-pw-64!');
  await A.click('#detail [data-action="copy-field"][data-field="password"]');
  await a.waitToast('/Password copied/', 'copied');
  check('copying a password works and announces the clipboard timer', /clears it after 20 seconds/.test((await A.evaluate(`[...document.querySelectorAll('.toast')].map(t => t.textContent).join('|')`))));
  check('the copied password is on the clipboard', (await A.evaluate(`navigator.clipboard.readText()`).catch((err) => String(err))) === 'Fx-secret-pw-64!');

  await A.click('.topbar [data-action="open-generator"]');
  await A.waitFor(`document.querySelector('#dlg-generator').open`);
  const generated = await a.text('#gen-output');
  check('the generator produces a password of the chosen length', generated.length === Number(await A.evaluate(`document.querySelector('#gen-length').value`)) && generated.length >= 12, generated.length);
  await A.press('Escape');
  await A.waitFor(`!document.querySelector('#dlg-generator').open`, 3000, 'Escape closes the dialog');
  check('Escape closes a dialog', true);
  await A.screenshot(path.join(SHOTS, 'firefox-01-vault.png'));

  await A.click('.topbar [data-action="lock"]');
  await A.waitFor(`document.body.dataset.screen === 'unlock'`);
  check('locking wipes decrypted data from the page', (await A.evaluate(`document.querySelector('#entry-list').children.length + document.querySelector('#detail').children.length`)) === 0 && !/Firefox bank|Fx-secret/.test(await A.evaluate('document.body.textContent')));
  await A.fill('#unlock-password', 'this is not the password');
  await A.click('#unlock-form [type="submit"]');
  await A.waitFor(`!document.querySelector('#unlock-password-error').hidden`, 15000, 'unlock error');
  check('a wrong master password is refused', (await a.screen()) === 'unlock');
  await A.reload();
  await A.waitFor(`document.body.dataset.screen === 'unlock'`, 15000, 'unlock screen after reload');
  await A.fill('#unlock-password', MASTER);
  await A.click('#unlock-form [type="submit"]');
  await A.waitFor(`document.body.dataset.screen === 'vault'`, 20000, 'vault unlocks');
  await a.waitTitles(['Firefox bank', XSS_TITLE], 'logins survive a reload');
  check('the vault survives a reload and unlocks with the master password', true);

  await A.viewport(390, 800);
  await sleep(400);
  const narrow = await A.evaluate(`({ inner: innerWidth, scroll: document.documentElement.scrollWidth })`);
  if (narrow.inner <= 420) check('no horizontal overflow on a phone sized window', narrow.scroll <= narrow.inner, JSON.stringify(narrow));
  else console.log(`  note: Firefox would not shrink below ${narrow.inner}px, so the phone layout was not checked here`);
  await A.screenshot(path.join(SHOTS, 'firefox-02-narrow.png'));
  await A.viewport(1280, 800);
  await sleep(300);

  console.log('\n# Sync between two Firefox profiles');
  await A.click('.topbar [data-action="open-settings"]');
  await A.waitFor(`document.querySelector('#dlg-settings').open`);
  await A.click('#set-sync');
  await A.waitFor(`/In sync/.test(document.querySelector('#sync-status').textContent)`, 10000, 'in sync status');
  check('turning sync on writes the encrypted sync file', existsSync(SYNC_FILE) && !/Firefox bank|Fx-secret/.test(readFileSync(SYNC_FILE, 'utf8')));
  check('the sync file opens with the master password', (await unlockVault(JSON.parse(readFileSync(SYNC_FILE, 'utf8')), MASTER)).data.entries.length === 2);
  await a.closeDialogs();

  B = await launchFirefox();
  const b = helpers(B);
  await B.goto(ORIGIN + '/');
  await B.waitFor(`document.body.dataset.screen === 'setup' && !document.querySelector('#setup-sync').hidden`, 15000, 'sync offer on the second profile');
  await B.click('[data-action="join-sync"]');
  await B.waitFor(`document.querySelector('#dlg-backup').open`);
  await B.fill('#backup-password', MASTER);
  await B.click('#backup-submit');
  await B.waitFor(`document.body.dataset.screen === 'vault'`, 20000, 'second profile opens the vault');
  await b.waitTitles(['Firefox bank', XSS_TITLE], 'second profile has the logins');
  check('a second Firefox profile joins from the sync file', true);
  await b.addLogin({ title: 'From the second profile', username: 'sol', password: 'Second-pw-88$', url: 'second.example' });
  await sleep(2500);
  await a.nudge();
  await a.waitTitles(['Firefox bank', 'From the second profile', XSS_TITLE], 'first profile receives the new login');
  check('a login added in one profile reaches the other', true);

  console.log('\n# CSV import in Firefox');
  const csv = 'name,url,username,password\nImported shop,https://shop.example/,ivy,"Shop,pw ""1"""\nFirefox bank,https://bank.example/login,fay@bank.example,Fx-secret-pw-64!\n';
  await A.evaluate(`(() => { const input = document.querySelector('#csv-input'); const data = new DataTransfer(); data.items.add(new File([${JSON.stringify(csv)}], 'passwords.csv', { type: 'text/csv' })); input.files = data.files; input.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await A.waitFor(`document.querySelector('#dlg-confirm').open`, 5000, 'csv confirm');
  check('the CSV import is summarised first', (await a.text('#confirm-title')) === 'Import 1 login?' && /1 row already in your vault/.test(await a.text('#confirm-message')));
  await A.click('#confirm-submit');
  await a.waitToast('/Imported 1 login/', 'imported');
  check('the new login is imported and the duplicate is left out', (await a.titles()).length === 4 && (await a.titles()).includes('Imported shop'));

  // Wait until the first profile has written the imported login to the sync file.
  for (let i = 0; i < 40; i++) {
    if ((await unlockVault(JSON.parse(readFileSync(SYNC_FILE, 'utf8')), MASTER)).data.entries.length === 4) break;
    await sleep(250);
  }

  console.log('\n# The extension in Firefox');
  const base = await B.installExtension(EXTENSION_DIR, 'pass-vault@localhost');
  check('the unpacked extension installs in Firefox', /^moz-extension:\/\/[0-9a-f-]{36}$/.test(base), base);
  await B.goto(`${base}/options.html`);
  await B.waitFor(`document.querySelector('#port').value !== ''`, 5000, 'options page loads');
  await B.fill('#port', String(new URL(ORIGIN).port));
  await B.click('#port-form [type="submit"]');
  await B.waitFor(`!document.querySelector('#status').hidden`, 5000, 'port saved');
  check('the options page saves the server port', /Saved/.test(await b.text('#status')));

  await B.goto(`${base}/popup.html`);
  await B.waitFor(`document.querySelector('#view-loading').hidden`, 15000, 'popup finished loading');
  const firstView = await B.evaluate(`['message','unlock','list'].find(v => !document.querySelector('#view-' + v).hidden)`);
  check('the popup reaches the local server and asks for the master password', firstView === 'unlock', `${firstView}: ${await b.text('#message-title')}`);
  await B.fill('#password', 'not the right password');
  await B.click('#unlock-submit');
  await B.waitFor(`!document.querySelector('#password-error').hidden`, 15000, 'wrong password error');
  check('a wrong password is refused in the popup', /did not unlock/.test(await b.text('#password-error')));
  await B.click('#keep');
  await B.fill('#password', MASTER);
  await B.click('#unlock-submit');
  await B.waitFor(`!document.querySelector('#view-list').hidden`, 20000, 'popup list');
  const popupRows = await B.evaluate(`[...document.querySelectorAll('.row .title-4')].map(r => r.textContent)`);
  check('the popup decrypts and lists the logins', popupRows.length === 4 && popupRows.includes('From the second profile'), JSON.stringify(popupRows));
  check('nothing can be filled into a tab that is not a web page', (await B.evaluate(`document.querySelectorAll('[data-action="fill"]').length`)) === 0);
  const xssB = await B.evaluate(`({ ran: '__xss' in window, images: document.querySelectorAll('#groups img').length, asText: [...document.querySelectorAll('.row .title-4')].some(t => t.textContent === ${JSON.stringify(XSS_TITLE)}) })`);
  check('markup in a login name is plain text in the popup too', xssB.ran === false && xssB.images === 0 && xssB.asText === true, JSON.stringify(xssB));
  check('the key is held in memory only session storage', (await B.evaluate(`browser.storage.session.get(null).then((all) => Object.keys(all).join())`)) === 'session');
  await B.screenshot(path.join(SHOTS, 'firefox-03-popup.png'));
  await B.reload();
  await B.waitFor(`document.querySelector('#view-loading').hidden`, 15000, 'popup reloads');
  check('reopening within the time limit skips the password', await B.evaluate(`!document.querySelector('#view-list').hidden`));
  await B.click('#lock');
  await B.waitFor(`!document.querySelector('#view-unlock').hidden`, 5000, 'popup locks');
  check('lock forgets the key', (await B.evaluate(`browser.storage.session.get(null).then((all) => Object.keys(all).length)`)) === 0);

  // The function the extension injects into pages, run against real forms in Firefox.
  const login = { username: 'ana@fixture.example', password: 'Fixture-pw "quoted" 42!', origin: fixture.origin };
  await B.goto(`${fixture.origin}/login`);
  const filled = await B.evaluate(`(${fillLogin.toString()})(${JSON.stringify(login)})`);
  const values = await B.evaluate(`Object.fromEntries([...document.querySelectorAll('input[id]')].map(i => [i.id, i.value]))`);
  check('the fill function fills the sign in form', filled.ok && values.email === login.username && values.pw === login.password, JSON.stringify(filled));
  check('and leaves search, hidden, disabled and sign up fields alone', [values.q, values['hidden-user'], values.locked, values['new-user'], values['new-pw']].join('') === '');
  check('the page is told through input events', (await B.evaluate('window.__model.pw')) === login.password);
  const moved = await B.evaluate(`(${fillLogin.toString()})(${JSON.stringify({ ...login, origin: 'http://127.0.0.1:1' })})`);
  check('it refuses when the page is on another origin, even on the same host', moved.ok === false && moved.reason === 'moved');
  await B.goto(`${fixture.origin}/step`);
  await B.evaluate(`(${fillLogin.toString()})(${JSON.stringify(login)})`);
  check('it fills a username only step', (await B.evaluate(`document.querySelector('#user').value`)) === login.username);

  await A.harvest();
  await B.harvest();
  check('no script errors or CSP violations in the first profile', A.problems.length === 0, A.problems.join(' | '));
  check('no script errors or CSP violations in the second profile', B.problems.length === 0, B.problems.join(' | '));
} catch (err) {
  check('run completed without a harness error', false, err.stack);
  await A?.screenshot(path.join(SHOTS, 'firefox-error-A.png')).catch(() => {});
  await B?.screenshot(path.join(SHOTS, 'firefox-error-B.png')).catch(() => {});
} finally {
  await A?.close();
  await B?.close();
  await fixture.stop();
  await env.stop();
}

process.exit(finish());
