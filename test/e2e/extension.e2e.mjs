// The real browser extension, loaded unpacked into headless Chrome.
// It reads the sync file from a test server, is unlocked in its popup, and fills a login
// form on a fixture site. Run with: npm run test:e2e
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch } from './cdp.mjs';
import { startEnvironment, createChecker, sleep } from './env.mjs';
import { startFixtureSite } from './fixture-site.mjs';
import { createVault } from '../../js/crypto.js';

const EXTENSION_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'extension');
const env = await startEnvironment();
const { origin: ORIGIN, scratch: SCRATCH, shots: SHOTS, syncFile: SYNC_FILE } = env;
const VAULT_PORT = Number(new URL(ORIGIN).port);
const { check, finish } = createChecker();

// Test value only. It exists in a throwaway browser profile that is deleted afterwards.
const MASTER = 'orbit maple velvet canyon 42';

const fixture = await startFixtureSite();
const SITE_PORT = fixture.port;
const SITE = fixture.origin;

const NOW = '2026-06-01T10:00:00.000Z';
const entry = (id, title, username, password, url) => ({ id, title, username, password, url, notes: 'private note', favorite: false, createdAt: NOW, updatedAt: NOW, passwordChangedAt: NOW });
const ENTRIES = [
  entry('entry-site-0001', 'Fixture site', 'ana@fixture.example', 'Fixture-pw "quoted" 42!', `${SITE}/login`),
  entry('entry-site-0002', 'Fixture site (second account)', 'ben', 'Second-pw-77', `${SITE}/`),
  entry('entry-other-001', 'Other bank', 'kim', 'Bank-pw-13', 'https://bank.example/login'),
  entry('entry-wrong-port', 'Same host, other port', 'pat', 'Port-pw-99', 'http://127.0.0.1:1/'),
  entry('entry-xss-00001', '<img src=x onerror="window.__xss=1">', 'x', 'y', 'https://xss.example/'),
];
async function writeSyncFile() {
  const { envelope } = await createVault(MASTER, { version: 1, createdAt: NOW, entries: ENTRIES, deleted: [], settings: {} });
  mkdirSync(path.dirname(SYNC_FILE), { recursive: true });
  writeFileSync(SYNC_FILE, JSON.stringify(envelope));
}

const browser = await launch({ scratch: SCRATCH, extensions: true, width: 900, height: 700 });
let popup;
let tab;

try {
  const extensionId = await browser.loadExtension(EXTENSION_DIR);
  check('the unpacked extension loads in Chrome', /^[a-p]{32}$/.test(extensionId), extensionId);
  const POPUP_URL = `chrome-extension://${extensionId}/popup.html`;

  // The site tab the popup acts on.
  tab = await browser.newPage();
  await tab.goto(`${SITE}/login`);

  // The popup is opened as a tab here, so tell it which tab is "the active one", and keep
  // it open after a fill so the result can be read. Everything else is the real extension.
  const worker = await (async () => {
    for (let i = 0; i < 50; i++) {
      const target = (await browser.targets()).find((t) => t.type === 'service_worker' && t.url.includes(extensionId));
      if (target) return browser.attach(target.targetId);
      await sleep(100);
    }
    throw new Error('extension service worker did not start');
  })();
  popup = await browser.newPage({
    preload: `
      if (location.protocol === 'chrome-extension:') {
        const query = chrome.tabs.query.bind(chrome.tabs);
        chrome.tabs.query = async () => (await query({})).filter((t) => t.url && t.url.includes(':${SITE_PORT}/'));
        window.close = () => { window.__closed = true; };
      }`,
  });
  await popup.cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
  await popup.viewport(360, 600);
  const text = (sel) => popup.evaluate(`document.querySelector(${JSON.stringify(sel)})?.textContent ?? null`);
  const shown = (sel) => popup.evaluate(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); return Boolean(el) && !el.closest('[hidden]'); })()`);
  const view = () => popup.evaluate(`['loading','message','unlock','list'].find(v => !document.querySelector('#view-' + v).hidden)`);
  const waitView = (name) => popup.waitFor(`!document.querySelector('#view-${name}').hidden`, 15000, `popup view ${name}`);
  const rows = () => popup.evaluate(`[...document.querySelectorAll('.row')].map(r => ({ title: r.querySelector('.title-4').textContent, fill: Boolean(r.querySelector('[data-action="fill"]')), group: r.closest('.group')?.querySelector('.group-title')?.textContent ?? '' }))`);
  const openPopup = async () => { await popup.goto(POPUP_URL); await popup.waitFor(`document.querySelector('#view-loading').hidden`, 15000, 'popup finished loading'); };
  const field = (id) => tab.evaluate(`document.getElementById(${JSON.stringify(id)}).value`);
  const sessionKeys = () => worker.evaluate(`chrome.storage.session.get(null).then(Object.keys)`);

  console.log('\n# Finding the app');
  await worker.evaluate(`chrome.storage.local.set({ port: 9 })`); // nothing listens on the discard port
  await openPopup();
  check('explains when Pass Vault is not running', (await view()) === 'message' && /not running/.test(await text('#message-title')) && await shown('#port-form'));
  await popup.fill('#port', 'abc');
  await popup.click('#port-form [type="submit"]');
  await sleep(150);
  check('the port field validates its input', /between 1 and 65535/.test(await text('#port-error')));
  await popup.fill('#port', String(VAULT_PORT));
  await popup.click('#port-form [type="submit"]');
  await popup.waitFor(`/Turn on sync/.test(document.querySelector('#message-title').textContent)`, 8000, 'sync off message');
  check('explains that sync must be on when there is no sync file', /Turn on the sync file|turn on the sync file/.test(await text('#message-body')));
  await popup.screenshot(path.join(SHOTS, 'ext-01-sync-off.png'));

  console.log('\n# Unlocking');
  await writeSyncFile();
  await popup.click('#message-action'); // "Open Pass Vault" opens the app in a tab and closes the popup
  await sleep(300);
  check('the message button opens the app', (await browser.targets()).some((t) => t.type === 'page' && t.url.startsWith(ORIGIN)));
  await openPopup();
  check('asks for the master password', (await view()) === 'unlock');
  check('shows which site the tab is on', (await text('#site')) === '127.0.0.1');
  await popup.screenshot(path.join(SHOTS, 'ext-02-unlock.png'));
  await popup.fill('#password', 'not the right password');
  await popup.click('#unlock-submit');
  await popup.waitFor(`!document.querySelector('#password-error').hidden`, 15000, 'wrong password error');
  check('a wrong password is refused', /did not unlock/.test(await text('#password-error')) && (await view()) === 'unlock');
  await popup.fill('#password', MASTER);
  await popup.click('#unlock-submit');
  await waitView('list');
  check('the password field is emptied after unlocking', (await popup.evaluate(`document.querySelector('#password').value`)) === '');

  console.log('\n# Matching');
  const listed = await rows();
  const fillable = listed.filter((r) => r.fill).map((r) => r.title);
  check('logins for this site are offered for filling, best match first', JSON.stringify(fillable) === JSON.stringify(['Fixture site', 'Fixture site (second account)']), JSON.stringify(listed));
  check('they are grouped under the site name', listed.filter((r) => r.fill).every((r) => r.group === 'For 127.0.0.1'));
  check('logins for other sites and other ports cannot be filled here', listed.filter((r) => !r.fill).map((r) => r.title).sort().join('|') === ['<img src=x onerror="window.__xss=1">', 'Other bank', 'Same host, other port'].sort().join('|'));
  check('markup in a login name is shown as text and never runs', (await popup.evaluate('window.__xss')) === undefined && (await popup.evaluate(`document.querySelectorAll('#groups img').length`)) === 0);
  check('notes and passwords are not rendered in the list', !/private note|Fixture-pw|Bank-pw/.test(await text('#groups')));
  await popup.screenshot(path.join(SHOTS, 'ext-03-list.png'));
  await popup.fill('#search', 'bank kim');
  await sleep(150);
  const found = await rows();
  check('search finds logins for other sites, still without a fill button', found.length === 1 && found[0].title === 'Other bank' && !found[0].fill);
  await popup.fill('#search', '');
  await sleep(150);

  console.log('\n# Filling');
  await popup.click('[data-action="fill"][data-id="entry-site-0001"]');
  await popup.waitFor('window.__closed === true', 8000, 'popup closes after filling');
  check('fills the username and password of the sign in form', (await field('email')) === 'ana@fixture.example' && (await field('pw')) === 'Fixture-pw "quoted" 42!');
  check('leaves search, hidden, disabled and sign up fields alone', (await field('q')) === '' && (await field('hidden-user')) === '' && (await field('locked')) === '' && (await field('new-user')) === '' && (await field('new-pw')) === '');
  const model = await tab.evaluate('window.__model');
  check('the page is told through input events, as typing would', model.email === 'ana@fixture.example' && model.pw === 'Fixture-pw "quoted" 42!' && (await tab.evaluate(`window.__events.includes('change:pw')`)));

  await tab.goto(`${SITE}/step`);
  await openPopup();
  check('with no stay unlocked choice, reopening asks for the password again', (await view()) === 'unlock' && (await sessionKeys()).length === 0);

  console.log('\n# Staying unlocked');
  await popup.click('#keep');
  await popup.fill('#password', MASTER);
  await popup.click('#unlock-submit');
  await waitView('list');
  check('the key is held in memory only session storage', JSON.stringify(await sessionKeys()) === '["session"]' && (await worker.evaluate(`chrome.storage.local.get(null).then((all) => JSON.stringify(Object.keys(all).sort()))`)) === '["keep","port"]');
  const alarm = await worker.evaluate(`chrome.alarms.get('pass-vault-lock').then((a) => a ? a.scheduledTime - Date.now() : null)`);
  check('a timer is set to forget the key after five minutes', alarm > 4 * 60_000 && alarm <= 5 * 60_000 + 1000, String(alarm));
  await popup.click('[data-action="fill"][data-id="entry-site-0002"]');
  await popup.waitFor('window.__closed === true', 8000, 'popup closes after filling the username step');
  check('fills a username only sign in step', (await field('user')) === 'ben');

  await openPopup();
  check('reopening within the time limit skips the password', (await view()) === 'list');
  await tab.goto(`${SITE}/none`);
  await popup.click('[data-action="fill"][data-id="entry-site-0001"]');
  await popup.waitFor(`!document.querySelector('#status').hidden`, 8000, 'no fields status');
  check('says so when the page has no login fields', /No login fields/.test(await text('#status')) && (await field('q')) === '');

  await tab.goto(`${SITE}/framed`);
  await popup.click('[data-action="fill"][data-id="entry-site-0001"]');
  await sleep(600);
  const framed = await tab.evaluate(`[...document.getElementById('frame').contentDocument.querySelectorAll('input')].map(i => i.value).join('')`);
  check('never fills a form inside an embedded frame', framed === 'token' && /No login fields/.test(await text('#status')), framed);

  // The tab moves to another host after the popup has drawn its list.
  await tab.goto(`${SITE}/login`);
  await openPopup();
  await tab.goto(`http://localhost:${SITE_PORT}/login`);
  await popup.click('[data-action="fill"][data-id="entry-site-0001"]');
  await popup.waitFor(`/moved to another site/.test(document.querySelector('#status').textContent)`, 8000, 'moved status');
  check('and says why', /Could not fill this page|moved to another site/.test(await text('#status')));
  check('refuses to fill when the tab has moved to another site', (await field('email')) === '' && (await field('pw')) === '');

  console.log('\n# Locking');
  await openPopup();
  // Without access to that tab the extension cannot even see its address.
  check('a tab on a different host gets no fill buttons', (await text('#site')) !== '127.0.0.1' && (await rows()).length === 5 && (await rows()).every((r) => !r.fill), await text('#site'));
  await popup.click('#lock');
  await waitView('unlock');
  check('lock forgets the key and clears the list', (await sessionKeys()).length === 0 && (await popup.evaluate(`document.querySelector('#groups').children.length`)) === 0 && (await worker.evaluate(`chrome.alarms.getAll().then((a) => a.length)`)) === 0);
  await openPopup();
  check('after locking, the password is needed again', (await view()) === 'unlock');

  // The alarm path: the background worker drops the key when the timer fires.
  await popup.fill('#password', MASTER);
  await popup.click('#unlock-submit');
  await waitView('list');
  await worker.evaluate(`chrome.alarms.create('pass-vault-lock', { when: Date.now() + 200 })`);
  let dropped = false;
  for (let i = 0; i < 100 && !dropped; i++) {
    await sleep(200);
    dropped = (await sessionKeys()).length === 0;
  }
  check('the background timer forgets the key without the popup being open', dropped);

  const problems = popup.problems.filter((p) => !/ERR_CONNECTION_REFUSED|Failed to fetch|:9\//.test(p));
  check('no console errors, exceptions or CSP violations in the popup', problems.length === 0, problems.join(' | '));
} catch (err) {
  check('run completed without a harness error', false, err.stack);
  await popup?.screenshot(path.join(SHOTS, 'ext-error.png')).catch(() => {});
} finally {
  await browser.close();
  await fixture.stop();
  await env.stop();
}

process.exit(finish());
