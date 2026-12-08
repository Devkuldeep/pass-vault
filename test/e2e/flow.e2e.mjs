// End to end flow in headless Chrome: setup, logins, search, generator, settings, backup,
// master password change, lock and unlock, second tab, erase, restore, mobile layout.
// Run with: npm run test:e2e
import { launch } from './cdp.mjs';
import { startEnvironment, createChecker, sleep } from './env.mjs';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const env = await startEnvironment();
const { origin: ORIGIN, scratch: SCRATCH, shots: SHOTS, downloads: DOWNLOADS } = env;
const { check, failures, finish } = createChecker();

// Test values only. They exist in a throwaway browser profile that is deleted afterwards.
const MASTER = 'orbit maple velvet canyon 42';
const MASTER2 = 'harbor quartz lantern meadow 7';

const browser = await launch({ scratch: SCRATCH });
await browser.send('Browser.grantPermissions', { origin: ORIGIN, permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] });
await browser.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: DOWNLOADS, eventsEnabled: true });
const page = await browser.newPage();
await page.cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
await page.viewport(1280, 800);

const screen = () => page.evaluate('document.body.dataset.screen');
const text = (sel) => page.evaluate(`document.querySelector(${JSON.stringify(sel)})?.textContent ?? null`);
const visible = (sel) => page.evaluate(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); if (!el) return false; const r = el.getBoundingClientRect(); return !el.hidden && r.width > 0 && r.height > 0; })()`);
const toasts = () => page.evaluate(`[...document.querySelectorAll('.toast')].map(t => t.textContent)`);
const titles = () => page.evaluate(`[...document.querySelectorAll('.entry-title')].map(t => t.textContent)`);
const shot = (name) => page.screenshot(path.join(SHOTS, name + '.png'));

async function addLogin({ title, username = '', password = '', url = '', notes = '', favorite = false }) {
  await page.click('.topbar [data-action="new-entry"]');
  await page.waitFor(`document.querySelector('#dlg-entry').open`);
  if (title) await page.fill('#entry-title', title);
  if (username) await page.fill('#entry-username', username);
  if (password) await page.fill('#entry-password', password);
  if (url) await page.fill('#entry-url', url);
  if (notes) await page.fill('#entry-notes', notes);
  if (favorite) await page.click('#entry-favorite');
  await page.click('#entry-form [type="submit"]');
  await page.waitFor(`!document.querySelector('#dlg-entry').open`, 4000, 'entry dialog closes for ' + title);
}

try {
  console.log('\n# Setup');
  await page.goto(ORIGIN + '/');
  await page.waitFor(`document.body.dataset.screen !== 'boot'`);
  check('fresh profile shows the setup screen', (await screen()) === 'setup');
  check('fonts load from the app itself', await page.evaluate(`document.fonts.ready.then(() => document.fonts.check('16px Geist') && document.fonts.check('16px "Geist Mono"'))`));
  await shot('01-setup');

  await page.fill('#setup-password', 'password1234');
  await page.fill('#setup-confirm', 'password1234');
  await page.click('#setup-form [type="submit"]');
  await sleep(150);
  check('weak master password is refused', (await screen()) === 'setup' && /easy to guess/.test(await text('#setup-password-error')));
  check('acknowledgement is required', /cannot be recovered/.test(await text('#setup-ack-error')));

  await page.fill('#setup-password', MASTER);
  await page.fill('#setup-confirm', MASTER + 'x');
  await page.click('#setup-form [type="submit"]');
  await sleep(150);
  check('mismatched confirmation is refused', /do not match/.test(await text('#setup-confirm-error')));
  await shot('02-setup-errors');

  await page.fill('#setup-confirm', MASTER);
  await page.click('#setup-ack');
  await page.click('#setup-form [type="submit"]');
  await page.waitFor(`document.body.dataset.screen === 'vault'`, 15000, 'vault opens after setup');
  check('vault opens after setup', true);
  check('empty state is shown', /Your vault is empty/.test(await text('#list-empty')));
  check('setup fields are wiped', await page.evaluate(`document.querySelector('#setup-password').value === '' && document.querySelector('#setup-confirm').value === ''`));
  await sleep(700);
  await shot('03-empty-vault');

  console.log('\n# Entries');
  await page.click('.topbar [data-action="new-entry"]');
  await page.waitFor(`document.querySelector('#dlg-entry').open`);
  await page.click('#entry-form [type="submit"]');
  await sleep(100);
  check('empty login is refused with an inline error', /Add a name/.test(await text('#entry-title-error')));
  await page.fill('#entry-title', 'Bad link');
  await page.fill('#entry-url', 'javascript:alert(1)');
  await page.click('#entry-form [type="submit"]');
  await sleep(100);
  check('javascript: address is refused', /web address/.test(await text('#entry-url-error')) && await page.evaluate(`document.querySelector('#dlg-entry').open`));
  await page.click('#entry-form [data-action="quick-generate"]');
  const generated = await page.evaluate(`document.querySelector('#entry-password').value`);
  check('quick generate fills a 20 character password and reveals it', generated.length === 20 && await page.evaluate(`document.querySelector('#entry-password').type === 'text'`));
  check('strength meter reacts', await page.evaluate(`Number(document.querySelector('#entry-strength').dataset.score) >= 3`));
  await shot('04-editor');
  await page.press('Escape', 'Escape', 27);
  await page.waitFor(`!document.querySelector('#dlg-entry').open`);
  await sleep(100);
  check('cancelled editor is wiped', await page.evaluate(`document.querySelector('#entry-password').value === '' && document.querySelector('#entry-title').value === ''`));
  check('nothing was saved on cancel', (await titles()).length === 0);

  await addLogin({ title: 'Northwind Bank', username: 'kiran.rao', password: 'vJ7#mQ2x!Lp9@Zr4wT', url: 'northwindbank.example/login', notes: 'Security question: first school\nCard ends 4411', favorite: true });
  await addLogin({ title: 'Fabrikam Mail', username: 'kiran@fabrikam.example', password: 'password1', url: 'https://mail.fabrikam.example' });
  await addLogin({ title: 'Contoso Cloud', username: 'kiran', password: 'shared-Secret-91!x', url: 'contoso.example' });
  await addLogin({ title: 'Tailspin Games', username: 'krao', password: 'shared-Secret-91!x' });
  await addLogin({ title: '<img src=x onerror="window.__xss=1">', username: '<b>bold</b>', password: 'Zq8!vN3#rT6@yU1$', notes: '<script>window.__xss=2</script>' });
  await addLogin({ title: '', url: 'wingtip.example' });
  const list = await titles();
  check('six logins are listed', list.length === 6, JSON.stringify(list));
  check('title falls back to the website host', list.includes('wingtip.example'));
  check('markup in a title is shown as text, never executed', list.includes('<img src=x onerror="window.__xss=1">') && await page.evaluate(`window.__xss === undefined && document.querySelector('.entry-list img') === null`));
  check('filter counts are right', await page.evaluate(`[...document.querySelectorAll('.filter-count')].map(c => c.textContent).join(',')`) === '6,1,1,2');

  console.log('\n# Detail');
  await page.click('.entry-row[data-id]:nth-child(1)');
  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Northwind')).click()`);
  await page.waitFor(`document.querySelector('#detail-title')?.textContent === 'Northwind Bank'`);
  check('password is masked by default', (await text('#detail-password')) === '••••••••••••');
  check('url was normalised to https', await page.evaluate(`document.querySelector('.value-link').href`) === 'https://northwindbank.example/login');
  check('external link is isolated', await page.evaluate(`(() => { const a = document.querySelector('.value-link'); return a.target === '_blank' && a.rel === 'noopener noreferrer'; })()`));
  await page.click('#detail [data-action="reveal-password"]');
  check('reveal shows the password', (await text('#detail-password')) === 'vJ7#mQ2x!Lp9@Zr4wT');
  await sleep(600);
  await shot('05-detail');
  await page.click('#detail [data-action="copy-field"][data-field="password"]');
  await sleep(200);
  check('copy puts the password on the clipboard', (await page.evaluate(`navigator.clipboard.readText()`)) === 'vJ7#mQ2x!Lp9@Zr4wT');
  check('copy toast mentions the clipboard timer', (await toasts()).some((t) => /Password copied\. Pass Vault clears it after 20 seconds, or when you return to this tab/.test(t)), JSON.stringify(await toasts()));
  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Fabrikam')).click()`);
  await sleep(100);
  check('switching logins masks the password again', (await text('#detail-password')) === '••••••••••••');
  check('weak password badge is shown', /Weak password/.test(await text('.badges')));
  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Contoso')).click()`);
  await sleep(100);
  check('reused password badge is shown', /Same password as 1 other login/.test(await text('.badges')));

  console.log('\n# Search and filters');
  await page.evaluate(`document.activeElement.blur()`);
  await page.press('/', 'Slash', 191);
  check('slash focuses search', await page.evaluate(`document.activeElement.id === 'search'`));
  await page.fill('#search', 'kiran fabrikam');
  await sleep(100);
  check('search matches every word', JSON.stringify(await titles()) === JSON.stringify(['Fabrikam Mail']));
  await page.fill('#search', '4411');
  await sleep(100);
  check('search looks inside notes', JSON.stringify(await titles()) === JSON.stringify(['Northwind Bank']));
  await page.fill('#search', 'zzzz');
  await sleep(100);
  check('no results state is composed', /No logins match/.test(await text('#list-empty')));
  await shot('06-no-results');
  await page.click('[data-action="clear-search"]');
  await sleep(100);
  await page.click('.filter[data-filter="reused"]');
  await sleep(100);
  check('reused filter lists both twins', JSON.stringify(await titles()) === JSON.stringify(['Contoso Cloud', 'Tailspin Games']));
  await page.click('.filter[data-filter="weak"]');
  await sleep(100);
  check('weak filter lists the weak login', JSON.stringify(await titles()) === JSON.stringify(['Fabrikam Mail']));
  await page.click('.filter[data-filter="all"]');

  console.log('\n# Edit, favorite, delete');
  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Fabrikam')).click()`);
  await page.click('#detail [data-action="edit-entry"]');
  await page.waitFor(`document.querySelector('#dlg-entry').open`);
  check('editor is prefilled', await page.evaluate(`document.querySelector('#entry-title').value === 'Fabrikam Mail' && document.querySelector('#entry-password').value === 'password1'`));
  await page.fill('#entry-password', 'Hk4!pW9#sD2@fG7&');
  await page.click('#entry-form [type="submit"]');
  await page.waitFor(`!document.querySelector('#dlg-entry').open`);
  await sleep(150);
  check('fixing the password clears the weak flag', await page.evaluate(`document.querySelector('.filter[data-filter="weak"] .filter-count').textContent`) === '0');
  await page.click('#detail [data-action="toggle-favorite"]');
  await sleep(150);
  check('favorite toggles and keeps keyboard focus', await page.evaluate(`document.querySelector('#detail [data-action="toggle-favorite"]').getAttribute('aria-pressed') === 'true' && document.activeElement.dataset.action === 'toggle-favorite'`));
  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('wingtip')).click()`);
  await page.click('#detail [data-action="delete-entry"]');
  await page.waitFor(`document.querySelector('#dlg-confirm').open`);
  await shot('07-confirm-delete');
  await page.click('#confirm-form [data-action="close-dialog"]');
  await sleep(100);
  check('cancelling a delete keeps the login', (await titles()).length === 6);
  await page.click('#detail [data-action="delete-entry"]');
  await page.waitFor(`document.querySelector('#dlg-confirm').open`);
  await page.click('#confirm-submit');
  await sleep(200);
  check('confirming a delete removes it', (await titles()).length === 5 && !(await titles()).includes('wingtip.example'));

  console.log('\n# Generator and settings');
  await page.click('.topbar [data-action="open-generator"]');
  await page.waitFor(`document.querySelector('#dlg-generator').open`);
  const g1 = await text('#gen-output');
  await page.click('[data-action="gen-regenerate"]');
  const g2 = await text('#gen-output');
  check('generator produces a new 20 character password each time', g1.length === 20 && g2.length === 20 && g1 !== g2);
  await page.click('#gen-symbols'); await page.click('#gen-upper'); await page.click('#gen-lower');
  check('options are respected (digits only)', /^[2-9]{20}$/.test(await text('#gen-output')), await text('#gen-output'));
  await page.click('#gen-digits');
  check('no character types shows an inline error and disables copy', (await visible('#gen-error')) && await page.evaluate(`document.querySelector('[data-action="gen-copy"]').disabled`));
  await page.click('#gen-digits'); await page.click('#gen-lower'); await page.click('#gen-upper'); await page.click('#gen-symbols');
  await sleep(500);
  await shot('08-generator');
  await page.click('[data-action="gen-copy"]');
  await sleep(300);
  check('toast is visible above the open dialog', await page.evaluate(`document.querySelector('#toasts').matches(':popover-open') && document.querySelectorAll('.toast.is-visible').length > 0`));
  await page.click('#dlg-generator [data-action="close-dialog"]');

  await page.click('.topbar [data-action="open-settings"]');
  await page.waitFor(`document.querySelector('#dlg-settings').open`);
  check('settings show the storage origin', (await text('#settings-origin')) === ORIGIN);
  check('settings describe the encryption', /PBKDF2 at 600,000 iterations/.test(await text('#settings-crypto')));
  check('backup warning is shown before any backup', /No backup yet/.test(await text('#backup-status')));
  await sleep(500);
  await shot('09-settings');
  await page.evaluate(`(() => { const s = document.querySelector('#set-autolock'); s.value = '15'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await page.click('#dlg-settings [data-action="export-backup"]');
  await page.waitFor(`/Last backup/.test(document.querySelector('#backup-status').textContent)`, 5000, 'backup status updates');
  await sleep(500);
  const files = readdirSync(DOWNLOADS).filter((f) => f.endsWith('.json'));
  check('export downloads one backup file', files.length === 1 && /^pass-vault-backup-\d{4}-\d{2}-\d{2}\.json$/.test(files[0]), JSON.stringify(readdirSync(DOWNLOADS)));
  const backupPath = path.join(DOWNLOADS, files[0]);
  const backupText = readFileSync(backupPath, 'utf8');
  check('backup file holds no plaintext', !/Northwind|kiran|shared-Secret|Fabrikam|4411/.test(backupText) && JSON.parse(backupText).format === 'pass-vault');

  console.log('\n# Storage');
  const stored = await page.evaluate(`new Promise((resolve, reject) => { const r = indexedDB.open('pass-vault'); r.onsuccess = () => { const g = r.result.transaction('vault').objectStore('vault').get('current'); g.onsuccess = () => resolve(JSON.stringify(g.result)); g.onerror = () => reject(g.error); }; r.onerror = () => reject(r.error); })`);
  check('IndexedDB holds only ciphertext', !/Northwind|kiran|shared-Secret|Fabrikam|4411|onerror/.test(stored) && JSON.parse(stored).kdf.iterations === 600000);
  check('nothing is written to localStorage, sessionStorage or cookies', await page.evaluate(`localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''`));

  console.log('\n# Change master password');
  await page.click('[data-action="change-password"]');
  await page.waitFor(`document.querySelector('#dlg-password').open`);
  await page.fill('#pw-current', 'this is not the password');
  await page.fill('#pw-new', MASTER2); await page.fill('#pw-confirm', MASTER2);
  await page.click('#password-form [type="submit"]');
  await page.waitFor(`!document.querySelector('#pw-current-error').hidden`, 8000, 'wrong current password error');
  check('wrong current password is refused', /not your current master password/.test(await text('#pw-current-error')));
  await page.fill('#pw-current', MASTER);
  await page.click('#password-form [type="submit"]');
  await page.waitFor(`!document.querySelector('#dlg-password').open`, 10000, 'password dialog closes');
  check('master password changes', (await toasts()).some((t) => /Master password changed/.test(t)));
  await page.click('#dlg-settings [data-action="close-dialog"]');

  console.log('\n# Lock and unlock');
  await page.click('.topbar [data-action="lock"]');
  await sleep(150);
  check('lock returns to the unlock screen', (await screen()) === 'unlock');
  check('locking removes every secret from the page', await page.evaluate(`!/Northwind|kiran|shared-Secret|4411|vJ7#mQ2x/.test(document.documentElement.innerHTML) && [...document.querySelectorAll('input,textarea')].every(i => i.type === 'checkbox' || i.type === 'range' || i.value === '')`));
  await shot('10-unlock');
  await page.fill('#unlock-password', MASTER);
  await page.click('#unlock-form [type="submit"]');
  await page.waitFor(`!document.querySelector('#unlock-password-error').hidden`, 8000, 'unlock error');
  check('the old master password no longer works', /did not unlock/.test(await text('#unlock-password-error')) && (await screen()) === 'unlock');
  await shot('11-unlock-error');
  await page.fill('#unlock-password', MASTER2);
  await page.click('#unlock-form [type="submit"]');
  await page.waitFor(`document.body.dataset.screen === 'vault'`, 10000, 'unlock with new password');
  check('the new master password unlocks, data intact', (await titles()).length === 5);

  await page.reload();
  await page.waitFor(`document.body.dataset.screen !== 'boot'`);
  check('a reload always starts locked', (await screen()) === 'unlock');
  await page.fill('#unlock-password', MASTER2);
  await page.press('Enter', 'Enter', 13);
  await page.waitFor(`document.body.dataset.screen === 'vault'`, 10000, 'unlock after reload');
  check('data and settings survive a reload', (await titles()).length === 5 && await page.evaluate(`(document.querySelector('[data-action="open-settings"]').click(), document.querySelector('#set-autolock').value === '15')`));
  await page.click('#dlg-settings [data-action="close-dialog"]');
  await sleep(600);
  await shot('12-vault-overview');

  console.log('\n# Second tab');
  const other = await browser.newPage();
  await other.cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
  await other.goto(ORIGIN + '/');
  await other.waitFor(`document.body.dataset.screen === 'unlock'`);
  await other.fill('#unlock-password', MASTER2);
  await other.click('#unlock-form [type="submit"]');
  await other.waitFor(`document.body.dataset.screen === 'vault'`, 10000, 'second tab unlock');
  await page.waitFor(`document.body.dataset.screen === 'unlock'`, 4000, 'first tab locks when a second opens the vault');
  check('opening the vault in a second tab locks the first', /another tab/.test(await text('#unlock-notice')));
  check('second tab has no errors', other.problems.length === 0, other.problems.join(' | '));
  await other.close();

  console.log('\n# Erase and restore');
  await page.click('[data-action="forgot-password"]');
  await page.waitFor(`document.querySelector('#dlg-confirm').open`);
  await page.click('#confirm-submit');
  await sleep(100);
  check('erase needs the typed confirmation', await page.evaluate(`document.querySelector('#dlg-confirm').open`) && /Type erase/.test(await text('#confirm-input-error')));
  await shot('13-erase-confirm');
  await page.fill('#confirm-input', 'erase');
  await page.click('#confirm-submit');
  await page.waitFor(`document.body.dataset.screen === 'setup'`, 5000, 'setup after erase');
  check('erase empties browser storage', await page.evaluate(`new Promise((resolve) => { const r = indexedDB.open('pass-vault'); r.onsuccess = () => { const g = r.result.transaction('vault').objectStore('vault').get('current'); g.onsuccess = () => resolve(g.result === undefined); }; })`));

  await page.setFiles('#file-input', [env.notABackup]);
  await page.evaluate(`document.querySelector('#file-input').dispatchEvent(new Event('change'))`);
  await sleep(200);
  check('a non vault file is refused with a clear message', (await toasts()).some((t) => /not a Pass Vault backup/.test(t)) && !(await page.evaluate(`document.querySelector('#dlg-backup').open`)));

  await page.click('#screen-setup [data-action="restore-backup"]').catch(() => {});
  await page.setFiles('#file-input', [backupPath]);
  await page.evaluate(`document.querySelector('#file-input').dispatchEvent(new Event('change'))`);
  await page.waitFor(`document.querySelector('#dlg-backup').open`, 4000, 'backup password dialog');
  await page.fill('#backup-password', MASTER2);
  await page.click('#backup-submit');
  await page.waitFor(`!document.querySelector('#backup-password-error').hidden`, 8000, 'backup wrong password');
  check('the backup needs the password from export time, not the later one', /did not open this backup/.test(await text('#backup-password-error')));
  await page.fill('#backup-password', MASTER);
  await page.click('#backup-submit');
  await page.waitFor(`document.body.dataset.screen === 'vault'`, 10000, 'vault after restore');
  check('restore brings every login back', (await titles()).length === 5 && (await toasts()).some((t) => /Restored 5 logins/.test(t)), JSON.stringify(await toasts()));

  console.log('\n# Mobile, 390 wide');
  await page.viewport(390, 844, true);
  await sleep(700);
  check('no horizontal overflow at 390px', await page.evaluate(`document.documentElement.scrollWidth <= 390`), String(await page.evaluate(`document.documentElement.scrollWidth`)));
  check('primary action is visible in the first screen', await visible('.topbar [data-action="new-entry"]'));
  await shot('14-mobile-list');
  await page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Northwind')).click()`);
  await sleep(800);
  check('detail slides over as a full panel with a way back', await page.evaluate(`(() => { const r = document.querySelector('#detail').getBoundingClientRect(); return Math.round(r.x) === 0 && Math.round(r.width) === 390; })()`) && await visible('.back-btn'));
  check('no horizontal overflow in detail', await page.evaluate(`document.documentElement.scrollWidth <= 390 && [...document.querySelectorAll('#detail *')].every(el => el.getBoundingClientRect().right <= 391)`));
  await shot('15-mobile-detail');
  await page.click('.back-btn');
  await sleep(700);
  check('back returns to the list', await page.evaluate(`document.querySelector('#screen-vault').dataset.view === 'list'`));
  await page.click('.topbar [data-action="open-settings"]');
  await sleep(700);
  check('dialogs fit a phone screen', await page.evaluate(`(() => { const r = document.querySelector('#dlg-settings').getBoundingClientRect(); return r.left >= 0 && r.right <= 390; })()`));
  await shot('16-mobile-settings');
  await page.click('#dlg-settings [data-action="close-dialog"]');
  await page.click('.topbar [data-action="lock"]');
  await sleep(600);
  await shot('17-mobile-unlock');

  console.log('\n# 404 page');
  await page.viewport(1280, 800);
  await page.goto(ORIGIN + '/nope');
  check('unknown paths get the branded 404', /Page not found/.test(await text('h1')));
  await sleep(700);
  await shot('18-404');

  check('no console errors, exceptions or CSP violations', page.problems.filter((p) => !/404 \(Not Found\).*\/nope/.test(p)).length === 0, page.problems.join(' | '));
} catch (err) {
  failures.push('script aborted: ' + err.message);
  console.log('\nABORTED: ' + err.stack);
  try { await shot('zz-abort'); } catch {}
  console.log('problems so far: ' + page.problems.join(' | '));
} finally {
  await browser.close();
  await env.stop();
}

process.exit(finish());
