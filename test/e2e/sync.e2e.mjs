// Sync and CSV import in headless Chrome. Two isolated browser contexts stand in for two
// devices that share one sync file through the local server.
// Run with: npm run test:e2e
import { launch } from './cdp.mjs';
import { startEnvironment, createChecker, sleep } from './env.mjs';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createVault, unlockVault } from '../../js/crypto.js';

const env = await startEnvironment();
const { origin: ORIGIN, scratch: SCRATCH, shots: SHOTS, syncFile: SYNC_FILE } = env;
const { check, finish } = createChecker();

// Test values only. They exist in throwaway browser profiles that are deleted afterwards.
const MASTER = 'orbit maple velvet canyon 42';
const MASTER2 = 'harbor quartz lantern meadow 7';

const browser = await launch({ scratch: SCRATCH });

async function device(name, options) {
  const page = await browser.newPage(options);
  await page.cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
  await page.viewport(1280, 800);
  const q = (sel) => JSON.stringify(sel);
  const dev = {
    name,
    page,
    screen: () => page.evaluate('document.body.dataset.screen'),
    text: (sel) => page.evaluate(`document.querySelector(${q(sel)})?.textContent ?? null`),
    visible: (sel) => page.evaluate(`(() => { const el = document.querySelector(${q(sel)}); if (!el) return false; const r = el.getBoundingClientRect(); return !el.closest('[hidden]') && r.width > 0 && r.height > 0; })()`),
    titles: () => page.evaluate(`[...document.querySelectorAll('.entry-title')].map(t => t.textContent)`),
    toasts: () => page.evaluate(`[...document.querySelectorAll('.toast')].map(t => t.textContent)`),
    shot: (file) => page.screenshot(path.join(SHOTS, `sync-${file}.png`)),
    async waitTitles(expected, label) {
      const want = JSON.stringify([...expected].sort());
      await page.waitFor(`JSON.stringify([...document.querySelectorAll('.entry-title')].map(t => t.textContent).sort()) === ${JSON.stringify(want)}`, 10000, `${name}: ${label}`);
    },
    waitToast: (pattern, label) => page.waitFor(`[...document.querySelectorAll('.toast')].some(t => ${pattern}.test(t.textContent))`, 10000, `${name}: toast ${label}`),
    async addLogin({ title, username = '', password = '', url = '' }) {
      await page.click('.topbar [data-action="new-entry"]');
      await page.waitFor(`document.querySelector('#dlg-entry').open`);
      await page.fill('#entry-title', title);
      if (username) await page.fill('#entry-username', username);
      if (password) await page.fill('#entry-password', password);
      if (url) await page.fill('#entry-url', url);
      await page.click('#entry-form [type="submit"]');
      await page.waitFor(`!document.querySelector('#dlg-entry').open`, 4000, `${name}: entry dialog closes for ${title}`);
    },
    async openSettings() {
      await page.click('.topbar [data-action="open-settings"]');
      await page.waitFor(`document.querySelector('#dlg-settings').open`);
    },
    async closeDialogs() {
      await page.evaluate(`document.querySelectorAll('dialog[open]').forEach(d => d.close())`);
      await sleep(100);
    },
    /** What the app does when its window gets focus again: check the sync file. */
    nudge: () => page.evaluate(`window.dispatchEvent(new Event('focus'))`),
    syncStatus: () => page.evaluate(`document.querySelector('#sync-status')?.textContent ?? ''`),
  };
  return dev;
}

const fileJson = () => JSON.parse(readFileSync(SYNC_FILE, 'utf8'));
async function waitForFile(predicate, label, timeout = 10000) {
  const start = Date.now();
  for (;;) {
    try {
      if (existsSync(SYNC_FILE) && predicate(fileJson())) return true;
    } catch {
      // mid write
    }
    if (Date.now() - start > timeout) throw new Error('timeout waiting for sync file: ' + label);
    await sleep(100);
  }
}

const A = await device('A');
const B = await device('B', { isolated: true });

try {
  console.log('\n# Sync is off until it is turned on');
  await A.page.goto(ORIGIN + '/');
  await A.page.waitFor(`document.body.dataset.screen === 'setup'`);
  await sleep(300);
  check('no sync offer on setup when there is no sync file', !(await A.visible('#setup-sync')));
  await A.page.fill('#setup-password', MASTER);
  await A.page.fill('#setup-confirm', MASTER);
  await A.page.click('#setup-ack');
  await A.page.click('#setup-form [type="submit"]');
  await A.page.waitFor(`document.body.dataset.screen === 'vault'`, 15000, 'A: vault opens');
  await A.addLogin({ title: 'Alpha', username: 'ana@alpha.example', password: 'Alpha-secret-pw-91!', url: 'alpha.example' });
  await sleep(2500);
  check('nothing is written to the sync file while sync is off', !existsSync(SYNC_FILE));

  console.log('\n# Turning sync on');
  await A.openSettings();
  check('the sync panel is hidden while sync is off', !(await A.visible('#sync-panel')));
  await A.page.click('#set-sync');
  await waitForFile((f) => f.format === 'pass-vault', 'created');
  await A.page.waitFor(`/In sync/.test(document.querySelector('#sync-status').textContent)`, 8000, 'A: in sync status');
  check('the settings panel shows the sync state', await A.visible('#sync-panel') && /In sync/.test(await A.syncStatus()));
  await A.page.waitFor(`/vault\\.json$/.test(document.querySelector('#sync-file').textContent)`, 4000, 'A: sync file path');
  check('the settings panel names the sync file', /vault\.json$/.test(await A.text('#sync-file')));
  const raw = readFileSync(SYNC_FILE, 'utf8');
  check('the sync file is an encrypted envelope', fileJson().cipher?.name === 'AES-GCM' && fileJson().kdf?.iterations === 600000);
  check('the sync file holds no readable login data', !/Alpha|alpha\.example|ana@|secret/i.test(raw));
  const opened = await unlockVault(fileJson(), MASTER);
  check('the sync file opens with the master password and holds the login', opened.data.entries.length === 1 && opened.data.entries[0].title === 'Alpha');
  await A.shot('01-settings');
  await A.closeDialogs();

  console.log('\n# A second device joins');
  await B.page.goto(ORIGIN + '/');
  await B.page.waitFor(`document.body.dataset.screen === 'setup'`);
  await B.page.waitFor(`!document.querySelector('#setup-sync').hidden`, 5000, 'B: sync offer');
  check('setup offers the synced vault', await B.visible('#setup-sync'));
  await B.shot('02-join-offer');
  await B.page.click('[data-action="join-sync"]');
  await B.page.waitFor(`document.querySelector('#dlg-backup').open`);
  check('the join dialog explains itself', (await B.text('#backup-title')) === 'Unlock the synced vault');
  await B.page.fill('#backup-password', 'definitely the wrong password');
  await B.page.click('#backup-submit');
  await B.page.waitFor(`!document.querySelector('#backup-password-error').hidden`, 8000, 'B: wrong password error');
  check('a wrong password does not open the synced vault', /did not open the sync file/.test(await B.text('#backup-password-error')) && (await B.screen()) === 'setup');
  await B.page.fill('#backup-password', MASTER);
  await B.page.click('#backup-submit');
  await B.page.waitFor(`document.body.dataset.screen === 'vault'`, 15000, 'B: vault opens');
  await B.waitTitles(['Alpha'], 'has the login from A');
  check('the second device sees the first device\'s login', true);
  check('the overview reports that sync is on', /Sync is on/.test(await B.text('#detail')));
  await B.openSettings();
  check('sync is already on for the device that joined', await B.page.evaluate(`document.querySelector('#set-sync').checked`));
  await B.closeDialogs();

  console.log('\n# Changes travel both ways');
  await B.addLogin({ title: 'Beta', username: 'ben', password: 'Beta-secret-pw-72?', url: 'beta.example' });
  await waitForFile(() => true, 'beta written');
  await sleep(1800); // B saves, then syncs shortly after
  await A.nudge();
  await A.waitTitles(['Alpha', 'Beta'], 'receives Beta');
  await A.waitToast('/Sync added 1 login/', 'added');
  check('a login added on one device appears on the other', true);

  // Both devices add a login before either has synced.
  await A.addLogin({ title: 'Gamma', username: 'gil', password: 'Gamma-secret-pw-33#', url: 'gamma.example' });
  await B.addLogin({ title: 'Delta', username: 'dee', password: 'Delta-secret-pw-58%', url: 'delta.example' });
  await sleep(2200);
  await A.nudge();
  await B.nudge();
  await A.waitTitles(['Alpha', 'Beta', 'Delta', 'Gamma'], 'has all four');
  await B.nudge();
  await B.waitTitles(['Alpha', 'Beta', 'Delta', 'Gamma'], 'has all four');
  check('logins added on both devices at once are all kept', true);

  // Delete on A, and it disappears on B instead of coming back.
  await A.page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Alpha')).click()`);
  await A.page.waitFor(`document.querySelector('#detail-title')?.textContent === 'Alpha'`);
  await A.page.click('#detail [data-action="delete-entry"]');
  await A.page.waitFor(`document.querySelector('#dlg-confirm').open`);
  await A.page.click('#confirm-submit');
  await A.waitTitles(['Beta', 'Delta', 'Gamma'], 'Alpha deleted');
  await sleep(2200);
  await B.nudge();
  await B.waitTitles(['Beta', 'Delta', 'Gamma'], 'deletion arrives');
  await B.waitToast('/Sync removed 1 login/', 'removed');
  await sleep(2200);
  await A.nudge();
  await sleep(1200);
  check('a deleted login is removed everywhere and does not come back', (await A.titles()).length === 3 && (await B.titles()).length === 3);
  const afterDelete = (await unlockVault(fileJson(), MASTER)).data;
  check('the sync file records the deletion', afterDelete.entries.length === 3 && afterDelete.deleted.length === 1);

  console.log('\n# Master password change on one device');
  const saltBefore = fileJson().kdf.salt;
  const fileBeforeChange = readFileSync(SYNC_FILE, 'utf8');
  await A.openSettings();
  await A.page.click('[data-action="change-password"]');
  await A.page.waitFor(`document.querySelector('#dlg-password').open`);
  await A.page.fill('#pw-current', MASTER);
  await A.page.fill('#pw-new', MASTER2);
  await A.page.fill('#pw-confirm', MASTER2);
  await A.page.click('#password-form [type="submit"]');
  await A.page.waitFor(`!document.querySelector('#dlg-password').open`, 15000, 'A: password dialog closes');
  await waitForFile((f) => f.kdf.salt !== saltBefore, 'rewritten with the new key');
  check('the device that changed the password rewrites the sync file itself, without a prompt', /In sync/.test(await A.syncStatus()));
  await unlockVault(fileJson(), MASTER2);
  check('the sync file now opens with the new password only', await unlockVault(fileJson(), MASTER).then(() => false, (err) => err.code === 'BAD_PASSWORD'));
  await A.closeDialogs();

  await B.nudge();
  await B.waitToast('/Sync is paused/', 'paused');
  check('the other device pauses sync and says so, instead of overwriting', fileJson().kdf.salt !== saltBefore);
  await B.openSettings();
  check('settings offer to enter the sync file password', await B.visible('#sync-unlock') && await B.visible('#sync-overwrite'));
  await B.shot('03-needs-password');
  await B.page.click('[data-action="sync-password"]');
  await B.page.waitFor(`document.querySelector('#dlg-backup').open`);
  await B.page.fill('#backup-password', MASTER);
  await B.page.click('#backup-submit');
  await B.page.waitFor(`!document.querySelector('#backup-password-error').hidden`, 8000, 'B: old password refused');
  check('the old password does not open the rewritten sync file', /did not open the sync file/.test(await B.text('#backup-password-error')));
  await B.page.fill('#backup-password', MASTER2);
  await B.page.click('#backup-submit');
  await B.page.waitFor(`document.querySelector('#dlg-confirm').open`, 15000, 'B: switch confirmation');
  check('switching to the other password asks first and says what changes', /Switch to the sync file/.test(await B.text('#confirm-title')) && /Only continue if you changed the master password/.test(await B.text('#confirm-message')));
  await B.page.click('#confirm-submit');
  await B.waitToast('/now uses its master password/', 'adopted');
  await B.page.waitFor(`/In sync/.test(document.querySelector('#sync-status').textContent)`, 8000, 'B: in sync again');
  check('entering the new password resumes sync', !(await B.visible('#sync-unlock')));
  await B.closeDialogs();
  await B.page.click('.topbar [data-action="lock"]');
  await B.page.waitFor(`document.body.dataset.screen === 'unlock'`);
  await B.page.fill('#unlock-password', MASTER);
  await B.page.click('#unlock-form [type="submit"]');
  await B.page.waitFor(`!document.querySelector('#unlock-password-error').hidden`, 8000, 'B: old password fails');
  await B.page.fill('#unlock-password', MASTER2);
  await B.page.click('#unlock-form [type="submit"]');
  await B.page.waitFor(`document.body.dataset.screen === 'vault'`, 15000, 'B: unlocks with new password');
  await B.waitTitles(['Beta', 'Delta', 'Gamma'], 'still has its logins');
  check('the other device now unlocks with the new password and kept every login', true);

  console.log('\n# An old copy of the sync file comes back');
  // For example a sync tool restores a stale copy, or someone who knows the old password
  // puts it back hoping this device will return to that password.
  const currentSalt = fileJson().kdf.salt;
  writeFileSync(SYNC_FILE, fileBeforeChange);
  await A.nudge();
  await A.waitToast('/Sync is paused/', 'paused on the old file');
  await A.openSettings();
  await A.page.waitFor(`/replaced/.test(document.querySelector('#sync-status').textContent)`, 5000, 'A: replaced password notice');
  check('a file under the replaced password is recognised as old', (await A.text('#sync-unlock')) === 'Enter previous password');
  await A.page.click('[data-action="sync-password"]');
  await A.page.waitFor(`document.querySelector('#dlg-backup').open`);
  check('the dialog asks for the previous password and says the current one is kept', (await A.text('#backup-title')) === 'Previous master password' && /keeps its current master password/.test(await A.text('#backup-description')));
  await A.page.fill('#backup-password', MASTER);
  await A.page.click('#backup-submit');
  await A.waitToast('/rewrote it with your current master password/', 'merged old file');
  check('the old file is merged and rewritten with the current key, which is not given up', fileJson().kdf.salt === currentSalt && (await unlockVault(fileJson(), MASTER2)).data.entries.length === 3);
  check('the deleted login in the old copy does not come back', (await A.titles()).length === 3);
  await A.closeDialogs();

  console.log('\n# A sync file from somewhere else');
  const foreign = (await createVault('a completely different vault 55', { version: 1, entries: [], deleted: [], settings: {} })).envelope;
  writeFileSync(SYNC_FILE, JSON.stringify(foreign));
  await A.nudge();
  await A.waitToast('/Sync is paused/', 'paused on foreign file');
  check('an unknown sync file is never merged or overwritten silently', fileJson().kdf.salt === foreign.kdf.salt && (await A.titles()).length === 3);
  await A.openSettings();
  await A.page.click('[data-action="sync-overwrite"]');
  await A.page.waitFor(`document.querySelector('#dlg-confirm').open`);
  check('overwriting asks for confirmation', /Overwrite the sync file/.test(await A.text('#confirm-title')));
  await A.page.click('#confirm-submit');
  await A.waitToast('/Sync file replaced/', 'replaced');
  const restored = (await unlockVault(fileJson(), MASTER2)).data;
  check('overwrite replaces the sync file with this vault', restored.entries.length === 3);
  check('the server kept the replaced file as a backup copy', JSON.parse(readFileSync(`${SYNC_FILE}.bak`, 'utf8')).kdf.salt === foreign.kdf.salt);

  console.log('\n# A damaged sync file');
  writeFileSync(SYNC_FILE, '{"format":"pass-va');
  await A.page.click('[data-action="sync-now"]');
  await A.page.waitFor(`/damaged/.test(document.querySelector('#sync-status').textContent)`, 8000, 'A: damaged notice');
  check('a half written sync file pauses sync instead of being overwritten', readFileSync(SYNC_FILE, 'utf8') === '{"format":"pass-va' && await A.visible('#sync-overwrite') && !(await A.visible('#sync-unlock')));
  await A.page.click('[data-action="sync-overwrite"]');
  await A.page.waitFor(`document.querySelector('#dlg-confirm').open`);
  await A.page.click('#confirm-submit');
  await waitForFile((f) => f.format === 'pass-vault', 'damaged file replaced'); // a toast from the step above may still be showing
  check('the user can choose to repair it from this browser', (await unlockVault(fileJson(), MASTER2)).data.entries.length === 3);

  console.log('\n# Turning sync off');
  await A.page.click('#set-sync');
  await A.closeDialogs();
  const before = readFileSync(SYNC_FILE, 'utf8');
  await A.addLogin({ title: 'Epsilon', username: 'eve', password: 'Epsilon-secret-pw-14&', url: 'epsilon.example' });
  await sleep(2500);
  check('with sync off, changes stay in this browser', readFileSync(SYNC_FILE, 'utf8') === before);

  console.log('\n# CSV import');
  const csv = path.join(SCRATCH, 'passwords.csv');
  writeFileSync(
    csv,
    'name,url,username,password,note\n' +
      'Zeta,https://zeta.example/login,zed,"Zeta,secret ""pw"" 1",from chrome\n' +
      'gamma.example,https://gamma.example/,gil,Gamma-secret-pw-33#,\n' + // already in the vault
      '<img src=x onerror="window.__xss=1">,https://eta.example/,hal,Eta-secret-pw-77*,\n' +
      'Empty row,https://nothing.example/,,,\n',
  );
  await A.page.setFiles('#csv-input', [csv]);
  await A.page.waitFor(`document.querySelector('#dlg-confirm').open`, 5000, 'A: csv confirm');
  check('the import is summarised before anything is added', (await A.text('#confirm-title')) === 'Import 2 logins?' && /1 row already in your vault/.test(await A.text('#confirm-message')) && /not encrypted/.test(await A.text('#confirm-message')));
  await A.shot('04-csv-confirm');
  await A.page.click('#confirm-submit');
  await A.waitToast('/Imported 2 logins/', 'imported');
  const afterCsv = await A.titles();
  check('the new logins are added and the duplicate is not', afterCsv.length === 6 && afterCsv.includes('Zeta') && afterCsv.filter((t) => /gamma/i.test(t)).length === 1);
  check('markup in an imported name is shown as text and never runs', afterCsv.some((t) => t.includes('<img src=x')) && (await A.page.evaluate('window.__xss')) === undefined && (await A.page.evaluate(`document.querySelectorAll('#entry-list img').length`)) === 0);
  await A.page.evaluate(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('Zeta')).click()`);
  await A.page.waitFor(`document.querySelector('#detail-title')?.textContent === 'Zeta'`);
  await A.page.click('#detail [data-action="reveal-password"]');
  check('quoted CSV fields keep commas and quotes', (await A.text('#detail-password')) === 'Zeta,secret "pw" 1');
  await A.page.setFiles('#csv-input', [csv]);
  await A.waitToast('/Nothing new/', 'nothing new');
  check('importing the same file again adds nothing', (await A.titles()).length === 6);
  await A.page.setFiles('#csv-input', [env.notABackup]);
  await A.waitToast('/does not look like a password export|no logins/', 'bad csv');
  check('a file that is not a password export is refused', (await A.titles()).length === 6);

  for (const dev of [A, B]) {
    // The one expected entry: the server reports the deliberately damaged sync file with a 422.
    const problems = dev.page.problems.filter((p) => !/status of 422 .*\/api\/vault/.test(p));
    check(`${dev.name}: no console errors, exceptions or CSP violations`, problems.length === 0, problems.join(' | '));
  }
} catch (err) {
  check('run completed without a harness error', false, err.stack);
  await A.shot('error-A').catch(() => {});
  await B.shot('error-B').catch(() => {});
} finally {
  await browser.close();
  await env.stop();
}

process.exit(finish());
