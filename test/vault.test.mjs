import test from 'node:test';
import assert from 'node:assert/strict';
import * as V from '../js/vault.js';

const T0 = '2026-01-01T00:00:00.000Z';
const T1 = '2026-02-01T00:00:00.000Z';
const STRONG = 'vJ7#mQ2x!Lp9@Zr4wT';

const entry = (overrides = {}) =>
  V.createEntry(
    { title: 'Example', username: 'sam@example.com', password: STRONG, url: 'https://example.com/', notes: '', favorite: false, ...overrides },
    T0,
  );

test('normalizeUrl accepts web addresses and adds https to bare hosts', () => {
  assert.equal(V.normalizeUrl(''), '');
  assert.equal(V.normalizeUrl('   '), '');
  assert.equal(V.normalizeUrl('example.com'), 'https://example.com/');
  assert.equal(V.normalizeUrl('  example.com/login?next=1 '), 'https://example.com/login?next=1');
  assert.equal(V.normalizeUrl('http://intranet.local/x'), 'http://intranet.local/x');
  assert.equal(V.normalizeUrl('HTTPS://Example.COM'), 'https://example.com/');
  assert.equal(V.normalizeUrl('localhost:3000'), 'https://localhost:3000/');
  assert.equal(V.normalizeUrl('192.168.1.1:8080/admin'), 'https://192.168.1.1:8080/admin');
});

test('normalizeUrl rejects anything that is not http or https', () => {
  for (const bad of [
    'javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    ' javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'ftp://example.com',
    'mailto:sam@example.com',
    'blob:https://example.com/abc',
    'not a url',
    'https://',
  ]) {
    assert.equal(V.normalizeUrl(bad), null, `expected "${bad}" to be rejected`);
    assert.equal(V.safeHref(bad), null);
  }
});

test('safeHref only returns http(s) links', () => {
  assert.equal(V.safeHref('https://example.com/'), 'https://example.com/');
  assert.equal(V.safeHref(''), null);
  assert.equal(V.safeHref(undefined), null);
});

test('hostOf strips www and tolerates junk', () => {
  assert.equal(V.hostOf('https://www.example.com/a/b'), 'example.com');
  assert.equal(V.hostOf('https://mail.example.com'), 'mail.example.com');
  assert.equal(V.hostOf(''), '');
  assert.equal(V.hostOf('nonsense'), '');
});

test('validateEntryInput requires a name or a website', () => {
  const empty = V.validateEntryInput({ title: '  ', username: '', password: '', url: '', notes: '' });
  assert.ok(empty.errors.title);

  const fromUrl = V.validateEntryInput({ title: '', url: 'www.example.com' });
  assert.deepEqual(fromUrl.errors, {});
  assert.equal(fromUrl.value.title, 'example.com');
  assert.equal(fromUrl.value.url, 'https://www.example.com/');
});

test('validateEntryInput trims text but never alters the password', () => {
  const { value, errors } = V.validateEntryInput({ title: '  Bank  ', username: ' sam ', password: '  spaced out  ', url: '', notes: ' keep ', favorite: 1 });
  assert.deepEqual(errors, {});
  assert.equal(value.title, 'Bank');
  assert.equal(value.username, 'sam');
  assert.equal(value.password, '  spaced out  ');
  assert.equal(value.notes, ' keep ');
  assert.equal(value.favorite, true);
});

test('validateEntryInput reports bad addresses and oversized fields', () => {
  const { errors } = V.validateEntryInput({
    title: 'x'.repeat(V.LIMITS.title + 1),
    username: 'u'.repeat(V.LIMITS.username + 1),
    password: 'p'.repeat(V.LIMITS.password + 1),
    url: 'javascript:alert(1)',
    notes: 'n'.repeat(V.LIMITS.notes + 1),
  });
  assert.deepEqual(Object.keys(errors).sort(), ['notes', 'password', 'title', 'url', 'username']);
});

test('createEntry and updateEntry track timestamps', () => {
  const data = V.createVaultData(T0);
  const created = entry();
  data.entries.push(created);
  assert.match(created.id, /^[0-9a-f-]{36}$/);
  assert.equal(created.createdAt, T0);
  assert.equal(created.passwordChangedAt, T0);
  assert.equal(entry({ password: '' }).passwordChangedAt, null);

  V.updateEntry(data, created.id, { title: 'Renamed' }, T1);
  assert.equal(created.title, 'Renamed');
  assert.equal(created.updatedAt, T1);
  assert.equal(created.passwordChangedAt, T0, 'renaming must not touch the password date');

  V.updateEntry(data, created.id, { password: 'a new password entirely' }, T1);
  assert.equal(created.passwordChangedAt, T1);
  assert.equal(V.updateEntry(data, 'missing-id', { title: 'x' }), null);
});

test('deleteEntry removes exactly one entry', () => {
  const data = V.createVaultData(T0);
  const a = entry({ title: 'A' });
  const b = entry({ title: 'B' });
  data.entries.push(a, b);
  assert.equal(V.deleteEntry(data, a.id), true);
  assert.deepEqual(data.entries.map((e) => e.title), ['B']);
  assert.equal(V.deleteEntry(data, a.id), false);
  assert.equal(V.findEntry(data, a.id), null);
});

test('audit flags weak, reused and stale passwords', () => {
  const weak = entry({ title: 'Weak', password: 'password1' });
  const twinA = entry({ title: 'Twin A', password: 'shared-Secret-91!x' });
  const twinB = entry({ title: 'Twin B', password: 'shared-Secret-91!x' });
  const fine = entry({ title: 'Fine' });
  const none = entry({ title: 'None', password: '' });
  const entries = [weak, twinA, twinB, fine, none];

  const audit = V.auditEntries(entries, Date.parse(T1));
  assert.equal(audit.get(weak.id).weak, true);
  assert.equal(audit.get(weak.id).reused, false);
  assert.deepEqual([audit.get(twinA.id).reused, audit.get(twinA.id).reuseCount], [true, 2]);
  assert.equal(audit.get(twinB.id).reused, true);
  assert.deepEqual(
    [audit.get(fine.id).weak, audit.get(fine.id).reused, audit.get(fine.id).stale],
    [false, false, false],
  );
  assert.deepEqual(audit.get(none.id), { strength: null, weak: false, reused: false, reuseCount: 0, stale: false });

  const later = V.auditEntries(entries, Date.parse('2027-06-01T00:00:00.000Z'));
  assert.equal(later.get(fine.id).stale, true);

  assert.deepEqual(V.countByFilter(entries, audit), { all: 5, favorites: 0, weak: 1, reused: 2 });
});

test('queryEntries filters, searches every word, and sorts by name', () => {
  const entries = [
    entry({ title: 'Zeta Bank', username: 'zed', url: 'https://zeta.example/', password: 'Rk8!wqZ2#nB5vLx0' }),
    entry({ title: 'alpha mail', username: 'sam@alpha.example', favorite: true }),
    entry({ title: 'Beta Shop', username: 'sam', notes: 'gift card 4411', password: 'password1' }),
  ];
  const audit = V.auditEntries(entries);
  const titles = (options) => V.queryEntries(entries, { audit, ...options }).map((e) => e.title);

  assert.deepEqual(titles({}), ['alpha mail', 'Beta Shop', 'Zeta Bank']);
  assert.deepEqual(titles({ filter: 'favorites' }), ['alpha mail']);
  assert.deepEqual(titles({ filter: 'weak' }), ['Beta Shop']);
  assert.deepEqual(titles({ filter: 'reused' }), []);
  assert.deepEqual(titles({ query: 'SAM' }), ['alpha mail', 'Beta Shop']);
  assert.deepEqual(titles({ query: 'sam shop' }), ['Beta Shop']);
  assert.deepEqual(titles({ query: 'zeta.example' }), ['Zeta Bank']);
  assert.deepEqual(titles({ query: '4411' }), ['Beta Shop']);
  assert.deepEqual(titles({ query: 'nothing here' }), []);
  assert.deepEqual(titles({ query: 'sam', filter: 'favorites' }), ['alpha mail']);
});

test('search never matches on the password itself', () => {
  const entries = [entry({ title: 'Site', password: 'UniqueNeedle77!' })];
  assert.deepEqual(V.queryEntries(entries, { query: 'UniqueNeedle77' }), []);
});

test('sanitizeEntry coerces untrusted data and drops unusable records', () => {
  assert.equal(V.sanitizeEntry(null), null);
  assert.equal(V.sanitizeEntry({ id: 'short', title: 'x' }), null);
  assert.equal(V.sanitizeEntry({ id: '<script>alert(1)</script>', title: 'x' }), null);
  assert.equal(V.sanitizeEntry({ id: 'abcdefgh12345678' }), null, 'needs a title or a url');

  const cleaned = V.sanitizeEntry({
    id: 'abcdefgh12345678',
    title: 42,
    username: null,
    password: ['x'],
    url: 'javascript:alert(1)',
    notes: undefined,
    favorite: 'yes',
    createdAt: 'not a date',
    extra: 'dropped',
  });
  assert.equal(cleaned.title, '42');
  assert.equal(cleaned.username, '');
  assert.equal(cleaned.password, 'x');
  assert.equal(cleaned.url, '', 'unsafe urls are removed');
  assert.equal(cleaned.favorite, false);
  assert.ok(!Number.isNaN(Date.parse(cleaned.createdAt)));
  assert.equal('extra' in cleaned, false);
});

test('migrateData repairs structure, settings and duplicate ids', () => {
  const data = V.migrateData({
    entries: [entry({ title: 'One' }), 'junk', null, { ...entry({ title: 'Dup' }), id: 'duplicate-id-1' }, { ...entry({ title: 'Dup again' }), id: 'duplicate-id-1' }],
    settings: { autoLockMinutes: 9999, lockOnHide: 'yes', clipboardSeconds: 30, generator: { length: 5000, symbols: false } },
  });
  assert.deepEqual(data.entries.map((e) => e.title), ['One', 'Dup']);
  assert.equal(data.settings.autoLockMinutes, V.SETTINGS_DEFAULTS.autoLockMinutes);
  assert.equal(data.settings.lockOnHide, false);
  assert.equal(data.settings.clipboardSeconds, 30);
  assert.equal(data.settings.generator.length, 128);
  assert.equal(data.settings.generator.symbols, false);
  assert.equal(data.settings.lastBackupAt, null);

  for (const junk of [null, undefined, 'x', 7, []]) {
    const empty = V.migrateData(junk);
    assert.deepEqual(empty.entries, []);
    assert.equal(empty.version, V.DATA_VERSION);
  }
});

test('mergeEntries adds new logins and keeps the newer copy of shared ones', () => {
  const shared = entry({ title: 'Shared' });
  const localOnly = entry({ title: 'Local only' });
  const incomingNew = entry({ title: 'From backup' });
  const newer = { ...shared, title: 'Shared (newer)', updatedAt: T1 };

  const result = V.mergeEntries([shared, localOnly], [newer, incomingNew, { id: 'bad' }]);
  assert.deepEqual([result.added, result.updated, result.skipped], [1, 1, 1]);
  assert.deepEqual(result.entries.map((e) => e.title).sort(), ['From backup', 'Local only', 'Shared (newer)']);

  const older = V.mergeEntries([newer], [shared]);
  assert.deepEqual([older.added, older.updated, older.skipped], [0, 0, 1]);
  assert.equal(older.entries[0].title, 'Shared (newer)');
});
