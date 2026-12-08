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

  const LATER = '2026-02-02T00:00:00.000Z';
  V.updateEntry(data, created.id, { password: 'a new password entirely' }, LATER);
  assert.equal(created.passwordChangedAt, LATER);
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

/* ---------------------------------------------------------- deletions and sync */

const T2 = '2026-03-01T00:00:00.000Z';
const T3 = '2026-04-01T00:00:00.000Z';
const vault = (entries = [], deleted = []) => ({ ...V.createVaultData(T0), entries, deleted });
const ids = (list) => list.map((item) => item.id).sort();

test('deleting a login leaves a tombstone', () => {
  const a = entry();
  const data = vault([a]);
  assert.equal(V.deleteEntry(data, a.id, T1), true);
  assert.deepEqual(data.entries, []);
  assert.deepEqual(data.deleted, [{ id: a.id, deletedAt: T1 }]);
  assert.equal(V.deleteEntry(data, a.id, T2), false, 'deleting twice changes nothing');
  assert.deepEqual(data.deleted, [{ id: a.id, deletedAt: T1 }]);
});

test('tombstones are cleaned, deduplicated and capped', () => {
  const clean = V.sanitizeTombstones([
    { id: 'aaaaaaaa', deletedAt: T0 },
    { id: 'aaaaaaaa', deletedAt: T2 },
    { id: 'bad id!', deletedAt: T1 },
    { id: 'bbbbbbbb', deletedAt: 'not a date' },
    null,
    'x',
  ]);
  assert.deepEqual(clean, [{ id: 'aaaaaaaa', deletedAt: T2 }]);
  assert.deepEqual(V.sanitizeTombstones('nope'), []);
  const many = Array.from({ length: V.MAX_TOMBSTONES + 5 }, (_, i) => ({ id: `id-${String(i).padStart(8, '0')}`, deletedAt: new Date(Date.parse(T0) + i * 1000).toISOString() }));
  const capped = V.sanitizeTombstones(many);
  assert.equal(capped.length, V.MAX_TOMBSTONES);
  assert.equal(capped[0].id, many.at(-1).id, 'the newest are kept');
});

test('migrateData keeps tombstones and defaults sync to off', () => {
  const a = entry();
  const data = V.migrateData({ entries: [a], deleted: [{ id: a.id, deletedAt: T1 }, { id: 'cccccccc', deletedAt: T1 }], settings: { syncEnabled: 'yes' } });
  assert.deepEqual(data.deleted, [{ id: 'cccccccc', deletedAt: T1 }], 'a present login beats its own tombstone');
  assert.equal(data.settings.syncEnabled, false);
  assert.deepEqual(V.migrateData({}).deleted, []);
  assert.equal(V.migrateData({ settings: { syncEnabled: true } }).settings.syncEnabled, true);
});

test('mergeVaults takes the newest copy of each login from either side', () => {
  const shared = entry({ title: 'Shared' });
  const mineOnly = entry({ title: 'Mine' });
  const theirsOnly = entry({ title: 'Theirs' });
  const newerThere = { ...shared, password: 'changed there', updatedAt: T2 };
  const result = V.mergeVaults(vault([shared, mineOnly]), vault([newerThere, theirsOnly]));
  assert.deepEqual(ids(result.entries), ids([shared, mineOnly, theirsOnly]));
  assert.equal(result.entries.find((e) => e.id === shared.id).password, 'changed there');
  assert.deepEqual([result.added, result.updated, result.removed], [1, 1, 0]);
  assert.equal(result.localChanged, true);
  assert.equal(result.remoteChanged, true, 'the other side lacks the login that only exists here');
});

test('mergeVaults settles: merging the result again changes nothing', () => {
  const a = entry({ title: 'A' });
  const b = entry({ title: 'B' });
  const first = V.mergeVaults(vault([a]), vault([b], [{ id: 'dddddddd', deletedAt: T1 }]));
  const merged = vault(first.entries, first.deleted);
  const second = V.mergeVaults(merged, merged);
  assert.equal(second.localChanged, false);
  assert.equal(second.remoteChanged, false);
  assert.deepEqual([second.added, second.updated, second.removed], [0, 0, 0]);
  const same = V.mergeVaults(vault([a]), vault([{ ...a }]));
  assert.equal(same.localChanged || same.remoteChanged, false, 'identical vaults need no writes');
});

test('mergeVaults carries deletions across devices', () => {
  const a = entry({ title: 'A' });
  const b = entry({ title: 'B' });
  // Deleted on the other device after our last change.
  const gone = V.mergeVaults(vault([a, b]), vault([b], [{ id: a.id, deletedAt: T1 }]));
  assert.deepEqual(ids(gone.entries), [b.id]);
  assert.deepEqual(gone.deleted, [{ id: a.id, deletedAt: T1 }]);
  assert.equal(gone.removed, 1);
  assert.equal(gone.localChanged, true);
  assert.equal(gone.remoteChanged, false);

  // Deleted here: the other side still has it and must be rewritten.
  const push = V.mergeVaults(vault([b], [{ id: a.id, deletedAt: T1 }]), vault([a, b]));
  assert.deepEqual(ids(push.entries), [b.id]);
  assert.equal(push.localChanged, false);
  assert.equal(push.remoteChanged, true);
});

test('mergeVaults keeps a login that was edited after it was deleted elsewhere', () => {
  const a = entry({ title: 'A' });
  const edited = { ...a, notes: 'still needed', updatedAt: T3 };
  const result = V.mergeVaults(vault([edited]), vault([], [{ id: a.id, deletedAt: T2 }]));
  assert.deepEqual(ids(result.entries), [a.id]);
  assert.deepEqual(result.deleted, [], 'the outdated tombstone is dropped');
  assert.equal(result.localChanged, false);
  assert.equal(result.remoteChanged, true);
});

test('mergeVaults does not touch settings and tolerates vaults without tombstones', () => {
  const a = entry();
  const result = V.mergeVaults({ entries: [a] }, { entries: [] });
  assert.deepEqual(ids(result.entries), [a.id]);
  assert.equal('settings' in result, false);
});

test('reviveEntries brings back a deleted login that was imported again', () => {
  const a = entry();
  const data = vault([a], [{ id: a.id, deletedAt: T2 }, { id: 'eeeeeeee', deletedAt: T2 }]);
  assert.equal(V.reviveEntries(data, T3), 1);
  assert.deepEqual(data.deleted, [{ id: 'eeeeeeee', deletedAt: T2 }]);
  assert.equal(a.updatedAt, T3, 'newer than the deletion, so sync keeps it');
});

test('retired key salts are cleaned, merged and passed on by sync', () => {
  const S1 = 'AAAAAAAAAAAAAAAAAAAAAA==';
  const S2 = 'BBBBBBBBBBBBBBBBBBBBBB==';
  assert.deepEqual(V.sanitizeRetiredSalts([S1, S1, 'short', 7, null, S2]), [S1, S2]);
  assert.deepEqual(V.sanitizeRetiredSalts('nope'), []);
  assert.deepEqual(V.withRetiredSalt([S1, S2], S1), [S2, S1], 'the most recently retired is last');
  assert.deepEqual(V.withRetiredSalt(undefined, S1), [S1]);
  assert.equal(V.sanitizeRetiredSalts(Array.from({ length: V.MAX_RETIRED_SALTS + 3 }, (_, i) => `${String(i).padStart(22, 'A')}==`)).length, V.MAX_RETIRED_SALTS);
  assert.deepEqual(V.migrateData({ retiredSalts: [S1, 'junk'] }).retiredSalts, [S1]);
  assert.deepEqual(V.createVaultData().retiredSalts, []);

  const merged = V.mergeVaults({ entries: [], retiredSalts: [S1] }, { entries: [], retiredSalts: [S2] });
  assert.deepEqual([...merged.retiredSalts].sort(), [S1, S2]);
  assert.equal(merged.localChanged && merged.remoteChanged, true, 'both sides learn the other retired key');
  const settled = V.mergeVaults({ entries: [], retiredSalts: merged.retiredSalts }, { entries: [], retiredSalts: merged.retiredSalts });
  assert.equal(settled.localChanged || settled.remoteChanged, false);
});

test('an edit or deletion always counts as newer than the copy it replaces', () => {
  const FUTURE = '2031-01-01T00:00:00.000Z';
  const a = { ...entry(), updatedAt: FUTURE }; // stamped by a device whose clock runs ahead
  const data = vault([a]);
  V.updateEntry(data, a.id, { password: 'changed today' }, T1);
  assert.equal(a.updatedAt, '2031-01-01T00:00:00.001Z');
  const synced = V.mergeVaults(data, vault([{ ...a, password: 'old', updatedAt: FUTURE }]), Date.parse('2031-06-01T00:00:00Z'));
  assert.equal(synced.entries[0].password, 'changed today', 'the stale copy does not win');

  V.deleteEntry(data, a.id, T1);
  assert.equal(data.deleted[0].deletedAt, '2031-01-01T00:00:00.002Z');
  const gone = V.mergeVaults(data, vault([{ ...a, updatedAt: FUTURE }]), Date.parse('2031-06-01T00:00:00Z'));
  assert.deepEqual(gone.entries, [], 'the deletion sticks');
});

test('mergeVaults does not believe timestamps from the future', () => {
  const NOW = Date.parse(T2);
  const a = entry({ title: 'A' });
  const pinned = { ...a, password: 'pinned', updatedAt: '2099-01-01T00:00:00.000Z' };
  const first = V.mergeVaults(vault([a]), vault([pinned]), NOW);
  assert.equal(first.entries[0].updatedAt, T2, 'pulled back to now');
  assert.equal(first.remoteChanged, true, 'and the corrected time is written back');
  // A later edit here now wins, which a 2099 timestamp would have prevented.
  const data = vault(first.entries);
  V.updateEntry(data, a.id, { password: 'fresh' }, T3);
  assert.equal(V.mergeVaults(data, vault(first.entries), Date.parse(T3)).entries[0].password, 'fresh');

  const b = entry({ title: 'B' });
  const stone = V.mergeVaults(vault([b]), vault([], [{ id: b.id, deletedAt: '2099-01-01T00:00:00.000Z' }]), NOW);
  assert.deepEqual(stone.deleted, [{ id: b.id, deletedAt: T2 }], 'a future tombstone cannot ban an id forever');
  const back = vault([{ ...b }], stone.deleted);
  V.reviveEntries(back, T3);
  assert.equal(V.mergeVaults(back, vault([], stone.deleted), Date.parse(T3)).entries.length, 1, 'so an import can bring the login back');

  const within = { ...a, updatedAt: new Date(NOW + 60_000).toISOString() };
  assert.equal(V.mergeVaults(vault([a]), vault([within]), NOW).entries[0].updatedAt, within.updatedAt, 'small clock differences are left alone');
});

test('copies with the same timestamp but different content settle the same way on both sides', () => {
  const a = entry({ title: 'A' });
  const x = { ...a, password: 'aaa' };
  const y = { ...a, password: 'zzz' };
  const here = V.mergeVaults(vault([x]), vault([y]), Date.parse(T2));
  const there = V.mergeVaults(vault([y]), vault([x]), Date.parse(T2));
  assert.equal(here.entries[0].password, there.entries[0].password);
  assert.equal(here.localChanged !== there.localChanged, true, 'exactly one side has to change');
  const again = V.mergeVaults(vault(here.entries), vault(there.entries), Date.parse(T2));
  assert.equal(again.localChanged || again.remoteChanged, false);
});
