import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pageInfo, entryMatchesPage, matchKind, splitEntries, searchEntries, usableEntries } from '../extension/match.js';
import { SHARED_FILES } from '../scripts/sync-extension.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const read = (file) => readFileSync(path.join(ROOT, file));
const matches = (entryUrl, pageUrl) => entryMatchesPage(entryUrl, pageInfo(pageUrl));

test('pageInfo only accepts web pages', () => {
  assert.deepEqual(pageInfo('https://WWW.Example.com:8443/a?b#c'), { origin: 'https://www.example.com:8443', hostname: 'www.example.com', host: 'example.com', port: '8443', secure: true, local: false });
  assert.equal(pageInfo('http://localhost:3000/').local, true);
  for (const url of ['', 'about:blank', 'chrome://extensions', 'file:///etc/passwd', 'javascript:alert(1)', 'data:text/html,x', 'not a url']) {
    assert.equal(pageInfo(url), null, url);
  }
});

test('only the exact site is a plain match. A subdomain is flagged so the popup can ask first', () => {
  const kind = (entryUrl, pageUrl) => matchKind(entryUrl, pageInfo(pageUrl));
  assert.equal(kind('https://example.com/login', 'https://example.com/x'), 'exact');
  assert.equal(kind('https://www.example.com/', 'https://example.com/'), 'exact');
  assert.equal(kind('https://example.com/', 'https://login.example.com/'), 'subdomain');
  assert.equal(kind('https://tumblr.com/login', 'https://attacker.tumblr.com/'), 'subdomain', 'user content subdomains are never an exact match');
  assert.equal(kind('https://www.neocities.org/', 'https://evil.neocities.org/'), 'subdomain');
  assert.equal(kind('https://example.com/', 'https://other.example/'), false);
});

test('a login matches its own site and subdomains of it', () => {
  assert.equal(matches('https://example.com/login', 'https://example.com/account'), true);
  assert.equal(matches('https://www.example.com/', 'https://example.com/'), true);
  assert.equal(matches('https://example.com/', 'https://www.example.com/'), true);
  assert.equal(matches('https://example.com/', 'https://login.example.com/'), true);
  assert.equal(matches('https://EXAMPLE.com/', 'https://Login.Example.COM/'), true);
});

test('look alike and unrelated hosts never match', () => {
  const saved = 'https://example.com/';
  for (const page of [
    'https://example.com.evil.net/',
    'https://evilexample.com/',
    'https://examp1e.com/',
    'https://example.co/',
    'https://example.org/',
    'https://evil.net/?example.com',
    'https://evil.net/example.com',
    'https://example.com@evil.net/',
    'https://xn--exmple-cua.com/',
  ]) {
    assert.equal(matches(saved, page), false, page);
  }
  assert.equal(matches('https://login.example.com/', 'https://example.com/'), false, 'a subdomain login is not offered on the parent');
  assert.equal(matches('https://login.example.com/', 'https://mail.example.com/'), false, 'nor on a sibling');
});

test('https logins are never offered on plain http pages', () => {
  assert.equal(matches('https://example.com/', 'http://example.com/'), false);
  assert.equal(matches('http://example.com/', 'http://example.com/'), true, 'a login saved for http still works there');
  assert.equal(matches('http://example.com/', 'https://example.com/'), true, 'and on the https version');
});

test('ports must match, and IP addresses only match exactly', () => {
  assert.equal(matches('https://localhost:3000/', 'https://localhost:3000/'), true);
  assert.equal(matches('https://localhost:3000/', 'https://localhost:8080/'), false);
  assert.equal(matches('https://example.com/', 'https://example.com:8443/'), false);
  assert.equal(matches('http://192.168.1.1/', 'http://192.168.1.1/'), true);
  assert.equal(matches('http://168.1.1/', 'http://192.168.1.1/'), false);
  assert.equal(matches('http://1.1/', 'http://192.168.1.1/'), false);
  assert.equal(matches('https://com/', 'https://example.com/'), false, 'a single label never matches subdomains');
});

test('entries without a usable address match nothing', () => {
  for (const url of ['', 'javascript:alert(1)', 'ftp://example.com/', 'example.com']) {
    assert.equal(matches(url, 'https://example.com/'), false, url);
  }
  assert.equal(entryMatchesPage('https://example.com/', null), false);
});

test('splitEntries separates exact matches, parent domain matches and the rest', () => {
  const entries = [
    { id: '1', title: 'Zed', username: '', url: 'https://example.com/' },
    { id: '2', title: 'Alpha', username: '', url: 'https://login.example.com/' },
    { id: '3', title: 'Other', username: '', url: 'https://other.example/' },
    { id: '4', title: 'No address', username: '', url: '' },
  ];
  const { matches: found, parents, others } = splitEntries(entries, pageInfo('https://login.example.com/x'));
  assert.deepEqual(found.map((e) => e.id), ['2']);
  assert.deepEqual(parents.map((e) => e.id), ['1'], 'the parent domain login is kept apart');
  assert.deepEqual(others.map((e) => e.id), ['4', '3']);
});

test('searchEntries and usableEntries', () => {
  const entries = usableEntries({
    entries: [{ id: 'a', title: 'Mail', username: 'kim@example.com', password: 'x', url: 'https://mail.example.com/', notes: 'not exposed' }, null, 'junk', { title: 'no id' }],
  });
  assert.equal(entries.length, 1);
  assert.equal('notes' in entries[0], false, 'notes never reach the popup list');
  assert.equal(searchEntries(entries, 'mail kim').length, 1);
  assert.equal(searchEntries(entries, 'kim nope').length, 0);
  assert.equal(searchEntries(entries, '   ').length, 1);
  assert.deepEqual(usableEntries(null), []);
  assert.deepEqual(usableEntries({ entries: 'nope' }), []);
});

test('files shared with the app are identical copies', () => {
  for (const [from, to] of SHARED_FILES) {
    assert.ok(read(from).equals(read(to)), `${to} is stale. Run: npm run build:extension`);
  }
});

test('the manifest asks for no more than it needs', () => {
  const manifest = JSON.parse(read('extension/manifest.json'));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'alarms', 'scripting', 'storage']);
  assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*'], 'only the loopback address, never all sites');
  assert.equal(manifest.content_scripts, undefined, 'nothing runs in pages until the user clicks Fill');
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  const csp = manifest.content_security_policy.extension_pages;
  assert.ok(csp.includes("default-src 'none'") && csp.includes("script-src 'self'") && csp.includes('connect-src http://127.0.0.1:*'));
  assert.ok(!csp.includes('unsafe'));
  for (const file of [manifest.action.default_popup, manifest.background.service_worker, ...Object.values(manifest.icons)]) {
    assert.ok(read(`extension/${file}`).length > 0, file);
  }
});

test('extension pages have no inline code, remote resources or HTML injection', () => {
  const html = read('extension/popup.html').toString();
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i);
  assert.doesNotMatch(html, /<style[\s>]|\sstyle="|\son[a-z]+="/i);
  assert.doesNotMatch(html, /(?:src|href)="(?:https?:)?\/\//i);
  for (const file of readdirSync(path.join(ROOT, 'extension')).filter((name) => name.endsWith('.js'))) {
    const code = read(`extension/${file}`).toString();
    assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/, file);
  }
});
