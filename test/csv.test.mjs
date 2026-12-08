import test from 'node:test';
import assert from 'node:assert/strict';
import { parseCsv, entriesFromCsv, withoutDuplicates, MAX_CSV_ROWS } from '../js/csv.js';

test('parseCsv handles quotes, commas, doubled quotes and line breaks in fields', () => {
  assert.deepEqual(parseCsv('a,b,c\n1,2,3\n'), [['a', 'b', 'c'], ['1', '2', '3']]);
  assert.deepEqual(parseCsv('a,b\r\n"x, y","say ""hi"""\r\n'), [['a', 'b'], ['x, y', 'say "hi"']]);
  assert.deepEqual(parseCsv('a,b\n"line one\nline two",z'), [['a', 'b'], ['line one\nline two', 'z']]);
  assert.deepEqual(parseCsv('﻿a,b\n\n1,\n'), [['a', 'b'], ['1', '']], 'byte order mark and blank lines are ignored');
  assert.deepEqual(parseCsv('a\rb\rc'), [['a'], ['b'], ['c']]);
  assert.deepEqual(parseCsv(''), []);
  assert.deepEqual(parseCsv('pa"ss,x'), [['pa"ss', 'x']], 'a quote inside an unquoted field is kept');
});

test('imports a Chrome or Edge export', () => {
  const csv = 'name,url,username,password,note\nexample.com,https://example.com/login,sam@example.com,"p,w""1",hello\n';
  const { entries, skipped, total } = entriesFromCsv(csv);
  assert.equal(total, 1);
  assert.equal(skipped, 0);
  assert.deepEqual(entries, [
    { title: 'example.com', username: 'sam@example.com', password: 'p,w"1', url: 'https://example.com/login', notes: 'hello', favorite: false },
  ]);
});

test('imports a Firefox export, naming logins after their site', () => {
  const csv =
    '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n' +
    '"https://www.example.org","kim","s3cret pass",,"https://www.example.org","{x}","1","2","3"\n';
  const { entries } = entriesFromCsv(csv);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].title, 'example.org');
  assert.equal(entries[0].username, 'kim');
  assert.equal(entries[0].url, 'https://www.example.org/');
});

test('imports a Bitwarden export and leaves out items that are not logins', () => {
  const csv =
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n' +
    ',1,login,Mail,my note,,0,"https://mail.example.com,https://alt.example.com",ana,pw-one,\n' +
    ',,note,Wifi,the wifi code,,0,,,,\n';
  const { entries, skipped } = entriesFromCsv(csv);
  assert.equal(skipped, 1);
  assert.deepEqual(entries, [
    { title: 'Mail', username: 'ana', password: 'pw-one', url: 'https://mail.example.com/', notes: 'my note', favorite: true },
  ]);
});

test('imports 1Password, LastPass, KeePass and Safari column names', () => {
  const onePassword = entriesFromCsv('Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nBank,bank.example,lee,pw1,,true,false,,n\n');
  assert.deepEqual(onePassword.entries[0], { title: 'Bank', username: 'lee', password: 'pw1', url: 'https://bank.example/', notes: 'n', favorite: true });

  const lastPass = entriesFromCsv('url,username,password,totp,extra,name,grouping,fav\nhttps://shop.example/a,jo,pw2,,extra note,Shop,,0\nhttp://sn,,,,secure note body,My note,,0\n');
  assert.equal(lastPass.entries.length, 2);
  assert.deepEqual(lastPass.entries[0], { title: 'Shop', username: 'jo', password: 'pw2', url: 'https://shop.example/a', notes: 'extra note', favorite: false });
  assert.equal(lastPass.entries[1].url, '', 'the LastPass secure note marker is not kept as an address');
  assert.equal(lastPass.entries[1].notes, 'secure note body');

  const keepass = entriesFromCsv('"Group","Title","Username","Password","URL","Notes"\n"Root","Server","root","pw3","",""\n');
  assert.deepEqual(keepass.entries[0], { title: 'Server', username: 'root', password: 'pw3', url: '', notes: '', favorite: false });

  const safari = entriesFromCsv('Title,URL,Username,Password,Notes,OTPAuth\nNews (kai),https://news.example/,kai,pw4,,\n');
  assert.equal(safari.entries[0].title, 'News (kai)');
});

test('keeps a login whose address is not a web address, without the address', () => {
  const { entries } = entriesFromCsv('name,url,username,password\nPhone app,android://abc@com.example.app/,dee,pw\n');
  assert.deepEqual(entries, [{ title: 'Phone app', username: 'dee', password: 'pw', url: '', notes: '', favorite: false }]);
});

test('never produces a link that is not http or https', () => {
  const { entries } = entriesFromCsv('name,url,username,password\nBad,javascript:alert(1),u,p\nAlso bad,data:text/html;base64,AAAA,u,p\n');
  assert.equal(entries.length, 2);
  for (const entry of entries) assert.equal(entry.url, '');
});

test('skips rows without login details or without any name', () => {
  const { entries, skipped } = entriesFromCsv('name,url,username,password\nEmpty,https://a.example,,\n,,user,pw\nGood,https://b.example,u,p\n');
  assert.equal(entries.length, 1);
  assert.equal(entries[0].title, 'Good');
  assert.equal(skipped, 2);
});

test('a long name is shortened, but a password or note is never cut', () => {
  const { entries } = entriesFromCsv(`name,url,username,password\n${'t'.repeat(500)},https://a.example,u,pw\n`);
  assert.equal(entries[0].title.length, 200);
  const long = entriesFromCsv(`name,url,username,password,note\nA,https://a.example,u,${'p'.repeat(1001)},\nB,https://b.example,u,pw,${'n'.repeat(20001)}\nC,https://c.example,u,${'p'.repeat(1000)},\n`);
  assert.equal(long.tooLong, 2, 'rows with an oversized password or note are reported, not truncated');
  assert.deepEqual(long.entries.map((e) => e.title), ['C']);
});

test('refuses files that are not password exports', () => {
  assert.throws(() => entriesFromCsv(''), /no logins/);
  assert.throws(() => entriesFromCsv('name,url,username,password\n'), /no logins/);
  assert.throws(() => entriesFromCsv('date,amount,description\n2026-01-01,4.20,coffee\n'), /does not look like a password export/);
  assert.throws(() => entriesFromCsv('password\nabc\n'), /does not look like a password export/);
  const huge = 'name,url,username,password\n' + 'a,https://a.example,u,p\n'.repeat(MAX_CSV_ROWS + 1);
  assert.throws(() => entriesFromCsv(huge), /too many/);
});

test('withoutDuplicates drops logins that are already saved', () => {
  const existing = [{ title: 'Example', url: 'https://www.example.com/login', username: 'sam', password: 'pw' }];
  const incoming = [
    { title: 'example.com', url: 'https://example.com/', username: 'sam', password: 'pw' }, // same site, user and password
    { title: 'example.com', url: 'https://example.com/', username: 'sam', password: 'new' },
    { title: 'Other', url: '', username: 'x', password: 'y' },
    { title: 'Other', url: '', username: 'x', password: 'y' }, // repeated inside the file
  ];
  const { fresh, duplicates } = withoutDuplicates(existing, incoming);
  assert.equal(duplicates, 2);
  assert.deepEqual(fresh.map((e) => e.password), ['new', 'y']);
});
