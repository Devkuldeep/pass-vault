import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, existsSync, symlinkSync, lstatSync, unlinkSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createVaultServer, resolvePublicPath, defaultSyncFile } from '../server.mjs';
import { createVault } from '../js/crypto.js';

let server;
let port;
// The sync file lives in a throwaway folder, never in the real home directory.
const scratch = mkdtempSync(path.join(os.tmpdir(), 'pass-vault-server-'));
const syncFile = path.join(scratch, 'nested', 'vault.json');

before(async () => {
  server = createVaultServer({ syncFile });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = server.address().port;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  rmSync(scratch, { recursive: true, force: true });
});

/** Raw request so the Host header and un-normalised paths can be controlled. */
function request(path, { method = 'GET', host, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path, method, headers: { Host: host ?? `127.0.0.1:${port}`, ...headers } },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

test('serves the app shell with strict security headers', async () => {
  const res = await request('/');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/html/);
  assert.match(res.body, /<title>Pass Vault<\/title>/);

  const csp = res.headers['content-security-policy'];
  for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "form-action 'none'", "frame-ancestors 'none'", "base-uri 'none'"]) {
    assert.ok(csp.includes(directive), `CSP is missing ${directive}`);
  }
  assert.ok(!csp.includes('unsafe-inline') && !csp.includes('unsafe-eval'));
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.equal(res.headers['x-frame-options'], 'DENY');
  assert.equal(res.headers['referrer-policy'], 'no-referrer');
  assert.equal(res.headers['cache-control'], 'no-store');
  assert.equal(res.headers['cross-origin-opener-policy'], 'same-origin');
});

test('the page ships no inline scripts, styles or remote resources', async () => {
  const { body } = await request('/');
  assert.doesNotMatch(body, /<script(?![^>]*\bsrc=)[^>]*>/i, 'inline <script> found');
  assert.doesNotMatch(body, /<style[\s>]/i, 'inline <style> found');
  assert.doesNotMatch(body, /\sstyle="/i, 'inline style attribute found');
  assert.doesNotMatch(body, /\son[a-z]+="/i, 'inline event handler found');
  assert.doesNotMatch(body, /(?:src|href)="(?:https?:)?\/\//i, 'remote resource found');
});

test('serves static assets with correct types', async () => {
  const cases = [
    ['/js/app.js', /^text\/javascript/],
    ['/js/crypto.js', /^text\/javascript/],
    ['/css/app.css', /^text\/css/],
    ['/assets/favicon.svg', /^image\/svg\+xml/],
    ['/assets/fonts/Geist-Variable.woff2', /^font\/woff2/],
  ];
  for (const [path, type] of cases) {
    const res = await request(path);
    assert.equal(res.status, 200, path);
    assert.match(res.headers['content-type'], type, path);
  }
});

test('does not expose project files outside the public set', async () => {
  for (const path of ['/server.mjs', '/package.json', '/README.md', '/test/crypto.test.mjs', '/.git/config', '/.env', '/js/', '/js', '/assets/fonts']) {
    const res = await request(path);
    assert.equal(res.status, 404, `${path} should be 404`);
    assert.match(res.body, /Page not found/);
  }
});

test('blocks path traversal in every encoding', async () => {
  for (const path of [
    '/../server.mjs',
    '/js/../server.mjs',
    '/js/%2e%2e/server.mjs',
    '/js/%2e%2e%2fserver.mjs',
    '/js/..%2f..%2f..%2fetc%2fpasswd',
    '/js/..%5cserver.mjs',
    '/js/%00.js',
    '/js/%E0%A4%A.js',
    '//etc/passwd',
  ]) {
    const res = await request(path);
    assert.equal(res.status, 404, `${path} should be 404, got ${res.status}`);
    assert.doesNotMatch(res.body, /createVaultServer|root:/);
  }
  assert.equal(resolvePublicPath('/js/%2e%2e/server.mjs'), null);
  assert.equal(resolvePublicPath('/js/../../etc/passwd'), null);
  assert.ok(resolvePublicPath('/js/app.js').endsWith('app.js'));
});

/** Write bytes straight to the socket, for requests the http client refuses to build. */
function rawStatusLine(payload) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(payload));
    let received = '';
    socket.on('data', (chunk) => (received += chunk));
    socket.on('close', () => resolve(received.split('\r\n')[0]));
    socket.on('error', reject);
  });
}

test('rejects foreign Host headers (DNS rebinding)', async () => {
  for (const host of ['evil.example', `evil.example:${port}`, '127.0.0.1', `127.0.0.1:${port + 1}`, `127.0.0.1.evil.example:${port}`]) {
    const res = await request('/', { host });
    assert.equal(res.status, 403, `Host "${host}" should be refused`);
    assert.doesNotMatch(res.body, /Pass Vault/);
  }
});

test('rejects requests with a missing or empty Host header', async () => {
  assert.match(await rawStatusLine('GET / HTTP/1.0\r\n\r\n'), / 403 /);
  assert.match(await rawStatusLine('GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n'), / 403 /);
  assert.match(await rawStatusLine('GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n'), / 403 /);
  assert.match(await rawStatusLine(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`), / 200 /);
});

test('redirects localhost to the canonical loopback origin', async () => {
  const res = await request('/css/app.css?x=1', { host: `localhost:${port}` });
  assert.equal(res.status, 308);
  assert.equal(res.headers.location, `http://127.0.0.1:${port}/css/app.css?x=1`);
});

test('only allows GET and HEAD', async () => {
  for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
    const res = await request('/', { method });
    assert.equal(res.status, 405, method);
    assert.equal(res.headers.allow, 'GET, HEAD');
  }
  const head = await request('/', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.body, '');
  assert.ok(Number(head.headers['content-length']) > 0);
});

test('the meta CSP in index.html matches the header policy', async () => {
  const { body, headers } = await request('/');
  const meta = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(body)?.[1];
  assert.ok(meta, 'meta CSP missing');
  // frame-ancestors is ignored in <meta>, so it only lives in the header.
  const headerPolicy = headers['content-security-policy'].split('; ').filter((d) => !d.startsWith('frame-ancestors'));
  assert.deepEqual(meta.split('; ').sort(), headerPolicy.sort());
});

/* ------------------------------------------------------------ sync file API */

const writeHeaders = (extra = {}) => ({
  Origin: `http://127.0.0.1:${port}`,
  'Content-Type': 'application/json',
  'X-Pass-Vault': '1',
  ...extra,
});

let envelopeA;
let envelopeB;
let etagA;

test('the sync file API starts empty', async () => {
  ({ envelope: envelopeA } = await createVault('a test master password', { entries: [] }, { iterations: 100_000 }));
  ({ envelope: envelopeB } = await createVault('a test master password', { entries: [1] }, { iterations: 100_000 }));
  const res = await request('/api/vault');
  assert.equal(res.status, 204, 'an absent sync file is not an error');
  assert.equal(res.body, '');
  const info = JSON.parse((await request('/api/info')).body);
  assert.equal(info.exists, false);
  assert.equal(typeof info.syncFile, 'string');
  assert.equal((await request('/api/nope')).status, 404);
});

test('writes are refused unless they come from the app page itself', async () => {
  const body = JSON.stringify(envelopeA);
  const create = { 'If-None-Match': '*' };
  const cases = [
    ['no origin', { 'Content-Type': 'application/json', 'X-Pass-Vault': '1', ...create }, 403],
    ['another site', writeHeaders({ Origin: 'https://evil.example', ...create }), 403],
    ['another local port', writeHeaders({ Origin: 'http://127.0.0.1:1', ...create }), 403],
    ['null origin', writeHeaders({ Origin: 'null', ...create }), 403],
    ['no custom header', { Origin: `http://127.0.0.1:${port}`, 'Content-Type': 'application/json', ...create }, 403],
    ['cross site fetch metadata', writeHeaders({ 'Sec-Fetch-Site': 'cross-site', ...create }), 403],
    ['form content type', writeHeaders({ 'Content-Type': 'text/plain', ...create }), 415],
    ['no precondition', writeHeaders(), 428],
  ];
  for (const [name, headers, status] of cases) {
    assert.equal((await request('/api/vault', { method: 'PUT', headers, body })).status, status, name);
  }
  for (const method of ['POST', 'DELETE', 'PATCH']) {
    assert.equal((await request('/api/vault', { method, headers: writeHeaders(create), body })).status, 405, method);
  }
  assert.equal((await request('/api/vault', { method: 'PUT', host: 'evil.example', headers: writeHeaders(create), body })).status, 403);
  assert.equal(existsSync(syncFile), false, 'nothing was written');
});

test('only a well formed encrypted envelope can be written', async () => {
  const headers = writeHeaders({ 'If-None-Match': '*' });
  for (const body of ['', 'not json', '{"hello":"world"}', JSON.stringify({ ...envelopeA, version: 2 }), JSON.stringify({ entries: [{ password: 'plain' }] })]) {
    assert.equal((await request('/api/vault', { method: 'PUT', headers, body })).status, 400, body.slice(0, 20));
  }
  assert.equal(existsSync(syncFile), false);
});

test('creates the sync file privately and serves it back', async () => {
  const res = await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-None-Match': '*' }), body: JSON.stringify({ ...envelopeA, extra: 'dropped' }) });
  assert.equal(res.status, 200);
  etagA = res.headers.etag;
  assert.match(etagA, /^"[0-9a-f]{64}"$/);
  const stored = JSON.parse(readFileSync(syncFile, 'utf8'));
  assert.deepEqual(stored, envelopeA, 'unknown fields are not stored');
  if (process.platform !== 'win32') {
    assert.equal(statSync(syncFile).mode & 0o077, 0, 'the file is readable by its owner only');
    assert.equal(statSync(path.dirname(syncFile)).mode & 0o077, 0, 'the folder is private');
  }

  const read = await request('/api/vault');
  assert.equal(read.status, 200);
  assert.equal(read.headers.etag, etagA);
  assert.match(read.headers['content-type'], /^application\/json/);
  assert.equal(read.headers['cross-origin-resource-policy'], 'same-origin');
  assert.equal(read.headers['access-control-allow-origin'], undefined, 'no CORS access for other sites');
  assert.deepEqual(JSON.parse(read.body), envelopeA);

  assert.equal((await request('/api/vault', { headers: { 'If-None-Match': etagA } })).status, 304);
  assert.equal(JSON.parse((await request('/api/info')).body).exists, true);
});

test('a write must name the version it replaces', async () => {
  const body = JSON.stringify(envelopeB);
  const again = await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-None-Match': '*' }), body });
  assert.equal(again.status, 412, 'create only fails when a file exists');
  assert.equal(again.headers.etag, etagA);
  assert.equal((await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-Match': '"stale"' }), body })).status, 412);
  assert.deepEqual(JSON.parse(readFileSync(syncFile, 'utf8')), envelopeA);

  const ok = await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-Match': etagA }), body });
  assert.equal(ok.status, 200);
  assert.notEqual(ok.headers.etag, etagA);
  assert.deepEqual(JSON.parse(readFileSync(syncFile, 'utf8')), envelopeB);
  assert.deepEqual(JSON.parse(readFileSync(`${syncFile}.bak`, 'utf8')), envelopeA, 'the previous copy is kept');

  // Two writers racing on the same version: exactly one wins.
  const race = await Promise.all(
    [envelopeA, envelopeA].map((envelope) =>
      request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-Match': ok.headers.etag }), body: JSON.stringify(envelope) }),
    ),
  );
  assert.deepEqual(race.map((res) => res.status).sort(), [200, 412]);
});

test('a damaged sync file is reported, and can be replaced', async () => {
  writeFileSync(syncFile, 'half a fi');
  const read = await request('/api/vault');
  assert.equal(read.status, 422);
  const fixed = await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-Match': read.headers.etag }), body: JSON.stringify(envelopeA) });
  assert.equal(fixed.status, 200);
  assert.equal((await request('/api/vault')).status, 200);
});

test('bytes that are not a vault are never copied to the backup file', async () => {
  writeFileSync(syncFile, 'echo planted by someone else');
  const read = await request('/api/vault');
  const before = readFileSync(`${syncFile}.bak`, 'utf8');
  const res = await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-Match': read.headers.etag }), body: JSON.stringify(envelopeA) });
  assert.equal(res.status, 200);
  assert.equal(readFileSync(`${syncFile}.bak`, 'utf8'), before, 'the backup still holds the last real vault');
});

test('symbolic links in the sync folder are never followed', { skip: process.platform === 'win32' }, async () => {
  // Someone with access to a shared sync folder points the backup name at another file.
  const victim = path.join(scratch, 'victim.txt');
  writeFileSync(victim, 'do not touch');
  rmSync(`${syncFile}.bak`, { force: true });
  symlinkSync(victim, `${syncFile}.bak`);
  const current = await request('/api/vault');
  const ok = await request('/api/vault', { method: 'PUT', headers: writeHeaders({ 'If-Match': current.headers.etag }), body: JSON.stringify(envelopeB) });
  assert.equal(ok.status, 200);
  assert.equal(readFileSync(victim, 'utf8'), 'do not touch', 'the link target is untouched');
  assert.equal(lstatSync(`${syncFile}.bak`).isSymbolicLink(), false, 'the link was replaced by a real backup file');

  // The sync file itself is a link to some other JSON file.
  const secret = path.join(scratch, 'secret.json');
  writeFileSync(secret, '{"token":"s3cret"}');
  unlinkSync(syncFile);
  symlinkSync(secret, syncFile);
  const read = await request('/api/vault');
  assert.equal(read.status, 409);
  assert.doesNotMatch(read.body, /s3cret/);
  assert.equal(JSON.parse((await request('/api/info')).body).exists, false);
  for (const headers of [writeHeaders({ 'If-None-Match': '*' }), writeHeaders({ 'If-Match': '"anything"' })]) {
    assert.equal((await request('/api/vault', { method: 'PUT', headers, body: JSON.stringify(envelopeA) })).status, 409);
  }
  assert.equal(readFileSync(secret, 'utf8'), '{"token":"s3cret"}');
  assert.equal(lstatSync(syncFile).isSymbolicLink(), true, 'the link is left for the user to sort out');
  unlinkSync(syncFile);
});

test('oversized writes are refused', async () => {
  const res = await request('/api/vault', {
    method: 'PUT',
    headers: writeHeaders({ 'If-None-Match': '*', 'Content-Length': String(64 * 1024 * 1024) }),
  }).catch((err) => ({ status: err.code }));
  assert.ok(res.status === 413 || res.status === 'ECONNRESET' || res.status === 'EPIPE', String(res.status));
});

test('the sync file location can be set with PASS_VAULT_SYNC_FILE', () => {
  assert.equal(defaultSyncFile({ PASS_VAULT_SYNC_FILE: '/srv/sync/vault.json' }), path.resolve('/srv/sync/vault.json'));
  assert.equal(defaultSyncFile({}), path.join(os.homedir(), '.pass-vault', 'vault.json'));
});
