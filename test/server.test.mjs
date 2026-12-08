import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createVaultServer, resolvePublicPath } from '../server.mjs';

let server;
let port;

before(async () => {
  server = createVaultServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = server.address().port;
});

after(() => new Promise((resolve) => server.close(resolve)));

/** Raw request so the Host header and un-normalised paths can be controlled. */
function request(path, { method = 'GET', host } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path, method, headers: { Host: host ?? `127.0.0.1:${port}` } },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('serves the app shell with strict security headers', async () => {
  const res = await request('/');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/html/);
  assert.match(res.body, /<title>Pass Vault<\/title>/);

  const csp = res.headers['content-security-policy'];
  for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'none'", "form-action 'none'", "frame-ancestors 'none'", "base-uri 'none'"]) {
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
