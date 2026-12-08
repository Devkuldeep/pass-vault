#!/usr/bin/env node
// Zero dependency server for Pass Vault.
// Binds to the loopback interface only. It serves the app's own files and, for sync and the
// browser extension, reads and writes one file that holds the encrypted vault. The server
// never sees a password, a key or any decrypted data.

import http from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { copyFile, mkdir, open, readFile, rename, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseEnvelope } from './js/crypto.js';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const LOOPBACK = '127.0.0.1';
export const DEFAULT_PORT = 8787;

// Only these paths are reachable. Tests, the server itself and dotfiles are not.
const PUBLIC_FILES = new Set(['/index.html', '/404.html']);
const PUBLIC_DIRS = ['/css/', '/js/', '/assets/'];

// The largest encrypted vault the server will read or write.
export const MAX_VAULT_BYTES = 32 * 1024 * 1024;

/** Where the encrypted sync copy lives unless PASS_VAULT_SYNC_FILE says otherwise. */
export function defaultSyncFile(env = process.env) {
  const custom = env.PASS_VAULT_SYNC_FILE;
  return custom ? path.resolve(custom) : path.join(os.homedir(), '.pass-vault', 'vault.json');
}

const JSON_TYPE = 'application/json; charset=utf-8';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

export const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
  "frame-ancestors 'none'",
].join('; ');

const SECURITY_HEADERS = {
  'Content-Security-Policy': CONTENT_SECURITY_POLICY,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cache-Control': 'no-store',
};

function send(res, status, body, headers = {}, head = false) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Length': Buffer.byteLength(body), ...headers });
  res.end(head ? undefined : body);
}

async function sendNotFound(res, head) {
  const body = await readFile(path.join(ROOT, '404.html'));
  send(res, 404, body, { 'Content-Type': MIME['.html'] }, head);
}

/** Map a request path to a file inside ROOT, or null when it is not public. */
export function resolvePublicPath(rawPathname) {
  let pathname;
  try {
    pathname = decodeURIComponent(rawPathname);
  } catch {
    return null;
  }
  if (pathname === '/') pathname = '/index.html';
  if (pathname.includes('\0') || pathname.includes('\\')) return null;
  if (pathname.split('/').some((segment) => segment === '..' || segment.startsWith('.'))) return null;
  if (!PUBLIC_FILES.has(pathname) && !PUBLIC_DIRS.some((dir) => pathname.startsWith(dir))) return null;
  if (!MIME[path.extname(pathname)]) return null;
  const filePath = path.join(ROOT, pathname);
  return filePath.startsWith(ROOT + path.sep) ? filePath : null;
}

const sendJson = (res, status, value, headers = {}, head = false) =>
  send(res, status, `${JSON.stringify(value)}\n`, { 'Content-Type': JSON_TYPE, ...headers }, head);

const etagOf = (bytes) => `"${createHash('sha256').update(bytes).digest('hex')}"`;

/** Read the sync file. Returns null when it does not exist. */
async function readSyncFile(file) {
  try {
    const info = await stat(file);
    if (!info.isFile() || info.size > MAX_VAULT_BYTES) return { bytes: null, etag: `"unreadable-${info.size}-${info.mtimeMs}"` };
    const bytes = await readFile(file);
    return { bytes, etag: etagOf(bytes) };
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(Object.assign(new Error('Body too large'), { status: 413 }));
        req.destroy();
      } else {
        chunks.push(chunk);
      }
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** Replace the sync file without ever leaving a half written copy behind. */
async function writeSyncFile(file, bytes) {
  const dir = path.dirname(file);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const temp = path.join(dir, `.${path.basename(file)}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    const handle = await open(temp, 'wx', 0o600);
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    // Keep the previous copy, so one bad write can be undone by hand.
    await copyFile(file, `${file}.bak`).catch((err) => {
      if (err.code !== 'ENOENT') throw err;
    });
    await rename(temp, file);
  } catch (err) {
    await rm(temp, { force: true });
    throw err;
  }
}

function displayPath(file) {
  const home = os.homedir();
  return file.startsWith(home + path.sep) ? `~${file.slice(home.length)}` : file;
}

/**
 * @param {{ syncFile?: string }} [options] syncFile: where the encrypted sync copy is kept.
 */
export function createVaultServer({ syncFile = defaultSyncFile() } = {}) {
  let writes = Promise.resolve(); // one write at a time, so compare and replace is atomic

  async function handleApi(req, res, pathname, origin, head) {
    if (pathname === '/api/info') {
      if (req.method !== 'GET' && !head) return sendJson(res, 405, { error: 'method-not-allowed' }, { Allow: 'GET, HEAD' });
      const current = await readSyncFile(syncFile);
      return sendJson(res, 200, { syncFile: displayPath(syncFile), exists: Boolean(current) }, {}, head);
    }
    if (pathname !== '/api/vault') return sendJson(res, 404, { error: 'not-found' }, {}, head);

    if (req.method === 'GET' || head) {
      const current = await readSyncFile(syncFile);
      // 204 rather than 404: an absent sync file is a normal state, not an error.
      if (!current) return send(res, 204, '', {}, true);
      if (req.headers['if-none-match'] === current.etag) return send(res, 304, '', { ETag: current.etag }, true);
      let valid = false;
      try {
        const value = current.bytes && JSON.parse(current.bytes.toString('utf8'));
        valid = Boolean(value) && typeof value === 'object' && !Array.isArray(value);
      } catch {
        // falls through to the damaged file answer
      }
      if (!valid) return sendJson(res, 422, { error: 'damaged-file' }, { ETag: current.etag }, head);
      return send(res, 200, current.bytes, { 'Content-Type': JSON_TYPE, ETag: current.etag }, head);
    }

    if (req.method !== 'PUT') return sendJson(res, 405, { error: 'method-not-allowed' }, { Allow: 'GET, HEAD, PUT' });

    // Writes are only accepted from the app's own page. A page on another site cannot set
    // this Origin, and the custom header cannot be sent cross site without a CORS preflight,
    // which this server never answers.
    const fetchSite = req.headers['sec-fetch-site'];
    if (req.headers.origin !== origin || req.headers['x-pass-vault'] !== '1' || (fetchSite !== undefined && fetchSite !== 'same-origin')) {
      return sendJson(res, 403, { error: 'forbidden-origin' });
    }
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) return sendJson(res, 415, { error: 'unsupported-media-type' });
    const ifMatch = req.headers['if-match'];
    const createOnly = req.headers['if-none-match'] === '*';
    if (!ifMatch && !createOnly) return sendJson(res, 428, { error: 'precondition-required' });
    if (Number(req.headers['content-length']) > MAX_VAULT_BYTES) return sendJson(res, 413, { error: 'too-large' });

    let envelope;
    try {
      // Only a well formed encrypted envelope is ever written. Anything else is refused.
      envelope = parseEnvelope(JSON.parse((await readBody(req, MAX_VAULT_BYTES)).toString('utf8')));
    } catch (err) {
      if (err.status === 413) return sendJson(res, 413, { error: 'too-large' });
      return sendJson(res, 400, { error: 'invalid-envelope' });
    }
    const bytes = Buffer.from(`${JSON.stringify(envelope, null, 2)}\n`);

    const task = writes.then(async () => {
      const current = await readSyncFile(syncFile);
      if (createOnly ? current : !current || current.etag !== ifMatch) {
        return sendJson(res, 412, { error: 'precondition-failed' }, current ? { ETag: current.etag } : {});
      }
      await writeSyncFile(syncFile, bytes);
      return sendJson(res, 200, { ok: true }, { ETag: etagOf(bytes) });
    });
    writes = task.catch(() => {});
    return task;
  }

  return http.createServer(async (req, res) => {
    const head = req.method === 'HEAD';
    // A request that may carry a body can be refused before the body is read, so its
    // connection is never reused for another request.
    if (req.method !== 'GET' && !head) res.setHeader('Connection', 'close');
    try {

      // Reject requests addressed to any other name. This blocks DNS rebinding, where a
      // hostile site points its own domain at 127.0.0.1 to reach local servers.
      const port = req.socket.localPort;
      const host = req.headers.host ?? '';
      const canonical = `${LOOPBACK}:${port}`;
      if (host === `localhost:${port}` || host === `[::1]:${port}`) {
        // Browser storage is per origin, so always land on one canonical address.
        return send(res, 308, '', { Location: `http://${canonical}${req.url}` }, head);
      }
      if (host !== canonical) {
        return send(res, 403, 'Forbidden host\n', { 'Content-Type': MIME['.txt'] }, head);
      }

      const { pathname } = new URL(req.url, `http://${canonical}`);
      if (pathname === '/api' || pathname.startsWith('/api/')) {
        return await handleApi(req, res, pathname, `http://${canonical}`, head);
      }
      if (req.method !== 'GET' && !head) {
        return send(res, 405, 'Method not allowed\n', { 'Content-Type': MIME['.txt'], Allow: 'GET, HEAD' });
      }
      const filePath = resolvePublicPath(pathname);
      if (!filePath) return await sendNotFound(res, head);

      let body;
      try {
        body = await readFile(filePath);
      } catch (err) {
        if (err.code === 'ENOENT' || err.code === 'EISDIR') return await sendNotFound(res, head);
        throw err;
      }
      send(res, 200, body, { 'Content-Type': MIME[path.extname(filePath)] }, head);
    } catch (err) {
      console.error(err);
      if (!res.headersSent) send(res, 500, 'Internal server error\n', { 'Content-Type': MIME['.txt'] }, head);
      else res.end();
    }
  });
}

const isMain = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMain) {
  const port = process.env.PORT === undefined ? DEFAULT_PORT : Number(process.env.PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`PORT must be a number between 1 and 65535. Received "${process.env.PORT}".`);
    process.exit(1);
  }
  const syncFile = defaultSyncFile();
  const server = createVaultServer({ syncFile });
  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(
        `Port ${port} is already in use. Stop the other process, or run with another port: PORT=8788 npm start\n` +
          'Note: the browser stores the vault per address, so a different port shows a different (empty) vault.',
      );
    } else {
      console.error(err);
    }
    process.exit(1);
  });
  server.listen(port, LOOPBACK, () => {
    console.log(`Pass Vault is running at http://${LOOPBACK}:${port}`);
    console.log('It only accepts connections from this computer. Press Ctrl+C to stop.');
    console.log(`Sync file (used only when sync is turned on in Settings): ${syncFile}`);
    if (port !== DEFAULT_PORT) {
      console.log(`Heads up: your vault is stored per address. A vault created on port ${DEFAULT_PORT} will not appear here.`);
    }
  });
}
