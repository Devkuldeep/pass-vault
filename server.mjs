#!/usr/bin/env node
// Zero dependency static server for Pass Vault.
// Binds to the loopback interface only and serves nothing but the app's own files.

import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const LOOPBACK = '127.0.0.1';
export const DEFAULT_PORT = 8787;

// Only these paths are reachable. Tests, the server itself and dotfiles are not.
const PUBLIC_FILES = new Set(['/index.html', '/404.html']);
const PUBLIC_DIRS = ['/css/', '/js/', '/assets/'];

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
  "connect-src 'none'",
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

export function createVaultServer() {
  return http.createServer(async (req, res) => {
    const head = req.method === 'HEAD';
    try {
      if (req.method !== 'GET' && !head) {
        return send(res, 405, 'Method not allowed\n', { 'Content-Type': MIME['.txt'], Allow: 'GET, HEAD' });
      }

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
  const server = createVaultServer();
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
    if (port !== DEFAULT_PORT) {
      console.log(`Heads up: your vault is stored per address. A vault created on port ${DEFAULT_PORT} will not appear here.`);
    }
  });
}
