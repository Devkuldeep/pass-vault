// Talks to the local server's sync file endpoint. Only ciphertext crosses this boundary.
// The server address is always this page's own origin (the loopback server).

const VAULT_URL = '/api/vault';
const INFO_URL = '/api/info';
const BASE = { cache: 'no-store', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer' };

export class SyncError extends Error {
  /** @param {'OFFLINE'|'SERVER'} code */
  constructor(code, message) {
    super(message);
    this.name = 'SyncError';
    this.code = code;
  }
}

async function request(url, options) {
  try {
    return await fetch(url, { ...BASE, ...options });
  } catch {
    throw new SyncError('OFFLINE', 'Could not reach the Pass Vault server on this computer. Start it with npm start.');
  }
}

/** @returns {Promise<{ syncFile: string, exists: boolean }>} */
export async function fetchInfo() {
  const res = await request(INFO_URL);
  if (!res.ok) throw new SyncError('SERVER', `The server answered ${res.status} for the sync file details.`);
  return res.json();
}

/**
 * Read the sync file.
 * @param {string|null} knownEtag when given, an unchanged file answers without a body.
 * @returns {Promise<{status:'missing'} | {status:'unchanged'} | {status:'damaged', etag:string} | {status:'ok', envelope:unknown, etag:string}>}
 * Throws SyncError when the server cannot be reached or refuses the path.
 */
export async function fetchRemote(knownEtag = null) {
  const res = await request(VAULT_URL, knownEtag ? { headers: { 'If-None-Match': knownEtag } } : {});
  const etag = res.headers.get('ETag');
  if (res.status === 204) return { status: 'missing' };
  if (res.status === 304) return { status: 'unchanged' };
  if (res.status === 422) return { status: 'damaged', etag };
  if (res.status === 409) {
    throw new SyncError('SERVER', 'The sync file path is a link or a folder, not a regular file. Pass Vault does not follow links there. Replace it with a real file or remove it.');
  }
  if (!res.ok) throw new SyncError('SERVER', `The server answered ${res.status} when reading the sync file.`);
  let envelope;
  try {
    envelope = await res.json();
  } catch {
    return { status: 'damaged', etag };
  }
  return { status: 'ok', envelope, etag };
}

/**
 * Write the sync file, but only if it is still the version we last read.
 * @param {object} envelope encrypted vault
 * @param {string|null} etag the version being replaced, or null when the file must not exist yet
 * @returns {Promise<{ ok: true, etag: string } | { ok: false }>} ok: false means someone else wrote first.
 */
export async function pushRemote(envelope, etag) {
  const res = await request(VAULT_URL, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'X-Pass-Vault': '1', ...(etag ? { 'If-Match': etag } : { 'If-None-Match': '*' }) },
    body: JSON.stringify(envelope),
  });
  if (res.status === 412) return { ok: false };
  if (res.status === 409) throw new SyncError('SERVER', 'The sync file path is a link or a folder, not a regular file. Nothing was written.');
  if (!res.ok) throw new SyncError('SERVER', `The server answered ${res.status} when writing the sync file.`);
  return { ok: true, etag: res.headers.get('ETag') };
}
