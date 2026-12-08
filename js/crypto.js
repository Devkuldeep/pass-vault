// Vault encryption. Pure Web Crypto, no DOM access, so it runs in browsers and in Node tests.
//
// Envelope format (version 1):
//   {
//     format: "pass-vault", version: 1,
//     kdf:    { name: "PBKDF2", hash: "SHA-256", iterations, salt },   // salt: base64, 16 bytes
//     cipher: { name: "AES-GCM", iv },                                  // iv: base64, 12 bytes, fresh per save
//     data:   "<base64 ciphertext + 128-bit tag>"
//   }
// The format, version, KDF parameters and cipher name are bound to the ciphertext as
// AES-GCM additional authenticated data, so editing any of them makes decryption fail.

export const FORMAT = 'pass-vault';
export const VERSION = 1;
export const DEFAULT_ITERATIONS = 600_000; // OWASP 2023 guidance for PBKDF2-HMAC-SHA256
export const MIN_ITERATIONS = 100_000;
export const MAX_ITERATIONS = 10_000_000; // refuse files that would freeze the tab
const SALT_BYTES = 16;
const IV_BYTES = 12;

const subtle = globalThis.crypto?.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export class VaultError extends Error {
  /** @param {'BAD_PASSWORD'|'INVALID_FILE'|'CORRUPT'|'UNSUPPORTED'} code */
  constructor(code, message) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

export function isSupported() {
  return Boolean(subtle && globalThis.crypto?.getRandomValues);
}

export function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Derive an AES-256-GCM key from the master password. The key is non-extractable unless
 * `extractable` is set, which only the browser extension does (see extension/README.md).
 */
export async function deriveKey(password, salt, iterations, { extractable = false } = {}) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultError('BAD_PASSWORD', 'A master password is required.');
  }
  // NFC so the same password typed on different systems produces the same bytes.
  const material = await subtle.importKey('raw', encoder.encode(password.normalize('NFC')), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt'],
  );
}

function additionalData(envelope) {
  const { kdf, cipher } = envelope;
  return encoder.encode(
    JSON.stringify([envelope.format, envelope.version, kdf.name, kdf.hash, kdf.iterations, kdf.salt, cipher.name]),
  );
}

function decodeField(value, expectedLength) {
  if (typeof value !== 'string') throw new VaultError('INVALID_FILE', 'The vault file is missing a field.');
  let bytes;
  try {
    bytes = base64ToBytes(value);
  } catch {
    throw new VaultError('INVALID_FILE', 'The vault file contains invalid data.');
  }
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new VaultError('INVALID_FILE', 'The vault file contains invalid data.');
  }
  return bytes;
}

/** Validate an untrusted object (from storage or a backup file) and return a clean envelope. */
export function parseEnvelope(value) {
  if (!value || typeof value !== 'object' || value.format !== FORMAT) {
    throw new VaultError('INVALID_FILE', 'This is not a Pass Vault file.');
  }
  if (value.version !== VERSION) {
    throw new VaultError('UNSUPPORTED', 'This vault was made by a newer version of Pass Vault.');
  }
  const { kdf, cipher, data } = value;
  if (!kdf || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256') {
    throw new VaultError('UNSUPPORTED', 'This vault uses an unsupported key derivation setting.');
  }
  if (!Number.isInteger(kdf.iterations) || kdf.iterations < MIN_ITERATIONS || kdf.iterations > MAX_ITERATIONS) {
    throw new VaultError('INVALID_FILE', 'The vault file has an invalid iteration count.');
  }
  if (!cipher || cipher.name !== 'AES-GCM') {
    throw new VaultError('UNSUPPORTED', 'This vault uses an unsupported cipher.');
  }
  decodeField(kdf.salt, SALT_BYTES);
  decodeField(cipher.iv, IV_BYTES);
  if (decodeField(data).length < 16) throw new VaultError('INVALID_FILE', 'The vault file is truncated.');

  return {
    format: FORMAT,
    version: VERSION,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: kdf.iterations, salt: kdf.salt },
    cipher: { name: 'AES-GCM', iv: cipher.iv },
    data,
  };
}

/**
 * Encrypt vault data with an unlocked session. Every call uses a fresh random IV.
 * @param {{ key: CryptoKey, kdf: object }} session
 */
export async function seal(session, data) {
  const iv = randomBytes(IV_BYTES);
  const header = { format: FORMAT, version: VERSION, kdf: { ...session.kdf }, cipher: { name: 'AES-GCM', iv: bytesToBase64(iv) } };
  const plaintext = encoder.encode(JSON.stringify(data));
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: additionalData(header), tagLength: 128 },
    session.key,
    plaintext,
  );
  return { ...header, data: bytesToBase64(new Uint8Array(ciphertext)) };
}

/** Create a new key from a password (fresh salt) and encrypt the given data with it. */
export async function createVault(password, data, { iterations = DEFAULT_ITERATIONS } = {}) {
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new RangeError(`iterations must be between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}`);
  }
  const salt = randomBytes(SALT_BYTES);
  const kdf = { name: 'PBKDF2', hash: 'SHA-256', iterations, salt: bytesToBase64(salt) };
  const key = await deriveKey(password, salt, iterations);
  const session = { key, kdf };
  return { session, envelope: await seal(session, data) };
}

/** True when an envelope was encrypted with the same salt and work factor as this session's key. */
export function sameKdf(session, envelope) {
  const a = session?.kdf;
  const b = envelope?.kdf;
  return Boolean(a && b && a.name === b.name && a.hash === b.hash && a.iterations === b.iterations && a.salt === b.salt);
}

/** Decrypt an envelope. Throws VaultError('BAD_PASSWORD') for a wrong password or tampered file. */
export async function unlockVault(envelope, password, { extractable = false } = {}) {
  const env = parseEnvelope(envelope);
  const key = await deriveKey(password, base64ToBytes(env.kdf.salt), env.kdf.iterations, { extractable });
  return { data: await decrypt(env, key), session: { key, kdf: env.kdf } };
}

/**
 * Decrypt an envelope with an already unlocked session (used by sync, where the master
 * password is no longer in memory). Throws VaultError('BAD_PASSWORD') when the envelope
 * was made with another key.
 */
export async function openWithSession(session, envelope) {
  const env = parseEnvelope(envelope);
  if (!sameKdf(session, env)) throw new VaultError('BAD_PASSWORD', 'This file was encrypted with a different key.');
  return decrypt(env, session.key);
}

async function decrypt(env, key) {
  let plaintext;
  try {
    plaintext = await subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBytes(env.cipher.iv), additionalData: additionalData(env), tagLength: 128 },
      key,
      base64ToBytes(env.data),
    );
  } catch {
    throw new VaultError('BAD_PASSWORD', 'The password is incorrect, or the file was modified.');
  }
  let data;
  try {
    data = JSON.parse(decoder.decode(plaintext));
  } catch {
    throw new VaultError('CORRUPT', 'The vault decrypted but its contents are unreadable.');
  }
  return data;
}
