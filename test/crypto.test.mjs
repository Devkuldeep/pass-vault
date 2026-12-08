import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createVault,
  unlockVault,
  openWithSession,
  sameKdf,
  seal,
  parseEnvelope,
  bytesToBase64,
  base64ToBytes,
  randomBytes,
  VaultError,
  DEFAULT_ITERATIONS,
  MIN_ITERATIONS,
} from '../js/crypto.js';

// Tests use the minimum work factor so the suite stays fast.
const FAST = { iterations: MIN_ITERATIONS };
const PASSWORD = 'correct horse battery staple';
const DATA = { entries: [{ id: 'a1b2c3d4', title: 'Example', password: 'pä$$wörd ✓' }], settings: {} };

const rejectsWith = (promise, code) =>
  assert.rejects(promise, (err) => err instanceof VaultError && err.code === code);

test('default work factor follows current guidance', () => {
  assert.ok(DEFAULT_ITERATIONS >= 600_000);
});

test('round trips data through encrypt and decrypt', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const { data } = await unlockVault(envelope, PASSWORD);
  assert.deepEqual(data, DATA);
});

test('the envelope survives JSON serialisation (backup files)', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const { data } = await unlockVault(JSON.parse(JSON.stringify(envelope)), PASSWORD);
  assert.deepEqual(data, DATA);
});

test('the envelope never contains plaintext', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const serialised = JSON.stringify(envelope);
  assert.ok(!serialised.includes('Example'));
  assert.ok(!serialised.includes('pä$$wörd'));
  assert.ok(!serialised.includes(PASSWORD));
});

test('a wrong password is rejected', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  await rejectsWith(unlockVault(envelope, 'correct horse battery stapl'), 'BAD_PASSWORD');
  await rejectsWith(unlockVault(envelope, ''), 'BAD_PASSWORD');
});

test('unicode passwords are normalised, so composed and decomposed forms match', async () => {
  const composed = 'café au lait 2024';
  const decomposed = 'café au lait 2024';
  const { envelope } = await createVault(composed, DATA, FAST);
  const { data } = await unlockVault(envelope, decomposed);
  assert.deepEqual(data, DATA);
});

test('tampered ciphertext is rejected', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const bytes = base64ToBytes(envelope.data);
  bytes[5] ^= 0x01;
  await rejectsWith(unlockVault({ ...envelope, data: bytesToBase64(bytes) }, PASSWORD), 'BAD_PASSWORD');
});

test('header fields are authenticated: changing them breaks decryption', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const otherSalt = bytesToBase64(randomBytes(16));
  await rejectsWith(unlockVault({ ...envelope, kdf: { ...envelope.kdf, salt: otherSalt } }, PASSWORD), 'BAD_PASSWORD');
  await rejectsWith(
    unlockVault({ ...envelope, kdf: { ...envelope.kdf, iterations: envelope.kdf.iterations + 1 } }, PASSWORD),
    'BAD_PASSWORD',
  );
  const otherIv = bytesToBase64(randomBytes(12));
  await rejectsWith(unlockVault({ ...envelope, cipher: { ...envelope.cipher, iv: otherIv } }, PASSWORD), 'BAD_PASSWORD');
});

test('every save uses a fresh IV and every vault a fresh salt', async () => {
  const first = await createVault(PASSWORD, DATA, FAST);
  const second = await createVault(PASSWORD, DATA, FAST);
  assert.notEqual(first.envelope.kdf.salt, second.envelope.kdf.salt);

  const resealed = await seal(first.session, DATA);
  assert.equal(resealed.kdf.salt, first.envelope.kdf.salt);
  assert.notEqual(resealed.cipher.iv, first.envelope.cipher.iv);
  assert.notEqual(resealed.data, first.envelope.data);
  assert.deepEqual((await unlockVault(resealed, PASSWORD)).data, DATA);
});

test('the session key cannot be exported', async () => {
  const { session } = await createVault(PASSWORD, DATA, FAST);
  assert.equal(session.key.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('raw', session.key));
});

test('a session from unlock can save again', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const { session } = await unlockVault(envelope, PASSWORD);
  const next = await seal(session, { ...DATA, extra: true });
  assert.equal((await unlockVault(next, PASSWORD)).data.extra, true);
});

test('changing the master password locks out the old one', async () => {
  const original = await createVault(PASSWORD, DATA, FAST);
  const { data } = await unlockVault(original.envelope, PASSWORD);
  const rekeyed = await createVault('a completely different phrase', data, FAST);
  await rejectsWith(unlockVault(rekeyed.envelope, PASSWORD), 'BAD_PASSWORD');
  assert.deepEqual((await unlockVault(rekeyed.envelope, 'a completely different phrase')).data, DATA);
});

test('parseEnvelope rejects files that are not vaults', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const bad = (value, code) => assert.throws(() => parseEnvelope(value), (err) => err instanceof VaultError && err.code === code);

  bad(null, 'INVALID_FILE');
  bad('string', 'INVALID_FILE');
  bad({}, 'INVALID_FILE');
  bad({ ...envelope, format: 'other' }, 'INVALID_FILE');
  bad({ ...envelope, version: 2 }, 'UNSUPPORTED');
  bad({ ...envelope, kdf: { ...envelope.kdf, name: 'scrypt' } }, 'UNSUPPORTED');
  bad({ ...envelope, cipher: { ...envelope.cipher, name: 'AES-CBC' } }, 'UNSUPPORTED');
  bad({ ...envelope, kdf: { ...envelope.kdf, salt: 'not base64!!' } }, 'INVALID_FILE');
  bad({ ...envelope, kdf: { ...envelope.kdf, salt: bytesToBase64(randomBytes(4)) } }, 'INVALID_FILE');
  bad({ ...envelope, cipher: { ...envelope.cipher, iv: bytesToBase64(randomBytes(8)) } }, 'INVALID_FILE');
  bad({ ...envelope, data: bytesToBase64(randomBytes(4)) }, 'INVALID_FILE');
  bad({ ...envelope, data: 42 }, 'INVALID_FILE');
});

test('parseEnvelope refuses absurd iteration counts instead of freezing', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  for (const iterations of [0, 1, 999, 2 ** 31, 1.5, '600000', Infinity]) {
    assert.throws(() => parseEnvelope({ ...envelope, kdf: { ...envelope.kdf, iterations } }), VaultError);
  }
  await assert.rejects(createVault(PASSWORD, DATA, { iterations: 1000 }), RangeError);
});

test('parseEnvelope drops unknown fields', async () => {
  const { envelope } = await createVault(PASSWORD, DATA, FAST);
  const parsed = parseEnvelope({ ...envelope, exportedAt: '2026-01-01T00:00:00.000Z', evil: '<script>' });
  assert.deepEqual(Object.keys(parsed).sort(), ['cipher', 'data', 'format', 'kdf', 'version']);
});

test('base64 helpers round trip large buffers', () => {
  const bytes = randomBytes(65_536);
  const second = randomBytes(34_567);
  assert.deepEqual(base64ToBytes(bytesToBase64(bytes)), bytes);
  assert.deepEqual(base64ToBytes(bytesToBase64(second)), second);
  assert.equal(bytesToBase64(new Uint8Array(0)), '');
});

test('a session can open envelopes sealed with its own key, and no others', async () => {
  const fast = { iterations: MIN_ITERATIONS };
  const mine = await createVault('correct horse battery staple', { n: 1 }, fast);
  const later = await seal(mine.session, { n: 2 });
  assert.equal(sameKdf(mine.session, later), true);
  assert.deepEqual(await openWithSession(mine.session, later), { n: 2 });

  // Same password but a separately created vault: different salt, so a different key.
  const other = await createVault('correct horse battery staple', { n: 3 }, fast);
  assert.equal(sameKdf(mine.session, other.envelope), false);
  await assert.rejects(openWithSession(mine.session, other.envelope), (err) => err instanceof VaultError && err.code === 'BAD_PASSWORD');

  // Claiming our salt does not help: the key is still different.
  const forged = { ...other.envelope, kdf: { ...mine.session.kdf } };
  await assert.rejects(openWithSession(mine.session, forged), (err) => err.code === 'BAD_PASSWORD');
  assert.equal(sameKdf(null, later), false);
});

test('vault keys cannot be exported unless explicitly requested', async () => {
  const { session, envelope } = await createVault('correct horse battery staple', {}, { iterations: MIN_ITERATIONS });
  assert.equal(session.key.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('raw', session.key));
  assert.equal((await unlockVault(envelope, 'correct horse battery staple')).session.key.extractable, false);
  assert.equal((await unlockVault(envelope, 'correct horse battery staple', { extractable: true })).session.key.extractable, true);
});
