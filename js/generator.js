// Password generation and a strength heuristic. No DOM access.

export const CHARSETS = Object.freeze({
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!#$%&*+-=?@^_~.,:;/()[]{}<>',
});
const AMBIGUOUS = new Set('Il1O0o');
const SET_ORDER = ['lower', 'upper', 'digits', 'symbols'];

export const MIN_LENGTH = 8;
export const MAX_LENGTH = 128;
export const GENERATOR_DEFAULTS = Object.freeze({
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: true,
});

/** Uniform integer in [0, max) using rejection sampling, so there is no modulo bias. */
export function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError('max must be an integer in (0, 2^32]');
  const limit = Math.floor(2 ** 32 / max) * max;
  const buffer = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buffer);
    if (buffer[0] < limit) return buffer[0] % max;
  }
}

function shuffle(items) {
  for (let i = items.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}

export function normalizeGeneratorOptions(options = {}) {
  const merged = { ...GENERATOR_DEFAULTS, ...options };
  const length = Math.round(Number(merged.length));
  return {
    length: Number.isFinite(length) ? Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, length)) : GENERATOR_DEFAULTS.length,
    lower: Boolean(merged.lower),
    upper: Boolean(merged.upper),
    digits: Boolean(merged.digits),
    symbols: Boolean(merged.symbols),
    avoidAmbiguous: Boolean(merged.avoidAmbiguous),
  };
}

function activeSets(options) {
  return SET_ORDER.filter((name) => options[name]).map((name) =>
    options.avoidAmbiguous ? [...CHARSETS[name]].filter((c) => !AMBIGUOUS.has(c)).join('') : CHARSETS[name],
  );
}

/** Generate a password containing at least one character from every selected set. */
export function generatePassword(options) {
  const opts = normalizeGeneratorOptions(options);
  const sets = activeSets(opts);
  if (sets.length === 0) throw new RangeError('Choose at least one character type.');
  const pool = sets.join('');
  const chars = sets.map((set) => set[randomInt(set.length)]);
  while (chars.length < opts.length) chars.push(pool[randomInt(pool.length)]);
  return shuffle(chars).join('');
}

/** Approximate entropy in bits of a password produced by generatePassword with these options. */
export function generatorEntropy(options) {
  const opts = normalizeGeneratorOptions(options);
  const poolSize = activeSets(opts).join('').length;
  return poolSize > 1 ? opts.length * Math.log2(poolSize) : 0;
}

// Fragments that show up in breached password lists. Matched after undoing common
// letter substitutions, so "P@ssw0rd" still counts as "password".
const COMMON_FRAGMENTS = [
  'password', 'passwort', 'qwerty', 'asdfgh', 'zxcvbn', 'letmein', 'welcome', 'iloveyou', 'admin', 'login',
  'master', 'monkey', 'dragon', 'football', 'baseball', 'soccer', 'hockey', 'sunshine', 'princess', 'shadow',
  'superman', 'batman', 'trustno', 'starwars', 'freedom', 'whatever', 'qazwsx', 'secret', 'changeme', 'default',
  'computer', 'internet', 'summer', 'winter', 'spring', 'autumn', 'hello', 'charlie', 'michael', 'jennifer',
  'jordan', 'hunter', 'ranger', 'buster', 'pepper', 'cookie', 'cheese', 'flower', 'lovely', 'angel', 'abc123',
  '123456', '654321', '111111', '000000', '121212', 'azerty', 'matrix', 'access', 'mustang', 'killer',
];
const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's', '!': 'i', '+': 't' };
const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

function poolSize(password) {
  let size = 0;
  if (/[a-z]/.test(password)) size += 26;
  if (/[A-Z]/.test(password)) size += 26;
  if (/[0-9]/.test(password)) size += 10;
  if (/[\x20-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/.test(password)) size += 33;
  if (/[^\x00-\x7F]/.test(password)) size += 100;
  return size;
}

/**
 * Heuristic strength estimate. Not a substitute for a breach check, but it catches
 * short passwords, repeats, sequences, and dictionary favourites.
 * @returns {{ score: 0|1|2|3|4, bits: number, label: string, hint: string }}
 */
export function estimateStrength(password) {
  if (!password) return { score: 0, bits: 0, label: LABELS[0], hint: '' };
  const chars = [...password];
  const bitsPerChar = Math.log2(Math.max(poolSize(password), 2));

  // Repeats and runs like "aaa" or "abc" or "321" add very little.
  let effective = 0;
  let patterned = 0;
  for (let i = 0; i < chars.length; i++) {
    const code = chars[i].codePointAt(0);
    const prev = i > 0 ? chars[i - 1].codePointAt(0) : null;
    if (prev !== null && Math.abs(code - prev) <= 1) {
      effective += 0.25;
      patterned++;
    } else {
      effective += 1;
    }
  }
  const repeatedUnit = /^(.+?)\1+$/su.exec(password);
  if (repeatedUnit) effective = Math.min(effective, [...repeatedUnit[1]].length + 1);

  let bits = effective * bitsPerChar;
  let hint = '';

  const decoded = password.toLowerCase().replace(/[013457@$!+]/g, (c) => LEET[c] ?? c);
  const fragment = COMMON_FRAGMENTS.filter((word) => decoded.includes(word)).sort((a, b) => b.length - a.length)[0];
  if (fragment) {
    // Treat the common fragment as a single guess out of a small list.
    bits = Math.min(bits, Math.max(0, effective - fragment.length) * bitsPerChar + 10);
    hint = 'Avoid common words and patterns.';
  }

  const score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  if (!hint && score < 3) {
    if (chars.length < 12) hint = 'Use at least 12 characters.';
    else if (patterned > chars.length / 3) hint = 'Avoid repeated characters and sequences.';
    else hint = 'Add more words or characters.';
  }
  return { score, bits: Math.round(bits), label: LABELS[score], hint };
}
