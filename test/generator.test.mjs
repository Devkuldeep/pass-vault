import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CHARSETS,
  generatePassword,
  generatorEntropy,
  estimateStrength,
  normalizeGeneratorOptions,
  randomInt,
  MIN_LENGTH,
  MAX_LENGTH,
} from '../js/generator.js';

const ALL = { lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: false };

test('randomInt stays in range and rejects bad bounds', () => {
  for (let i = 0; i < 2000; i++) {
    const value = randomInt(7);
    assert.ok(Number.isInteger(value) && value >= 0 && value < 7);
  }
  assert.equal(randomInt(1), 0);
  for (const bad of [0, -1, 1.5, 2 ** 32 + 1, NaN]) assert.throws(() => randomInt(bad), RangeError);
});

test('randomInt is roughly uniform', () => {
  const buckets = new Array(10).fill(0);
  const samples = 50_000;
  for (let i = 0; i < samples; i++) buckets[randomInt(10)]++;
  for (const count of buckets) {
    // Expected 5000 each; 4 standard deviations is about ±270.
    assert.ok(Math.abs(count - samples / 10) < 400, `bucket count ${count} is far from uniform`);
  }
});

test('generates the requested length', () => {
  for (const length of [MIN_LENGTH, 12, 20, 64, MAX_LENGTH]) {
    assert.equal(generatePassword({ ...ALL, length }).length, length);
  }
});

test('length is clamped to the supported range', () => {
  assert.equal(generatePassword({ ...ALL, length: 1 }).length, MIN_LENGTH);
  assert.equal(generatePassword({ ...ALL, length: 100_000 }).length, MAX_LENGTH);
  assert.equal(normalizeGeneratorOptions({ length: 'abc' }).length, 20);
});

test('always includes every selected character type', () => {
  for (let i = 0; i < 300; i++) {
    const password = generatePassword({ ...ALL, length: MIN_LENGTH });
    assert.match(password, /[a-z]/);
    assert.match(password, /[A-Z]/);
    assert.match(password, /[0-9]/);
    assert.ok([...password].some((c) => CHARSETS.symbols.includes(c)), `no symbol in ${password}`);
  }
});

test('only uses selected character types', () => {
  for (let i = 0; i < 100; i++) {
    assert.match(generatePassword({ lower: false, upper: false, digits: true, symbols: false, length: 16 }), /^[0-9]{16}$/);
    assert.match(generatePassword({ lower: true, upper: false, digits: false, symbols: false, length: 16 }), /^[a-z]{16}$/);
  }
});

test('avoids look alike characters when asked', () => {
  for (let i = 0; i < 300; i++) {
    assert.doesNotMatch(generatePassword({ ...ALL, avoidAmbiguous: true, length: 64 }), /[Il1O0o]/);
  }
});

test('throws when no character type is selected', () => {
  assert.throws(() => generatePassword({ lower: false, upper: false, digits: false, symbols: false }), RangeError);
});

test('consecutive passwords differ', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) seen.add(generatePassword(ALL));
  assert.equal(seen.size, 200);
});

test('entropy estimate grows with length and pool', () => {
  const digits16 = generatorEntropy({ lower: false, upper: false, digits: true, symbols: false, avoidAmbiguous: false, length: 16 });
  assert.ok(Math.abs(digits16 - 16 * Math.log2(10)) < 1e-9);
  assert.ok(generatorEntropy({ ...ALL, length: 20 }) > generatorEntropy({ ...ALL, length: 12 }));
  assert.ok(generatorEntropy({ ...ALL, length: 20 }) > digits16);
  assert.equal(generatorEntropy({ lower: false, upper: false, digits: false, symbols: false }), 0);
});

test('strength: obvious passwords score as weak', () => {
  for (const weak of ['', 'a', 'password', 'Password123!', 'P@ssw0rd2024', 'qwerty12345', 'aaaaaaaaaaaaaaaa', 'abcdefghijkl', '1234567890', 'abcabcabcabc', 'letmein!!']) {
    assert.ok(estimateStrength(weak).score < 2, `"${weak}" scored ${estimateStrength(weak).score}`);
  }
});

test('strength: long random passwords score as strong', () => {
  for (let i = 0; i < 50; i++) {
    assert.ok(estimateStrength(generatePassword({ ...ALL, length: 20 })).score >= 3);
  }
  assert.ok(estimateStrength('vJ7#mQ2x!Lp9@Zr4wT').score >= 3);
  assert.ok(estimateStrength('orbit maple velvet canyon').score >= 3);
});

test('strength: result shape and ordering', () => {
  const short = estimateStrength('xk3');
  const long = estimateStrength('xk3Vd9fQw2Lm7Zp');
  assert.ok(long.bits > short.bits);
  assert.ok(long.score >= short.score);
  for (const result of [short, long]) {
    assert.ok([0, 1, 2, 3, 4].includes(result.score));
    assert.equal(typeof result.label, 'string');
    assert.equal(typeof result.hint, 'string');
  }
  assert.match(short.hint, /12 characters/);
});
