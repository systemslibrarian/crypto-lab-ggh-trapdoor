import fixture from '../../python/fixtures/recovery.json';
import fixture60 from '../../python/fixtures/recovery-60.json';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { congruenceRhs, solveMod6 } from '../attack/mod6';
import { gghKeygen, invertibleModP, SIGMA } from '../lattice/keygen';
import { inverse, makeRng, vecMat } from '../lattice/matrix';
import { encryptNonCongruent, latticePointToMessage, reEncryptionCheck, roundOff } from '../lattice/roundoff';
import type { Mat } from '../lattice/types';
import {
  CHALLENGE_DIMENSION,
  CHALLENGE_MODULUS,
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_LIMIT,
  CHALLENGE_RESULT_ENCODING,
  buildRecoveryInstance,
  createGghMessageRecoveryChallenge,
  decodeSignedCoordinates,
  encodeSignedCoordinates,
  evaluateRecovery,
  explainRecovery,
  type RecoveryInfo,
} from './message-recovery';

const basis = fixture.public_basis.map((row) => Float64Array.from(row));
const ciphertext = Float64Array.from(fixture.ciphertext);
const instance60 = {
  hidden: fixture60.hidden,
  publicBasis: fixture60.public_basis.map((row) => Float64Array.from(row)),
  ciphertext: Float64Array.from(fixture60.ciphertext),
};
const identity60: Mat = Array.from({ length: 60 }, (_, row) =>
  Float64Array.from({ length: 60 }, (_unused, column) => row === column ? 1 : 0));

/** The worked attack in TypeScript: the lab's own mod-6 solver on the public values. */
function congruenceAnswer(info: RecoveryInfo, residue = info.sigma): number[] {
  const solved = solveMod6(
    info.public_basis.map((row) => Float64Array.from(row)),
    congruenceRhs(Float64Array.from(info.ciphertext), residue),
  );
  if (!solved.ok) throw new Error(solved.singular.reason);
  return Array.from(solved.m0);
}

afterEach(() => { vi.restoreAllMocks(); });

// Each game builds a 60-dimensional key; a busy machine needs more than Vitest's 5 s default.
describe('GGH mod-six message-recovery Challenge contract', { timeout: 60_000 }, () => {
  it('pins the dimension, modulus, call limits and binary result schema', () => {
    expect(CHALLENGE_DIMENSION).toBe(60);
    expect(SIGMA).toBe(3);
    expect(CHALLENGE_MODULUS).toBe(6);
    expect(CHALLENGE_QUERY_LIMIT).toBe(0);
    expect(CHALLENGE_PUBLIC_LIMIT).toBe(1);
    expect(CHALLENGE_RESULT_ENCODING)
      .toBe('return exactly 60 bytes, one per message coordinate in order; each byte is 0 or 1');
    expect(decodeSignedCoordinates(Uint8Array.of(0, 1, 0x7f, 0x80, 0xff)))
      .toEqual([0, 1, 127, -128, -1]);
    expect(Buffer.from(encodeSignedCoordinates(fixture.hidden)).toString('hex'))
      .toBe(fixture.encoded_hex);
    expect(Buffer.from(encodeSignedCoordinates(fixture60.hidden)).toString('hex'))
      .toBe(fixture60.encoded_hex);
  });

  it('independently reproduces the shared fixture with the real GGH arithmetic', () => {
    expect(invertibleModP(basis, 2)).toBe(true);
    expect(invertibleModP(basis, 3)).toBe(true);
    const latticePoint = vecMat(Float64Array.from(fixture.hidden), basis);
    expect(Array.from(latticePoint, (value, index) => value + fixture.error[index]!))
      .toEqual(fixture.ciphertext);
    expect(reEncryptionCheck(ciphertext, Float64Array.from(fixture.hidden), basis, fixture.sigma))
      .toMatchObject({ ok: true, residual: Float64Array.from(fixture.error) });

    const solved = solveMod6(basis, congruenceRhs(ciphertext, fixture.sigma));
    expect(solved.ok).toBe(true);
    if (!solved.ok) throw new Error(solved.singular.reason);
    expect(Array.from(solved.m0)).toEqual(fixture.hidden);

    // The same at the game's real size, on an instance made by an independent script.
    expect(fixture60.n).toBe(CHALLENGE_DIMENSION);
    expect(invertibleModP(instance60.publicBasis, 2)).toBe(true);
    expect(invertibleModP(instance60.publicBasis, 3)).toBe(true);
    const point60 = vecMat(Float64Array.from(fixture60.hidden), instance60.publicBasis);
    expect(Array.from(point60, (value, index) => value + fixture60.error[index]!)).toEqual(fixture60.ciphertext);
    const solved60 = solveMod6(instance60.publicBasis, congruenceRhs(instance60.ciphertext, fixture60.sigma));
    if (!solved60.ok) throw new Error(solved60.singular.reason);
    expect(Array.from(solved60.m0)).toEqual(fixture60.hidden);
    expect(evaluateRecovery(Array.from(solved60.m0), instance60).won).toBe(true);
  });

  it('accepts the public congruence recovery and rejects a fixed control', async () => {
    const game = createGghMessageRecoveryChallenge(makeRng(0x6a09e667));
    const info = await game.oracles.info(undefined) as unknown as RecoveryInfo;
    expect(Object.keys(info).sort()).toEqual([
      'ciphertext',
      'constant_residue',
      'message_alphabet',
      'modulus',
      'n',
      'public_basis',
      'result_encoding',
      'sigma',
    ]);
    await expect(game.finish(game.parseResult(encodeSignedCoordinates(congruenceAnswer(info)))))
      .resolves.toMatchObject({
        won: true,
        title: 'Message recovered',
        record: {
          coordinates_in_alphabet: true,
          public_re_encryption_check: true,
          exact_hidden_message: true,
          modulus: 6,
        },
      });

    const control = createGghMessageRecoveryChallenge(makeRng(0x510e527f));
    await expect(control.finish(control.parseResult(Uint8Array.from({ length: 60 }, () => 0xff))))
      .resolves.toMatchObject({
        won: false,
        title: 'Message not recovered',
        record: { coordinates_in_alphabet: false, public_re_encryption_check: false, exact_hidden_message: false },
      });
  });

  it('a program without the key idea loses: no constant residue, constant answers, public round-off', async () => {
    // The worked attack with its idea removed: solve m*B = c (mod 6) without adding the residue 3.
    for (const seed of [11, 12, 13, 14, 15]) {
      const game = createGghMessageRecoveryChallenge(makeRng(seed));
      const info = await game.oracles.info(undefined) as unknown as RecoveryInfo;
      const outcome = await game.finish(game.parseResult(encodeSignedCoordinates(congruenceAnswer(info, 0))));
      expect(outcome.won).toBe(false);
    }
    // Constant answers.
    for (const value of [0, 1]) {
      expect(evaluateRecovery(Array(60).fill(value), instance60).won).toBe(false);
    }
    // Babai round-off with the public basis, the decryption the trapdoor exists to prevent.
    let wins = 0;
    for (let seed = 0; seed < 8; seed++) {
      const instance = buildRecoveryInstance(makeRng(9000 + seed));
      const inverseBasis = inverse(instance.publicBasis);
      const guess = latticePointToMessage(roundOff(instance.ciphertext, instance.publicBasis, inverseBasis), inverseBasis);
      if (evaluateRecovery(Array.from(guess), instance).won) wins++;
    }
    expect(wins).toBe(0);
  });

  it('the same congruence attack fails when the error is uniform in -3..3 (the lab\'s fix)', () => {
    let solvedAndWon = 0;
    for (let seed = 0; seed < 5; seed++) {
      const rng = makeRng(7100 + seed);
      const key = gghKeygen(CHALLENGE_DIMENSION, { rng });
      const message = Float64Array.from({ length: CHALLENGE_DIMENSION }, () => rng() < 0.5 ? 0 : 1);
      const encrypted = encryptNonCongruent(message, key.B, rng, SIGMA);
      const instance = { hidden: Array.from(message), publicBasis: key.B, ciphertext: encrypted.c };
      const solved = solveMod6(key.B, congruenceRhs(encrypted.c, SIGMA));
      if (solved.ok && evaluateRecovery(Array.from(solved.m0), instance).won) solvedAndWon++;
    }
    expect(solvedAndWon).toBe(0);
  });

  it('checks every acceptance condition fail closed', () => {
    expect(evaluateRecovery(fixture60.hidden, instance60)).toEqual({
      inAlphabet: true,
      exact: true,
      publicVerification: true,
      won: true,
    });
    expect(evaluateRecovery([2, ...fixture60.hidden.slice(1)], instance60)).toEqual({
      inAlphabet: false,
      exact: false,
      publicVerification: false,
      won: false,
    });
    expect(evaluateRecovery(fixture60.hidden.slice(1), instance60)).toMatchObject({
      inAlphabet: false,
      won: false,
    });
    const flipped = [1 - fixture60.hidden[0]!, ...fixture60.hidden.slice(1)];
    expect(evaluateRecovery(flipped, instance60)).toEqual({
      inAlphabet: true,
      exact: false,
      publicVerification: false,
      won: false,
    });

    // A different binary vector that passes the public check: only possible on a
    // basis made for the test, never on a real key.
    const alternate = Array(60).fill(0);
    expect(evaluateRecovery(alternate, {
      hidden: [1, ...Array(59).fill(0)],
      publicBasis: identity60,
      ciphertext: Float64Array.from(alternate, (value) => value + SIGMA),
    })).toEqual({
      inAlphabet: true,
      exact: false,
      publicVerification: true,
      won: false,
    });

    // The hidden message with a ciphertext whose error is not +-3: exact but not verified.
    expect(evaluateRecovery(alternate, {
      hidden: alternate,
      publicBasis: identity60,
      ciphertext: Float64Array.from(alternate, (value) => value + SIGMA + 1),
    })).toEqual({
      inAlphabet: true,
      exact: true,
      publicVerification: false,
      won: false,
    });
  });

  it('explains the first failed condition in plain words', async () => {
    expect(explainRecovery({ inAlphabet: true, exact: true, publicVerification: true, won: true }))
      .toBe('Your answer is the encrypted message: the ciphertext minus your answer times the public basis is +3 or -3 in every coordinate.');
    expect(explainRecovery({ inAlphabet: false, exact: false, publicVerification: false, won: false }))
      .toBe('Every byte of your answer must be 0 or 1, because every message coordinate in this game is 0 or 1.');
    expect(explainRecovery({ inAlphabet: true, exact: false, publicVerification: false, won: false }))
      .toBe('Your answer fails the public re-encryption check: the ciphertext minus your answer times the public basis is not +3 or -3 in every coordinate.');
    expect(explainRecovery({ inAlphabet: true, exact: false, publicVerification: true, won: false }))
      .toBe('Your answer passes the public re-encryption check, but it is not the message that was encrypted.');

    const game = createGghMessageRecoveryChallenge(makeRng(31));
    await game.oracles.info(undefined);
    await expect(game.finish(game.parseResult(new Uint8Array(60))))
      .resolves.toMatchObject({ won: false, detail: expect.stringContaining('public re-encryption check') });
  });

  it('uses the existing key generator, encryptor and public verifier without exposing the trapdoor', async () => {
    const source = readFileSync(new URL('./message-recovery.ts', import.meta.url), 'utf8');
    expect(source).toContain('const key = gghKeygen(CHALLENGE_DIMENSION, { rng });');
    expect(source).toContain('const encrypted = encrypt(message, key.B, rng, SIGMA);');
    expect(source).toContain('const ciphertext = Float64Array.from(encrypted.c);');
    expect(source).toContain('const publicVerification = reEncryptionCheck(');
    expect(source).not.toMatch(/private_basis|key\.R/i);

    // info() returns exactly the public values of the game, and nothing derived from the secrets.
    const instance = buildRecoveryInstance(makeRng(4242));
    expect(instance.info.public_basis).toEqual(instance.publicBasis.map((row) => Array.from(row)));
    expect(instance.info.ciphertext).toEqual(Array.from(instance.ciphertext));
    expect(instance.info).toMatchObject({
      n: 60,
      sigma: 3,
      modulus: 6,
      constant_residue: Array(60).fill(3),
      message_alphabet: [0, 1],
      result_encoding: CHALLENGE_RESULT_ENCODING,
    });
    expect(JSON.stringify(instance.info)).not.toContain(JSON.stringify(instance.hidden));
  });

  it('enforces the public-call budget and strict argument and return schemas', async () => {
    const repeated = createGghMessageRecoveryChallenge(makeRng(123));
    await repeated.oracles.info(undefined);
    await expect(repeated.oracles.info(null)).rejects.toThrow(/at most 1/);
    await expect(repeated.finish([])).rejects.toThrow(/ended/);

    const argument = createGghMessageRecoveryChallenge(makeRng(456));
    await expect(argument.oracles.info([0])).rejects.toThrow('Call oracle.info() with no argument.');
    await expect(argument.oracles.info(undefined)).rejects.toThrow(/ended/);

    // oracle.info() arrives as [], oracle.info(None) as null: both are "no argument".
    for (const empty of [[], null, undefined]) {
      const fine = createGghMessageRecoveryChallenge(makeRng(457));
      await expect(fine.oracles.info(empty)).resolves.toMatchObject({ n: 60 });
    }

    const game = createGghMessageRecoveryChallenge(makeRng(789));
    expect(() => game.parseResult(Uint8Array.of(0, 1)))
      .toThrow('Wrong length: recover(oracle) result must be exactly 60 bytes, but you sent 2.');
    expect(() => game.parseResult(new Uint8Array(61))).toThrow(/exactly 60 bytes, but you sent 61/);
    expect(() => game.parseResult({ values: Array(60).fill(0) })).toThrow(/must be a byte array/);
    expect(() => game.parseResult('0'.repeat(60))).toThrow(/must be a byte array/);
    expect(() => game.parseResult([true, ...Array(59).fill(0)])).toThrow('recover(oracle) result: byte 0 is not a whole number from 0 to 255.');
    // A list of whole numbers is a byte array on the page, as bytes([...]) is.
    expect(game.parseResult(Array(60).fill(1))).toEqual(Array(60).fill(1));
    expect(game.parseResult(Array(60).fill(0xff))).toEqual(Array(60).fill(-1));
  });

  it('samples fresh eligible construction state for each game', async () => {
    const first = buildRecoveryInstance(makeRng(111));
    const second = buildRecoveryInstance(makeRng(222));
    expect(first.hidden).toHaveLength(CHALLENGE_DIMENSION);
    expect(first.hidden.every((coordinate) => coordinate === 0 || coordinate === 1)).toBe(true);
    expect(new Set(first.hidden)).toEqual(new Set([0, 1]));
    expect(first.hidden).not.toEqual(second.hidden);
    expect(first.publicBasis).not.toEqual(second.publicBasis);
    expect(first.ciphertext).not.toEqual(second.ciphertext);
    expect(reEncryptionCheck(
      first.ciphertext,
      Float64Array.from(first.hidden),
      first.publicBasis,
      SIGMA,
    ).ok).toBe(true);

    // The page's games draw every secret from crypto.getRandomValues.
    const spy = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const one = createGghMessageRecoveryChallenge();
    const two = createGghMessageRecoveryChallenge();
    expect(spy).toHaveBeenCalled();
    const infoOne = await one.oracles.info(undefined) as unknown as RecoveryInfo;
    const infoTwo = await two.oracles.info(undefined) as unknown as RecoveryInfo;
    expect(infoOne.public_basis).not.toEqual(infoTwo.public_basis);
    expect(infoOne.ciphertext).not.toEqual(infoTwo.ciphertext);
  });
});
