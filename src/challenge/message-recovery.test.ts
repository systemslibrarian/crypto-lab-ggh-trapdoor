import fixture from '../../python/fixtures/recovery.json';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { congruenceRhs, solveMod6 } from '../attack/mod6';
import { invertibleModP, SIGMA } from '../lattice/keygen';
import { makeRng, vecMat } from '../lattice/matrix';
import { reEncryptionCheck } from '../lattice/roundoff';
import type { Mat } from '../lattice/types';
import {
  CHALLENGE_DIMENSION,
  CHALLENGE_MODULUS,
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_LIMIT,
  buildRecoveryInstance,
  createGghMessageRecoveryChallenge,
  decodeSignedCoordinates,
  encodeSignedCoordinates,
  evaluateRecovery,
} from './message-recovery';

const basis = fixture.public_basis.map((row) => Float64Array.from(row));
const ciphertext = Float64Array.from(fixture.ciphertext);

describe('GGH mod-six message-recovery Challenge contract', () => {
  it('pins the dimension, modulus, call limits and binary result schema', () => {
    expect(CHALLENGE_DIMENSION).toBe(8);
    expect(SIGMA).toBe(3);
    expect(CHALLENGE_MODULUS).toBe(6);
    expect(CHALLENGE_QUERY_LIMIT).toBe(0);
    expect(CHALLENGE_PUBLIC_LIMIT).toBe(1);
    expect(decodeSignedCoordinates(Uint8Array.of(0, 1, 0x7f, 0x80, 0xff)))
      .toEqual([0, 1, 127, -128, -1]);
    expect(Buffer.from(encodeSignedCoordinates(fixture.hidden)).toString('hex'))
      .toBe(fixture.encoded_hex);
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
  });

  it('accepts the public congruence recovery and rejects a fixed control', async () => {
    const game = createGghMessageRecoveryChallenge(makeRng(0x6a09e667));
    const info = await game.oracles.info(undefined) as unknown as {
      public_basis: number[][];
      ciphertext: number[];
      sigma: number;
    };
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
    const solved = solveMod6(
      info.public_basis.map((row) => Float64Array.from(row)),
      congruenceRhs(Float64Array.from(info.ciphertext), info.sigma),
    );
    expect(solved.ok).toBe(true);
    if (!solved.ok) throw new Error(solved.singular.reason);
    await expect(game.finish(game.parseResult(encodeSignedCoordinates(Array.from(solved.m0)))))
      .resolves.toMatchObject({
        won: true,
        record: {
          coordinates_in_alphabet: true,
          public_re_encryption_check: true,
          exact_hidden_message: true,
          modulus: 6,
        },
      });

    const control = createGghMessageRecoveryChallenge(makeRng(0x510e527f));
    await expect(control.finish(control.parseResult(Uint8Array.from({ length: 8 }, () => 0xff))))
      .resolves.toMatchObject({ won: false, record: { coordinates_in_alphabet: false } });
  });

  it('checks every acceptance condition fail closed', () => {
    const instance = {
      hidden: fixture.hidden,
      publicBasis: basis,
      ciphertext,
    };
    expect(evaluateRecovery(fixture.hidden, instance)).toEqual({
      inAlphabet: true,
      exact: true,
      publicVerification: true,
      won: true,
    });
    expect(evaluateRecovery([2, ...fixture.hidden.slice(1)], instance)).toMatchObject({
      inAlphabet: false,
      exact: false,
      publicVerification: false,
      won: false,
    });
    expect(evaluateRecovery([0, ...fixture.hidden.slice(1)], instance)).toMatchObject({
      inAlphabet: true,
      exact: false,
      publicVerification: false,
      won: false,
    });

    const identity: Mat = Array.from({ length: 8 }, (_, row) =>
      Float64Array.from({ length: 8 }, (_unused, column) => row === column ? 1 : 0));
    const alternate = [0, 0, 0, 0, 0, 0, 0, 0];
    const alternateCiphertext = Float64Array.from(alternate, (value) => value + SIGMA);
    expect(evaluateRecovery(alternate, {
      hidden: [1, 0, 0, 0, 0, 0, 0, 0],
      publicBasis: identity,
      ciphertext: alternateCiphertext,
    })).toEqual({
      inAlphabet: true,
      exact: false,
      publicVerification: true,
      won: false,
    });

    const invalidCiphertext = Float64Array.from(alternate, (value) => value + SIGMA + 1);
    expect(evaluateRecovery(alternate, {
      hidden: alternate,
      publicBasis: identity,
      ciphertext: invalidCiphertext,
    })).toEqual({
      inAlphabet: true,
      exact: true,
      publicVerification: false,
      won: false,
    });
  });

  it('uses the existing key generator, encryptor and public verifier without exposing the trapdoor', () => {
    const source = readFileSync(new URL('./message-recovery.ts', import.meta.url), 'utf8');
    expect(source).toContain('const key = gghKeygen(CHALLENGE_DIMENSION, { rng });');
    expect(source).toContain('const encrypted = encrypt(message, key.B, rng, SIGMA);');
    expect(source).toContain('const ciphertext = Float64Array.from(encrypted.c);');
    expect(source).toContain('const publicVerification = reEncryptionCheck(');
    expect(source).not.toMatch(/private_basis|key\.R/i);
  });

  it('enforces the public-call budget and strict argument and return schemas', async () => {
    const repeated = createGghMessageRecoveryChallenge(makeRng(123));
    await repeated.oracles.info(undefined);
    await expect(repeated.oracles.info(null)).rejects.toThrow(/at most 1/);

    const argument = createGghMessageRecoveryChallenge(makeRng(456));
    await expect(argument.oracles.info([0])).rejects.toThrow(/no argument/);
    await expect(argument.oracles.info(undefined)).rejects.toThrow(/ended/);

    const game = createGghMessageRecoveryChallenge(makeRng(789));
    expect(() => game.parseResult(Uint8Array.of(0, 1))).toThrow(/exactly 8 bytes/);
    expect(() => game.parseResult({ values: Array(8).fill(0) })).toThrow(/must be a byte array/);
  });

  it('samples fresh eligible construction state for each game', () => {
    const first = buildRecoveryInstance(makeRng(111));
    const second = buildRecoveryInstance(makeRng(222));
    expect(first.hidden).toHaveLength(CHALLENGE_DIMENSION);
    expect(first.hidden.every((coordinate) => coordinate === 0 || coordinate === 1)).toBe(true);
    expect(first.publicBasis).not.toEqual(second.publicBasis);
    expect(first.ciphertext).not.toEqual(second.ciphertext);
    expect(reEncryptionCheck(
      first.ciphertext,
      Float64Array.from(first.hidden),
      first.publicBasis,
      SIGMA,
    ).ok).toBe(true);
  });
});
