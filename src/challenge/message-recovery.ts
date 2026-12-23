/**
 * Student Challenge: recover a 60-bit GGH plaintext from Nguyen's public
 * mod-2-sigma congruence. Production instances use the lab's existing keygen
 * and encryptor; the adapter never reimplements the construction.
 *
 * Why 60 and not 8: with binary messages a program can simply try every
 * message and keep the one that passes the public re-encryption check. At
 * n = 8 that is 256 tries and wins every game without the congruence, and
 * plain Babai round-off with the public basis already wins about one game in
 * eight. At n = 60 a full search is 2^60 tries and a meet-in-the-middle search
 * needs about 2^30 stored sums on each side, far beyond the 4-second limit even
 * at JavaScript speed (`import js`), and round-off with the public basis won
 * 0 of 200 measured games. 60 is the largest dimension the lab's own slider
 * offers, and the info() payload stays inside the shared runner's wire limits.
 * Ordinary lattice reduction still decrypts at this size (the Baseline
 * exhibit); the card says so.
 */
import {
  createBudgetedGame,
  readBytes,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { gghKeygen, SIGMA } from '../lattice/keygen';
import { encrypt, reEncryptionCheck } from '../lattice/roundoff';
import type { Mat, Rng, Vec } from '../lattice/types';

export const CHALLENGE_DIMENSION = 60;
export const CHALLENGE_PUBLIC_LIMIT = 1;
export const CHALLENGE_QUERY_LIMIT = 0;
export const CHALLENGE_MODULUS = 2 * SIGMA;
export const CHALLENGE_RESULT_ENCODING =
  `return exactly ${CHALLENGE_DIMENSION} bytes, one per message coordinate in order; each byte is 0 or 1`;

export interface RecoveryInfo {
  readonly n: number;
  readonly public_basis: readonly (readonly number[])[];
  readonly ciphertext: readonly number[];
  readonly sigma: number;
  readonly modulus: number;
  readonly constant_residue: readonly number[];
  readonly message_alphabet: readonly [0, 1];
  readonly result_encoding: string;
}

export interface RecoveryInstance {
  readonly hidden: readonly number[];
  readonly publicBasis: Mat;
  readonly ciphertext: Vec;
  readonly info: RecoveryInfo;
}

let randomPool = new Uint32Array(0);
let randomOffset = 0;

function webRng(): number {
  if (randomOffset >= randomPool.length) {
    randomPool = crypto.getRandomValues(new Uint32Array(1024));
    randomOffset = 0;
  }
  return randomPool[randomOffset++]! / 0x1_0000_0000;
}

function noArgument(argument: unknown): boolean {
  return argument === null
    || argument === undefined
    || (Array.isArray(argument) && argument.length === 0);
}

export function decodeSignedCoordinates(bytes: Uint8Array): number[] {
  return Array.from(bytes, (byte) => byte < 0x80 ? byte : byte - 0x100);
}

export function encodeSignedCoordinates(values: readonly number[]): Uint8Array {
  return Uint8Array.from(values, (value) => value & 0xff);
}

export function exactVector(left: readonly number[], right: readonly number[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

export function buildRecoveryInstance(rng: Rng = webRng): RecoveryInstance {
  const key = gghKeygen(CHALLENGE_DIMENSION, { rng });
  const message = Float64Array.from(
    { length: CHALLENGE_DIMENSION },
    () => rng() < 0.5 ? 0 : 1,
  );
  const encrypted = encrypt(message, key.B, rng, SIGMA);
  const publicBasis = key.B.map((row) => Float64Array.from(row));
  const ciphertext = Float64Array.from(encrypted.c);
  return {
    hidden: Array.from(message),
    publicBasis,
    ciphertext,
    info: {
      n: CHALLENGE_DIMENSION,
      public_basis: publicBasis.map((row) => Array.from(row)),
      ciphertext: Array.from(ciphertext),
      sigma: SIGMA,
      modulus: CHALLENGE_MODULUS,
      constant_residue: Array(CHALLENGE_DIMENSION).fill(SIGMA),
      message_alphabet: [0, 1],
      result_encoding: CHALLENGE_RESULT_ENCODING,
    },
  };
}

export interface RecoveryEvaluation {
  readonly inAlphabet: boolean;
  readonly exact: boolean;
  readonly publicVerification: boolean;
  readonly won: boolean;
}

export function evaluateRecovery(
  answer: readonly number[],
  instance: Pick<RecoveryInstance, 'hidden' | 'publicBasis' | 'ciphertext'>,
): RecoveryEvaluation {
  const inAlphabet = answer.length === CHALLENGE_DIMENSION
    && answer.every((coordinate) => coordinate === 0 || coordinate === 1);
  const exact = exactVector(answer, instance.hidden);
  const publicVerification = reEncryptionCheck(
    instance.ciphertext,
    Float64Array.from(answer),
    instance.publicBasis,
    SIGMA,
  ).ok;
  return {
    inAlphabet,
    exact,
    publicVerification,
    won: inAlphabet && exact && publicVerification,
  };
}

/** The result line for one game: the first failed condition, in plain words. */
export function explainRecovery(result: RecoveryEvaluation): string {
  if (result.won) {
    return 'Your answer is the encrypted message: the ciphertext minus your answer times the public basis is +3 or -3 in every coordinate.';
  }
  if (!result.inAlphabet) {
    return 'Every byte of your answer must be 0 or 1, because every message coordinate in this game is 0 or 1.';
  }
  if (!result.publicVerification) {
    return 'Your answer fails the public re-encryption check: the ciphertext minus your answer times the public basis is not +3 or -3 in every coordinate.';
  }
  return 'Your answer passes the public re-encryption check, but it is not the message that was encrypted.';
}

export function createGghMessageRecoveryChallenge(rng: Rng = webRng): StudentGame<number[]> {
  const instance = buildRecoveryInstance(rng);
  return createBudgetedGame<number[]>({
    budget: CHALLENGE_QUERY_LIMIT,
    publicLimit: CHALLENGE_PUBLIC_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');
          return instance.info as unknown as WireValue;
        },
      },
    },
    parseResult(raw: unknown): number[] {
      return decodeSignedCoordinates(
        readBytes(raw, 'recover(oracle) result', { exact: CHALLENGE_DIMENSION }),
      );
    },
    judge(answer): KitJudgement {
      const result = evaluateRecovery(answer, instance);
      return {
        won: result.won,
        title: result.won ? 'Message recovered' : 'Message not recovered',
        detail: explainRecovery(result),
        record: {
          coordinates_in_alphabet: result.inAlphabet,
          public_re_encryption_check: result.publicVerification,
          exact_hidden_message: result.exact,
          modulus: CHALLENGE_MODULUS,
        },
      };
    },
  });
}
