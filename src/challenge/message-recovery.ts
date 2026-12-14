/**
 * Student Challenge: recover an eight-bit GGH plaintext from Nguyen's public
 * mod-2-sigma congruence. Production instances use the lab's existing keygen
 * and encryptor; the adapter never reimplements the construction.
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

export const CHALLENGE_DIMENSION = 8;
export const CHALLENGE_PUBLIC_LIMIT = 1;
export const CHALLENGE_QUERY_LIMIT = 0;
export const CHALLENGE_MODULUS = 2 * SIGMA;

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
      result_encoding:
        'return exactly eight signed one-byte coordinates in two-complement order; this game samples only 0 and 1',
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
        title: result.won ? 'Binary GGH message recovered' : 'Recovery rejected',
        detail: result.won
          ? 'The public congruence exposed every binary message coordinate, and re-encryption left only legal plus-or-minus-sigma error coordinates.'
          : !result.inAlphabet
            ? 'Return exactly eight bytes whose signed values are each 0 or 1.'
            : !result.publicVerification
              ? 'The candidate does not reproduce the ciphertext with the declared plus-or-minus-sigma error distribution.'
              : 'The candidate does not equal the fresh hidden binary message.',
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
