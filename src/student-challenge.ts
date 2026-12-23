import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/mod6_recovery.py?raw';
import {
  CHALLENGE_DIMENSION,
  CHALLENGE_PUBLIC_LIMIT,
  createGghMessageRecoveryChallenge,
} from './challenge/message-recovery';

export const PYTHON_STARTER = starter;
export const PYTHON_MOD6_RECOVERY = solution;

const exercise: StudentExercise<number[]> = {
  id: 'ggh-mod6-message-recovery',
  label: 'Recover the binary GGH message',
  description:
    'Use the public basis, the ciphertext and the constant error residue to solve a linear equation for the message modulo 6.',
  inputHint:
    `Return exactly ${CHALLENGE_DIMENSION} bytes: byte i is message coordinate i, and every byte is 0 or 1, for example bytes([0, 1, 1, 0, …]).`,
  apiHint:
    `oracle.info() returns a dict: n (${CHALLENGE_DIMENSION}), public_basis (${CHALLENGE_DIMENSION} rows of ${CHALLENGE_DIMENSION} integers; row i is basis vector i), ciphertext (${CHALLENGE_DIMENSION} integers), sigma (3), modulus (6), constant_residue (${CHALLENGE_DIMENSION} times 3), message_alphabet ([0, 1]) and result_encoding. There is no other oracle and no private key.`,
  metric: {
    kind: 'recovery',
    explanation:
      `Success rate: the share of fresh games in which your ${CHALLENGE_DIMENSION} bytes equal the encrypted message and pass the public re-encryption check. A random guess wins with probability 2⁻⁶⁰: in practice, never.`,
  },
  card: {
    construction:
      `The lab’s own GGH key generator makes a fresh ${CHALLENGE_DIMENSION}-dimensional key for every game, and the lab’s own encryptor encrypts a fresh random message of 0s and 1s: c = m·B + e, where every error entry is +3 or −3 (σ = 3).`,
    game:
      `Find all ${CHALLENGE_DIMENSION} message coordinates from the public basis B and the ciphertext c. You never see the private basis, the error or the message. Trying all 2⁶⁰ possible messages would take far longer than the 4-second limit for one game.`,
    budget:
      `${CHALLENGE_PUBLIC_LIMIT} call to oracle.info(), with no argument. A second call, or a call with an argument, ends the game as an error, never as a win.`,
    predict:
      'What is every error entry modulo 6? How many of 10 games will your program win, and how many would a program that returns only zero bytes win?',
    // The card's reading note and link, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (the same paper is listed
    // there for the Challenge).
    notes: [
      'Read: Phong Nguyen, “Cryptanalysis of the Goldreich-Goldwasser-Halevi Cryptosystem from Crypto ’97,” Lecture Notes in Computer Science, 1999, pp. 288–304. This game uses the paper’s first step, the congruence modulo 2σ = 6, on messages of 0s and 1s.',
      'Another route: ordinary lattice reduction also decrypts keys of this size (see the Baseline exhibit, “What ordinary reduction already does”). The game counts any exact recovery, but the congruence needs no lattice reduction at all, only linear algebra modulo 2 and modulo 3.',
    ],
    links: [{ href: 'https://doi.org/10.1007/3-540-48405-1_18', label: 'Nguyen (1999), via its DOI' }],
  },
  starter: 'async function attack(_oracle) { return new Uint8Array(60); }',
  python: {
    starter,
    apiHint:
      `def recover(oracle) -> bytes: return exactly ${CHALLENGE_DIMENSION} bytes, one per message coordinate, each 0 or 1.`,
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(60); }',
    pythonSource: solution,
    title: 'Solve Nguyen’s public congruence',
    prediction: 'Wins every game: 10 of 10.',
    explanation:
      'Every error entry is +3 or −3, and both are 3 modulo 6. So c + (3, …, 3) = m·B modulo 6: a linear system with no unknown error. 6 is not a prime, so the program solves the system modulo 2 and modulo 3, where every nonzero number has an inverse, and joins the two answers with the Chinese remainder theorem. The key generator only makes bases that can be inverted modulo 2 and modulo 3, so the answer is unique, and because every message coordinate is 0 or 1, m modulo 6 is m itself. With the error “Uniform in {−3 … 3}” (the error menu in Act 2), the entries are no longer all 3 modulo 6 and this step fails. The attack recovers the message, not the private basis, and says nothing about modern lattice schemes such as ML-KEM.',
  },
  createGame: () => createGghMessageRecoveryChallenge(),
};

export function mountGghChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a fresh GGH message of 0s and 1s from its ciphertext and the public basis, without the private basis.',
    intro:
      'GGH adds an error to every ciphertext, and every error entry is +3 or −3. Seen modulo 6, these two numbers are the same, so the error stops being random. Your program uses this public fact to recover the whole message, and the page measures it on fresh keys and ciphertexts.',
    rules:
      `Each game makes a fresh ${CHALLENGE_DIMENSION}-dimensional key, a fresh message of ${CHALLENGE_DIMENSION} coordinates (each 0 or 1) and a fresh error (each entry +3 or −3). Call oracle.info() once, then return exactly ${CHALLENGE_DIMENSION} bytes, one per message coordinate. You win when every byte is 0 or 1, your answer equals the encrypted message, and it passes the public re-encryption check: the ciphertext minus your answer times the public basis is +3 or −3 in every coordinate. A second info() call, a wrong type or length, an exception or more than 4 seconds ends the game as an error, never as a win.`,
    runtimeHint:
      'Each game runs your program from a fresh start, with a fresh key and message. Python runs in an isolated worker. After 4 seconds the game is stopped, and the next run starts Python again.',
    traceHint:
      'The record shows the info() call and its public values; long lists are shortened. It never shows the private basis, the error or the message.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write c = m·B + e and reduce it modulo 6. What happens to e?',
        'Solve m·B = c + (3, …, 3) modulo 2 and modulo 3 by Gaussian elimination.',
        'Join the two answers into one answer modulo 6 with the Chinese remainder theorem, and run 10 games.',
        'In Act 2, set the error vector to “Uniform in {−3 … 3}”, encrypt, run Break 1 in Act 3, and explain why the same equation no longer holds.',
        'Explain why your program recovers the message but not the private basis.',
      ],
      handIn:
        'Hand in your program, your wins out of 10, and one sentence that names the property of the error your program uses.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'ggh-trapdoor-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'ggh-mod6-message-recovery.json',
    onMount: addNativeKitNotice,
  });
}
