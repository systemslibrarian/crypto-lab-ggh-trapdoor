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
    'Use the public basis, ciphertext and constant error residue to solve the leaked linear congruence.',
  inputHint:
    'Return exactly eight bytes in coordinate order. This game samples each signed coordinate as 0 or 1.',
  apiHint:
    'def recover(oracle) calls info() once. It returns n, the public integer basis, ciphertext, sigma, modulus, constant residue and message alphabet; there is no secret-key oracle.',
  metric: {
    kind: 'recovery',
    explanation:
      `Recovery success is the fraction of fresh ${CHALLENGE_DIMENSION}-coordinate GGH ciphertexts for which the returned binary vector equals the encrypted message and passes public re-encryption. A blind binary vector succeeds with probability 2⁻⁸.`,
  },
  card: {
    construction:
      'A fresh eight-dimensional key from the lab’s real GGH key generator, a fresh binary message and a fresh error whose coordinates are independently plus or minus sigma.',
    game:
      'Recover the entire binary message from the public basis and ciphertext without receiving the private basis.',
    budget:
      `${CHALLENGE_PUBLIC_LIMIT} free info call and no hidden-oracle queries. A malformed or repeated info call consumes the public-call allowance before failure.`,
    predict:
      'Solving the row congruence modulo two and modulo three, then combining the residues modulo six, should recover every eligible binary coordinate exactly.',
    // The card's reading note and link, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (the same paper is listed
    // there for the Challenge).
    notes: [
      'Read: Phong Nguyen, “Cryptanalysis of the Goldreich-Goldwasser-Halevi Cryptosystem from Crypto ’97,” Lecture Notes in Computer Science, 1999, pp. 288–304. The challenge isolates the paper’s public congruence on fresh binary messages and verifies candidates by public re-encryption.',
    ],
    links: [{ href: 'https://doi.org/10.1007/3-540-48405-1_18', label: 'Nguyen (1999), via its DOI' }],
  },
  starter: 'async function attack(_oracle) { return new Uint8Array(8); }',
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns exactly eight signed one-byte message coordinates in two’s-complement order.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(8); }',
    pythonSource: solution,
    title: 'Solve Nguyen’s public congruence',
    prediction: 'Exact recovery on every fresh eligible binary-message trial.',
    explanation:
      'Every error coordinate is congruent to sigma modulo twice sigma, so the public ciphertext reveals the message times the public basis modulo six. The key generator rejects bases singular modulo two or three, and the binary alphabet gives each recovered residue one exact coordinate meaning. This attacks the original GGH error shape; it does not recover the private basis or say anything about ML-KEM.',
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
    goal: 'Recover a fresh binary GGH plaintext from the public mod-six leakage, without the private basis.',
    intro:
      'The original encryption error looks random over the integers but becomes a known constant after reduction. Your program turns that public algebraic leak into a complete plaintext recovery and measures it on fresh toy keys and ciphertexts.',
    rules:
      'Each trial samples a fresh eight-dimensional key, binary message and independent plus-or-minus-three error vector. Call info() at most once, then return exactly eight signed bytes. The checker requires coordinates zero or one, exact equality with the hidden message and a public re-encryption residual containing only plus or minus three; malformed calls, wrong return types, exceptions and timeouts fail closed.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and fresh GGH state. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains the public basis, ciphertext and declared parameters only. It never prints the private basis, sampled error or message before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write the public row equation modulo twice sigma.',
        'Solve it over the fields modulo two and modulo three.',
        'Combine each pair of residues modulo six and decode the binary alphabet.',
        'Explain why the result is message recovery, not private-basis recovery.',
      ],
      handIn:
        'Submit your Python program, completed run identifier and successes, plus one sentence naming the constant-residue assumption the recovery uses.',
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
