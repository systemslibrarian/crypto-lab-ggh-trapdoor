/** Tier A Challenge mutations. Each mutant must alter the production bundle
 * and fail its named owning assertion in an isolated repository copy. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'ggh-trapdoor-challenge-mutations-'));
const sourceFile = 'src/challenge/message-recovery.ts';
const testFile = 'src/challenge/message-recovery.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const contractOwner = 'pins the dimension, modulus, call limits and binary result schema';
const pathOwner = 'uses the existing key generator, encryptor and public verifier without exposing the trapdoor';
const recoveryOwner = 'accepts the public congruence recovery and rejects a fixed control';
const winOwner = 'checks every acceptance condition fail closed';
const schemaOwner = 'enforces the public-call budget and strict argument and return schemas';
const freshOwner = 'samples fresh eligible construction state for each game';
const explainOwner = 'explains the first failed condition in plain words';

const mutations = [
  ['dimension small enough to search every message', 'export const CHALLENGE_DIMENSION = 60;', 'export const CHALLENGE_DIMENSION = 8;', contractOwner],
  ['public-call budget enlarged', 'export const CHALLENGE_PUBLIC_LIMIT = 1;', 'export const CHALLENGE_PUBLIC_LIMIT = 2;', contractOwner],
  ['hidden-query budget enlarged', 'export const CHALLENGE_QUERY_LIMIT = 0;', 'export const CHALLENGE_QUERY_LIMIT = 1;', contractOwner],
  ['congruence modulus changed', 'export const CHALLENGE_MODULUS = 2 * SIGMA;', 'export const CHALLENGE_MODULUS = 2 * SIGMA + 1;', contractOwner],
  [
    'signed-byte boundary shifted',
    'return Array.from(bytes, (byte) => byte < 0x80 ? byte : byte - 0x100);',
    'return Array.from(bytes, (byte) => byte < 0x7f ? byte : byte - 0x100);',
    contractOwner,
  ],
  [
    'real public basis replaced by private basis',
    'const publicBasis = key.B.map((row) => Float64Array.from(row));',
    'const publicBasis = key.R.map((row) => Float64Array.from(row));',
    pathOwner,
  ],
  [
    'real encryptor bypassed with a zero ciphertext',
    'const ciphertext = Float64Array.from(encrypted.c);',
    'const ciphertext = Float64Array.from(encrypted.c, () => 0);',
    pathOwner,
  ],
  [
    'alphabet accepts coordinate two',
    'answer.every((coordinate) => coordinate === 0 || coordinate === 1);',
    'answer.every((coordinate) => coordinate === 0 || coordinate === 1 || coordinate === 2);',
    winOwner,
  ],
  [
    'exact-message predicate forced true',
    'const exact = exactVector(answer, instance.hidden);',
    'const exact = true;',
    winOwner,
  ],
  [
    'public verifier forced true',
    '  ).ok;',
    '  ).ok || true;',
    winOwner,
  ],
  [
    'exact-message condition removed from win',
    'won: inAlphabet && exact && publicVerification,',
    'won: inAlphabet && publicVerification,',
    winOwner,
  ],
  [
    'public-verification condition removed from win',
    'won: inAlphabet && exact && publicVerification,',
    'won: inAlphabet && exact,',
    winOwner,
  ],
  [
    'nonempty info argument accepted',
    '|| (Array.isArray(argument) && argument.length === 0);',
    '|| Array.isArray(argument);',
    schemaOwner,
  ],
  [
    'short result accepted',
    "readBytes(raw, 'recover(oracle) result', { exact: CHALLENGE_DIMENSION }),",
    "readBytes(raw, 'recover(oracle) result', { min: 1, max: CHALLENGE_DIMENSION }),",
    schemaOwner,
  ],
  [
    'result length not checked by the judge',
    'const inAlphabet = answer.length === CHALLENGE_DIMENSION',
    'const inAlphabet = answer.length >= 0',
    winOwner,
  ],
  [
    'info reports a ciphertext that is not the game\'s',
    'ciphertext: Array.from(ciphertext),',
    'ciphertext: Array.from(ciphertext, (value) => value + 6),',
    pathOwner,
  ],
  [
    'info reports a wrong constant residue',
    'constant_residue: Array(CHALLENGE_DIMENSION).fill(SIGMA),',
    'constant_residue: Array(CHALLENGE_DIMENSION).fill(0),',
    pathOwner,
  ],
  [
    'message drawn as all zeros',
    '() => rng() < 0.5 ? 0 : 1,',
    '() => 0,',
    freshOwner,
  ],
  [
    'secrets drawn without crypto randomness',
    'randomPool = crypto.getRandomValues(new Uint32Array(1024));',
    'randomPool = Uint32Array.from({ length: 1024 }, (_, index) => (index * 2654435761) >>> 0);',
    freshOwner,
  ],
  [
    'losing game titled as a win',
    "title: result.won ? 'Message recovered' : 'Message not recovered',",
    "title: 'Message recovered',",
    recoveryOwner,
  ],
  [
    'explanation checks the public check before the alphabet',
    '  if (!result.inAlphabet) {',
    '  if (!result.publicVerification) {',
    explainOwner,
  ],
  [
    'info charged as a hidden query',
    'counted: false,',
    'counted: true,',
    recoveryOwner,
  ],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) {
    throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  }
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run('npx', ['vitest', 'run', testFile]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  source: sourceFile,
  expectedMutationCount: mutations.length,
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !relative(root, path).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  const baselineTest = test();
  if (baselineTest.status !== 0) {
    throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  }
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();

  for (const [name, before, after, owner] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) {
      throw new Error(`${name}: mutation anchor must occur exactly once`);
    }
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`);
    }
    const result = test();
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|expected|Error:/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }

  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) {
    throw new Error('restoration did not return the exact source, artifact and passing test');
  }
  evidence.allKilled = evidence.mutations.length === mutations.length;
  writeFileSync(
    join(root, 'mutation-evidence-challenge.json'),
    `${JSON.stringify(evidence, null, 2)}\n`,
  );
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
