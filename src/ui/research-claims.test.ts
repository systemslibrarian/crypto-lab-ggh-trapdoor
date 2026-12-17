import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const read = (relative: string): string =>
  readFileSync(new URL(`../../${relative}`, import.meta.url), 'utf8');

describe('primary-source claim boundaries', () => {
  it('does not assign an unsupported 2010 endpoint to the 1999 GGH challenge paper', () => {
    const copy = [
      read('README.md'),
      read('src/ui/act5.ts'),
      read('src/ui/baseline-panel.ts'),
    ].join('\n');

    expect(copy).not.toContain('held out until 2010');
    expect(copy).toContain('dimension 400 remained unsolved');
    expect(copy).toContain('plaintext modulo 6');
    expect(copy).toContain('partial plaintext information');
    for (const path of ['README.md', 'src/ui/act5.ts']) {
      expect(read(path)).toContain('Lee and Hahn (2010)');
      expect(read(path)).toContain('https://doi.org/10.1007/s11786-009-0018-5');
    }
  });

  it('qualifies uniform signature samples by the message-distribution assumption', () => {
    const copy = [
      read('README.md'),
      read('index.html'),
      read('src/ui/act4.ts'),
      read('src/ui/act5.ts'),
    ].join('\n');

    expect(copy).not.toContain('Every deterministic Babai signature is a uniform sample');
    expect(copy).not.toContain('drawn uniformly from the parallelepiped');
    expect(copy).not.toContain('Round-off signing fills it uniformly');
    expect(copy).toContain('idealized message-distribution assumption');
    expect(copy).toContain('approximately uniform');
    expect(copy).toContain('sufficiently wide');
  });

  it('scopes the centered-binomial residue claim to the distribution', () => {
    for (const path of ['README.md', 'src/ui/act5.ts']) {
      const copy = read(path);
      expect(copy).toContain('FIPS 203 Algorithm 8');
      expect(copy).toContain('greater than 1');
      expect(copy).toContain('no fixed residue');
    }
    expect(read('src/ui/act5.ts')).toContain('A single finite sample cannot establish that property');
  });

  it('distinguishes the default error length from the transformed coordinates', () => {
    const panel = read('src/ui/baseline-panel.ts');
    expect(panel).toContain('same Euclidean length');
    expect(panel).toContain('transformed coordinate in e × B inverse');
    expect(read('README.md')).toContain('all have length `3√n`');
  });

  it('states the implemented GGH signature-key multiplier exactly', () => {
    const copy = [read('README.md'), read('src/ui/act4.ts'), read('src/ui/act5.ts')].join('\n');

    expect(copy).not.toContain('round(sqrt(n)*l)');
    expect(copy).toContain('l * ceil(sqrt(n))');
    expect(copy).toContain('k = 4&middot;&lceil;&radic;n&rceil;');
  });
});
