import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup, withReading } from './reading';

const EXPECTED = [
  '10.1007/3-540-48405-1_18',
  '10.1007/11761679_17',
  'https://eprint.iacr.org/2006/387',
  '10.1007/s00145-020-09366-9',
  '10.1007/978-3-642-38980-1_14',
] as const;

describe('GGH Further reading data', () => {
  it('pins the reviewed five-source set and Crossref check date', () => {
    const entries = Object.values(READING_DATA.papers);
    expect(entries.map((paper) => 'doi' in paper ? paper.doi : paper.url)).toEqual(EXPECTED);
    expect(entries.map((paper) => paper.library)).toEqual([
      'CL14792',
      'CL15464',
      'EP2006-0387',
      'EP2018-0294',
      'CL9740',
    ]);
    expect(entries.every((paper) => paper.checkedUtc === '2026-12-14')).toBe(true);
  });

  it('maps only to real page exhibits and keeps result-note prose free of decimal fractions', () => {
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    for (const [id, notes] of Object.entries(READING_DATA.exhibits)) {
      expect(html).toContain(`id="${id}"`);
      for (const note of notes) expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('renders visible DOI text from the shared renderer in exhibit order', () => {
    const markup = readingSectionMarkup();
    expect(markup).toContain('Further reading');
    let previous = -1;
    for (const value of EXPECTED) {
      const visible = value.startsWith('http') ? value : `doi:${value}`;
      const index = markup.indexOf(visible);
      expect(index).toBeGreaterThan(previous);
      previous = index;
    }
  });

  it('derives Challenge notes from the same data module', () => {
    const card = withReading('challenge', {
      construction: 'construction',
      game: 'game',
      budget: 'budget',
      predict: 'predict',
    });
    expect(card.notes).toHaveLength(1);
    expect(card.notes?.[0]).toContain('Cryptanalysis of the Goldreich-Goldwasser-Halevi');
    expect(card.links?.[0]).toEqual({
      href: 'https://doi.org/10.1007/3-540-48405-1_18',
      label: 'Nguyen (1999), via its DOI',
    });
  });
});
