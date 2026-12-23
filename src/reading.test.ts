import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * The Further reading list lives in src/reading.json. scripts/reading-sync.mjs writes it into the static
 * section in index.html and into the README; `npm run reading:write` rewrites both from the data.
 *
 * Each entry's label names the exhibits that draw on the source, separated by ", ". The five sources
 * that came from the earlier exhibit-grouped list keep their per-exhibit notes ("Exhibit: why").
 */

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8');
const records = JSON.parse(read('./reading.json')) as ReadingRecord[];
const html = read('../index.html');

const EXPECTED = [
  '10.1007/bfb0052231',
  '10.1007/bf01457454',
  '10.1007/3-540-48405-1_18',
  '10.1007/11761679_17',
  'https://eprint.iacr.org/2006/387',
  '10.1145/1374376.1374407',
  '10.1007/s00145-020-09366-9',
  '10.1007/978-3-642-38980-1_14',
] as const;

/** The page exhibits each label names, by element id. */
const EXHIBIT_IDS: Readonly<Record<string, readonly string[]>> = {
  'Acts 1 and 2 — the original construction': ['act-1', 'act-2'],
  'Baseline — lattice reduction': ['act-2b'],
  'Act 3 — Nguyen encryption break': ['act-3'],
  Challenge: ['challenge'],
  'Act 4 — signature leakage': ['act-4'],
  'Act 4 — Gaussian signatures': ['act-4'],
  'Advanced reading — DRS': ['drs-history'],
  'Advanced reading — shared trapdoors': ['threshold-trapdoor'],
};

const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
function between(text: string): string {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`markers ${START} … ${END} not found`);
  return text.slice(a + START.length, b);
}
const identifier = (record: ReadingRecord): string => record.doi ?? record.officialSource!;

describe('GGH Further reading data', () => {
  it('pins the reviewed eight-source set, its catalog records and check dates', () => {
    expect(records.map(identifier)).toEqual(EXPECTED);
    expect(records.map((record) => record.catalogId)).toEqual([
      'CL10120',
      'CL18637',
      'CL14792',
      'CL15464',
      'EP2006-0387',
      'CL10320',
      'EP2018-0294',
      'CL9740',
    ]);
    // The five sources reviewed earlier keep their 14 December 2026 check; the three added on
    // 23 December 2026 were checked against OpenAlex that day.
    expect(records.map((record) => record.checkedUtc)).toEqual([
      '2026-12-23',
      '2026-12-23',
      '2026-12-14',
      '2026-12-14',
      '2026-12-14',
      '2026-12-23',
      '2026-12-14',
      '2026-12-14',
    ]);
    const noDoi = records.filter((record) => record.doi === null);
    expect(noDoi.map((record) => record.linkLabel)).toEqual(['Official source (no DOI)']);
    for (const record of noDoi) expect(record.noDoiReason?.length).toBeGreaterThan(20);
  });

  it('maps only to real page exhibits, in page order, and keeps note prose free of decimal fractions', () => {
    const firstUse: number[] = [];
    for (const record of records) {
      const ids = record.label.split(', ').flatMap((part) => {
        const mapped = EXHIBIT_IDS[part];
        expect(mapped, `${record.label} names a known exhibit`).toBeDefined();
        return mapped ?? [];
      });
      for (const id of ids) expect(html).toContain(`id="${id}"`);
      firstUse.push(html.indexOf(`id="${ids[0]}"`));
      expect(record.note).not.toMatch(/\b\d+\.\d+\b/);
    }
    // Reading order follows the page: each source is listed by the first exhibit that draws on it.
    expect(firstUse).toEqual([...firstUse].sort((a, b) => a - b));
  });

  it('renders visible DOI text in data order in the page and the README, and both copies are current', () => {
    expect(() =>
      execFileSync('node', [new URL('../scripts/reading-sync.mjs', import.meta.url).pathname, 'check'], { stdio: 'pipe' }),
    ).not.toThrow();
    expect(between(html)).toContain('<h2 id="further-reading-title">Further reading</h2>');
    for (const block of [between(html), between(read('../README.md'))]) {
      let previous = -1;
      for (const value of EXPECTED) {
        const visible = value.startsWith('http') ? value : `doi:${value}`;
        const index = block.indexOf(visible);
        expect(index, visible).toBeGreaterThan(previous);
        previous = index;
      }
    }
  });

  it('keeps the Challenge card note on the listed Nguyen source, with no DOI text in its prose', () => {
    const challenge = read('./student-challenge.ts');
    const notes = [...challenge.matchAll(/'(Read: [^']+)'/g)].map((match) => match[1]);
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain('Cryptanalysis of the Goldreich-Goldwasser-Halevi');
    expect(notes[0]).not.toMatch(/\b\d+\.\d+\b/);
    const nguyen = records.find((record) => record.doi === '10.1007/3-540-48405-1_18')!;
    expect(nguyen.label.split(', ')).toContain('Challenge');
    expect(notes[0]).toContain(nguyen.citation.replace(/\.$/, ''));
    expect(challenge).toContain(
      "links: [{ href: 'https://doi.org/10.1007/3-540-48405-1_18', label: 'Nguyen (1999), via its DOI' }]",
    );
  });
});
