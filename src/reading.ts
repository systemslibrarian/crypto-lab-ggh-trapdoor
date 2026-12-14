import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Five primary sources were read under the rollout source cap. DOI and stable
 * official-record metadata were rechecked on 14 December 2026. */
export const READING_DATA = {
  papers: {
    nguyen99: {
      doi: '10.1007/3-540-48405-1_18',
      cite: 'Phong Nguyen, “Cryptanalysis of the Goldreich-Goldwasser-Halevi Cryptosystem from Crypto ’97,” Lecture Notes in Computer Science, 1999, pp. 288–304',
      short: 'Nguyen (1999)',
      library: 'CL14792',
      checkedUtc: '2026-12-14',
    },
    nguyenRegev: {
      doi: '10.1007/11761679_17',
      cite: 'Phong Q. Nguyen and Oded Regev, “Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures,” Lecture Notes in Computer Science, 2006, pp. 271–288',
      short: 'Nguyen and Regev (2006)',
      library: 'CL15464',
      checkedUtc: '2026-12-14',
    },
    ntrusignNote: {
      url: 'https://eprint.iacr.org/2006/387',
      cite: 'Phong Q. Nguyen, “A Note on the Security of NTRUSign,” IACR ePrint 2006/387, 2006',
      short: 'Nguyen (2006), official ePrint; no DOI',
      library: 'EP2006-0387',
      checkedUtc: '2026-12-14',
    },
    drs: {
      doi: '10.1007/s00145-020-09366-9',
      cite: 'Léo Ducas and Yang Yu, “Learning Strikes Again: The Case of the DRS Signature Scheme,” Journal of Cryptology 34(1), 2021, Article 1',
      short: 'Ducas and Yu (2021)',
      library: 'EP2018-0294',
      checkedUtc: '2026-12-14',
    },
    threshold: {
      doi: '10.1007/978-3-642-38980-1_14',
      cite: 'Rikke Bendlin, Sara Krehbiel and Chris Peikert, “How to Share a Lattice Trapdoor: Threshold Protocols for Signatures and (H)IBE,” Lecture Notes in Computer Science, 2013, pp. 218–236',
      short: 'Bendlin, Krehbiel and Peikert (2013)',
      library: 'CL9740',
      checkedUtc: '2026-12-14',
    },
  },
  exhibits: {
    'act-3': [
      { paper: 'nguyen99', why: 'Section 3 derives the constant residue modulo twice sigma and the reduced-error problem used by the six-step encryption attack.' },
    ],
    challenge: [
      { paper: 'nguyen99', why: 'The challenge isolates the paper’s public congruence on fresh binary messages and verifies candidates by public re-encryption.' },
    ],
    'act-4': [
      { paper: 'nguyenRegev', why: 'The signature attack learns the parallelepiped distribution and separates a forgery-capable basis from an exact copy of the original basis.' },
      { paper: 'ntrusignNote', why: 'The note records the NTRUSign security boundary that the exhibit discusses separately from GGH encryption.' },
    ],
    'drs-history': [
      { paper: 'drs', why: 'The later DRS result shows that sharing a public output region does not by itself remove secret-dependent output probabilities.' },
    ],
    'threshold-trapdoor': [
      { paper: 'threshold', why: 'Sections 1, 3 and 4 describe threshold trapdoor generation and sampling, including the setup and precomputation assumptions named here.' },
    ],
  },
  labels: {
    'act-3': 'Act 3 — Nguyen encryption break',
    challenge: 'Challenge',
    'act-4': 'Act 4 — signature leakage',
    'drs-history': 'Advanced reading — DRS',
    'threshold-trapdoor': 'Advanced reading — shared trapdoors',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, {
    exhibitOrder: ['act-3', 'challenge', 'act-4', 'drs-history', 'threshold-trapdoor'],
  });
}
