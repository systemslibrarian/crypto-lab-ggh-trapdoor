/**
 * Act 5 -- why modern schemes look different.
 *
 * Every factual claim in this panel was checked against a primary source before
 * it was written: the GGH, Nguyen, Nguyen-Regev, Babai and Micciancio papers,
 * the Falcon specification, and FIPS 203. Where a source could not be reached,
 * the panel says so rather than asserting.
 *
 * Three corrections were made here after that check, and they are recorded
 * because the obvious summary of this lab is wrong in all three ways:
 *
 *  1. Nguyen 1999 does NOT attack the trapdoor's shape. It attacks the shape of
 *     the ENCRYPTION error vector; the private basis is never recovered and
 *     never needed. Only Nguyen-Regev attacks the trapdoor itself.
 *  2. "Not lattice hardness" overstates it. Nguyen reduced GGH to an EASIER
 *     lattice problem which he then still had to solve with lattice reduction,
 *     and it failed in dimension 400 because the residual problem stayed hard.
 *     His own section 7 says the error-vs-lattice-vector gap is "inherent to
 *     the GGH construction".
 *  3. The two breaks hit two DIFFERENT schemes: Nguyen broke GGH encryption,
 *     Nguyen-Regev broke the GGH signature design (and NTRUSign). There is no
 *     GGH signature challenge; Nguyen-Regev simulated one.
 */

import { byId } from './dom';

interface Card {
  title: string;
  body: string[];
}

const CARDS: Card[] = [
  {
    title: 'What actually went wrong',
    body: [
      'Nguyen exploited the fixed-magnitude encryption errors. Nguyen and Regev exploited ' +
        'the shape of the signature offsets produced by rounding in the secret basis.',
      'Nguyen 1999 broke GGH <em>encryption</em>. Because every entry of <code>e</code> is ' +
        '<code>&plusmn;&sigma;</code>, <code>e + s</code> vanishes mod <code>2&sigma;</code>, ' +
      'which leaks <code>m mod 2&sigma;</code> and shrinks the residual error from ' +
        '<code>&sigma;&radic;n</code> to <code>&radic;(n/4)</code>. Ordinary lattice reduction ' +
        'then finished four of the five published challenges. In Nguyen&rsquo;s 1999 experiments, ' +
        'dimension 400 remained unsolved even though the attack recovered the plaintext modulo 6 ' +
        'and therefore partial plaintext information.',
      '<a href="https://doi.org/10.1007/s11786-009-0018-5">Lee and Hahn (2010)</a> reported ' +
        'a complete solution to the dimension-400 challenge in a separate follow-up paper.',
      'Nguyen&ndash;Regev 2006 broke the GGH <em>signature</em> design. Their practical NTRUSign result concerns configurations without perturbation. ' +
        'Each deterministic Babai signature leaks a point in the secret parallelepiped. The ' +
        'paper models those points as uniform under an idealized message distribution; with ' +
        'sufficiently wide, random hashed messages they are approximately uniform, and a ' +
        'fourth-moment gradient descent recovers the secret basis up to sign and order.',
      'The first attack is about the error. The second is about the trapdoor. They are not the ' +
        'same lesson, and they are not attacks on the same scheme.',
    ],
  },
  {
    title: 'Falcon: sample, do not round',
    body: [
      'Falcon signs with the GPV framework over NTRU lattices, using fast Fourier sampling. ' +
        'Its own specification puts the lineage plainly: Klein 2000 randomised Babai&rsquo;s ' +
        'nearest-plane algorithm, Gentry&ndash;Peikert&ndash;Vaikuntanathan 2008 built the ' +
        'framework, Peikert 2010 gave a randomised round-off, and Ducas&ndash;Prest 2016 ' +
        'supplied the sampler Falcon actually uses.',
      'Falcon targets a spherical discrete Gaussian over the shifted lattice. Its ' +
        '<a href="https://falcon-sign.info/falcon.pdf">specification, equation 2.13</a>, ' +
        'chooses a standard deviation <code>&sigma;</code> at least as large as ' +
        '<code>&eta;<sub>&epsilon;</sub>(Z<sup>2n</sup>)&middot;||B||<sub>GS</sub></code> ' +
        'under the stated conditions. A width below that sufficient bound loses this assurance.',
      'Act 4 uses <code>1/48</code> as a continuous Gaussian reference: with projected ' +
        'variance <code>1/12</code> after rescaling, the fourth moment is ' +
        '<code>3&times;(1/12)<sup>2</sup> = 1/48</code> in every unit direction. A finite ' +
        'held-out sample of discrete toy signatures can differ from that reference. Its ' +
        'result only describes this diagnostic and run.',
      'Falcon&rsquo;s specification ties its assurance about basis leakage to the choice of sampling width. For the ' +
        'samplers it discusses, setting the width to zero removes the randomized lattice sampling and ' +
        '"opens the door to learning attacks" of exactly this kind.',
    ],
  },
  {
    title: 'ML-KEM: shape the error on purpose',
    body: [
      'FIPS 203 draws every secret and error coefficient from a centered binomial ' +
        'distribution, sampled by <code>SamplePolyCBD</code> as a difference of two sums of ' +
        '&eta; bits. The parameters are <code>&eta;<sub>1</sub></code> and ' +
        '<code>&eta;<sub>2</sub></code>: ML-KEM-512 uses 3 and 2, ML-KEM-768 and ML-KEM-1024 ' +
        'use 2 and 2.',
      'Both 0 and 1 are possible outputs of the coefficient sampler in ' +
        '<a href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=32">FIPS 203 Algorithm 8</a>. ' +
        'The distribution therefore has no fixed residue shared by all possible outputs modulo any integer greater than 1. ' +
        'The GGH argument relies on such a fixed residue. A single finite sample cannot establish that property.',
    ],
  },
  {
    title: 'Three different things are called GGH',
    body: [
      'The 1997 cryptosystem on this page is Goldreich, Goldwasser and Halevi.',
      'GGH13, the candidate multilinear maps from ideal lattices, is Garg, Gentry and Halevi ' +
        '(EUROCRYPT 2013). GGH15, graph-induced multilinear maps, is Gentry, Gorbunov and ' +
        'Halevi (TCC 2015).',
      'They are different constructions solving different problems &mdash; but they are not by ' +
        'different people. Shai Halevi is an author of all three.',
    ],
  },
];

const SCOPE: string[] = [
  'This lab runs at dimensions 8&ndash;60. The <a href="https://www.wisdom.weizmann.ac.il/~oded/PSX/pkcs.pdf">' +
    'original paper&rsquo;s &sect;5.2</a> reports a round-off evaluation at dimensions 80&ndash;160. ' +
    'The Internet challenges studied by <a href="https://doi.org/10.1007/3-540-48405-1_18">Nguyen (&sect;6)</a> used 200&ndash;400.',
  'The original paper derived the error magnitude <code>&sigma;</code> from each private basis. ' +
    'The Internet challenges set it to 3. This lab combines that challenge value with a larger diagonal shift ' +
    '<code>k</code> to give its smaller private bases more rounding margin. In the lab&rsquo;s n=8 trials, ' +
    'combining the paper&rsquo;s shift rule with a fixed <code>&sigma; = 3</code> caused 56&ndash;57% of ' +
    'the legitimate decryption attempts to fail.',
  'LLL here is real and runs in the browser. BKZ is not implemented; Nguyen needed BKZ-20 and ' +
    'pruned BKZ-60 for the large challenges.',
  'Act 4 uses the paper&rsquo;s signing-key shift <code>k = 4&middot;&lceil;&radic;n&rceil;</code>. ' +
    'Act 2 uses the larger encryption-key shift described above.',
  'The published experiments on <strong>NTRUSign-251 without perturbation</strong> found that ' +
    'as few as 400 signatures were sufficient in the tested setting. See ' +
    '<a href="https://doi.org/10.1007/s00145-008-9031-0">Nguyen and Regev, §5.1.2</a>. ' +
    'Act 4 uses its own GGH teaching model.',
  'The exercises illustrate two GGH design failures. ML-KEM uses a different error ' +
    'distribution, and Falcon uses sampling where GGH signatures used rounding. Each design ' +
    'has its own security assumptions.',
];

const CITATIONS: Array<{ text: string; note?: string }> = [
  {
    text:
      'Goldreich, Goldwasser, Halevi. "Public-Key Cryptosystems from Lattice Reduction ' +
      'Problems." CRYPTO 1997, LNCS 1294, pp. 112-131.',
  },
  {
    text:
      'Nguyen. "Cryptanalysis of the Goldreich-Goldwasser-Halevi Cryptosystem from Crypto \'97." ' +
      'CRYPTO 1999, LNCS 1666, pp. 288-304.',
  },
  {
    text:
      'Nguyen, Regev. "Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures." ' +
      'EUROCRYPT 2006, LNCS 4004, pp. 271-288; Journal of Cryptology 22(2):139-160, 2009.',
  },
  {
    text:
      "Babai. \"On Lovasz' lattice reduction and the nearest lattice point problem.\" " +
      'Combinatorica 6(1):1-13, 1986.',
    note:
      'Both round-off and nearest-plane come from this one paper. The full text is paywalled; ' +
      'that attribution is taken from GGH\'s own citation of it and from the published abstract.',
  },
  {
    text:
      'Micciancio. "Improving Lattice Based Cryptosystems Using the Hermite Normal Form." ' +
      'CaLC 2001, LNCS 2146, pp. 126-145.',
  },
];

export function renderAct5(): void {
  const root = byId('act-5-body');
  root.innerHTML = '';

  const grid = document.createElement('div');
  grid.className = 'compare-grid';
  for (const card of CARDS) {
    const panel = document.createElement('div');
    panel.className = 'panel';
    const h = document.createElement('h3');
    h.textContent = card.title;
    panel.appendChild(h);
    for (const para of card.body) {
      const p = document.createElement('p');
      p.innerHTML = para;
      panel.appendChild(p);
    }
    grid.appendChild(panel);
  }
  root.appendChild(grid);

  const scope = document.createElement('div');
  scope.className = 'panel';
  const sh = document.createElement('h3');
  sh.textContent = 'What this lab does not do';
  scope.appendChild(sh);
  const ul = document.createElement('ul');
  for (const item of SCOPE) {
    const li = document.createElement('li');
    li.innerHTML = item;
    ul.appendChild(li);
  }
  scope.appendChild(ul);
  root.appendChild(scope);

  const cites = document.createElement('details');
  cites.className = 'panel';
  cites.id = 'sources';
  const ch = document.createElement('summary');
  ch.textContent = 'Sources: the five papers this lab is built from';
  cites.appendChild(ch);
  const ol = document.createElement('ul');
  for (const c of CITATIONS) {
    const li = document.createElement('li');
    li.textContent = c.text;
    if (c.note) {
      const small = document.createElement('span');
      small.className = 'step-detail';
      small.textContent = c.note;
      li.appendChild(small);
    }
    ol.appendChild(li);
  }
  cites.appendChild(ol);
  root.appendChild(cites);
}
