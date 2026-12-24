# GGH Trapdoor

**Goldreich–Goldwasser–Halevi · CRYPTO 1997 · lattice trapdoor**

Explore how the choice of basis changes round-off on the same lattice, then read
about the historical attacks on GGH encryption and signatures.

---

## What It Is

A browser demo of the **Goldreich–Goldwasser–Halevi** lattice cryptosystem (CRYPTO 1997) and
of the two classical attacks that ended it: **Nguyen's mod-2σ reduction** (CRYPTO 1999) against
GGH *encryption*, and the **Nguyen–Regev learning-a-parallelepiped** attack (EUROCRYPT 2006)
against GGH *signatures*. Everything runs on real integer matrices you can inspect: Babai
round-off decryption (Babai, Combinatorica 1986), exact linear algebra over GF(2) and GF(3),
a real LLL reduction, a real fourth-moment gradient descent, and a real Hermite Normal Form
public key (Micciancio, CaLC 2001). Nothing is simulated and no result is hardcoded.

The final **Challenge** lets students write `recover(oracle) -> bytes` in Python and run it
against fresh 60-dimensional keys and ciphertexts. The program sees only the public basis,
the ciphertext and the public parameters. A correct program uses Nguyen's constant residue
modulo 6 to recover the fresh message of 0s and 1s, which then passes the same public
re-encryption check the lab uses. The downloadable `python/` kit plays the same game.

**The idea it teaches.** A lattice trapdoor is a *good basis*. Encryption puts the message on
a lattice point and adds a small error. Babai round-off recovers the original point if every
error coordinate in the chosen basis has magnitude strictly below one half. A well-conditioned
basis can widen this margin. A skewed basis can still recover some ciphertexts. The page proves
with exact integer arithmetic that both bases describe the same set of lattice points.

**The first thing this lab shows you, because it would be dishonest to bury it.** At dimensions
8 to 60, you do not need either historical attack. Running this lab's own LLL on the *public*
basis alone recovers a basis as good as the private one — measured on **12/12 seeded keys at
each of n = 8, 16, 32 and 60**, decrypting **60/60** ciphertexts through the real decryptor, in
under 7 ms. There is a dedicated exhibit for it between Acts 2 and 3.

The original paper’s §5.2 round-off evaluation used dimensions 80–160. The later published
Internet challenges used dimensions 200–400. The raw-basis comparison in Act 2 illustrates
*basis quality*: the same rounding method can give different results with different bases.
The two historical attacks are worth studying because they explain how GGH fell at the sizes
where ordinary reduction was *not* enough: Nguyen needed BKZ-20 and pruned BKZ-60 for the real
challenges. His 1999 experiments solved dimensions 200, 250, 300 and 350; dimension 400 remained
unsolved, although the attack still recovered the plaintext modulo 6 and therefore partial
plaintext information.

**What the two breaks actually show.** Neither one solves a hard lattice problem head-on;
they exploit different kinds of structure in **two different schemes**:

- **Nguyen 1999 broke GGH encryption.** Every entry of the error `e` is `±σ`, so all of them
  are congruent to `σ` mod `2σ`. Then `c + s ≡ m·B (mod 2σ)` for `s = (σ,…,σ)`, which leaks
  `m mod 2σ` by linear algebra and shrinks the residual error from `σ√n` to `√(n/4)`. Lattice
  reduction then solved four of the five
  published challenges. Dimension 400 remained unsolved in that paper, although the attack
  recovered the plaintext modulo 6 and therefore partial plaintext information.
- **Lee and Hahn (2010)** [reported a complete solution to the dimension-400 challenge](https://doi.org/10.1007/s11786-009-0018-5) in a separate follow-up paper.
- **Nguyen–Regev 2006 broke the GGH signature design.** Their practical NTRUSign result
  concerns configurations without perturbation. Every deterministic Babai signature leaks a
  point in the parallelepiped spanned by the secret basis.
  Under the paper's idealized message-distribution assumption—and approximately when hashed
  message points are sufficiently wide and random—those points are uniform enough for a
  fourth-moment descent to recover that basis up to sign and order.

Falcon uses a discrete Gaussian sampler over a shifted lattice. Its
[specification §§2.2 and 2.4](https://falcon-sign.info/falcon.pdf#page=10) explains why
rounding in the secret basis leaks information and why the sampler needs sufficient width. ML-KEM's centered-binomial errors come from a different lineage, but they are why
the fixed-residue argument does not carry over. The coefficient sampler can output both 0
and 1, so the distribution has no fixed residue modulo any integer greater than 1. Act 5 draws both contrasts.

**Security model.** This teaching demo uses dimensions 8–60 so the experiments fit in a
browser tab. The published GGH challenges used dimensions 200–400. In
[Nguyen’s 1999 experiments](https://doi.org/10.1007/3-540-48405-1_18), four of the five
challenges were solved. The dimension-400 challenge leaked plaintext residues modulo 6
and remained unsolved in that study. The private key exists only in the page’s memory
for the session and is never persisted or transmitted. Act 5 explains how ML-KEM’s error distribution and Falcon’s randomized
sampling differ from the respective GGH mechanisms. The browser experiments are
classroom illustrations of those differences.

**One deliberate parameter change, and why.** GGH's own recipe is `R = k·I + E` with `E`
uniform in `{−l..l}` and `k = l·⌈√n⌉` (its §5.2 instantiation is `4⌈√n⌉·I + rand(±4)` — a
ceiling, not a rounding; `paperK` implements it literally). In the lab's toy trials with
`σ = 3`, using that shift rule caused legitimate decryption to fail **56–57% of the time at
n=8** and 2.7–3.3% at n=32 because the transformed error exceeded the rounding threshold.
The paper derives σ from the basis. The published Internet challenges fixed σ = 3. Since `2σ = 6` is the modulus Break 1 runs in, σ is held at 3 and `k` is raised to
`ceil(2·l·√n) + 4l`. In the sampled private bases at dimensions 8–60, the computed
worst-case I2 bounds were around **0.12**, below the half-coordinate threshold. This
guarantees recovery for every allowed error **for each basis whose bound is below 0.5**.
The shift alone does not guarantee that bound for every generated basis. For example,
at n=16 the shift is 48 and the allowed basis `R = 49I − 3J`, with `J` the all-ones
matrix, has determinant `49^15`, coprime to 6. Its inverse leaves the all-ones direction
unchanged, so an error with every coordinate equal to 3 has transformed coordinates equal
to 3. Act 4 uses GGH's *own* `k` for its separate signature experiment, where I2 does not
apply. Both choices are stated on the page.

## Exhibits

1. **Two bases, one lattice.** Generates the private basis `R = k·I + E` and the public
   `B = U·R`. Proves `L(B) = L(R)` by recovering integer `U` and `V` from `R` and `B` alone and
   checking `U·R = B`, `V·B = R` and `U·V = I` exactly. The separate QR estimate
   reports the magnitude on a log scale. Floating-point range and exact integer precision
   are separate. Reports the orthogonality defect of each basis (as log10; the
   public basis defect passes 2^53 in linear form from n=16 up) and plots both bases at one
   shared scale.
2. **Encrypt, then decrypt twice.** `c = m·B + e`. Encrypting again with the same seed, dimension, and error mode reproduces the same classroom example. The same Babai round-off runs with each
   basis to recover a lattice point. Its coordinates in the public basis B give the recovered
   message, regardless of which basis was used for rounding. Invariant **I2** is displayed per ciphertext: round-off
   succeeds whenever `max|e·basis⁻¹| < ½` and fails whenever it exceeds ½; at exactly ½ the
   outcome depends on the tie rule and on the integer coordinate, and both outcomes are
   constructed explicitly in `src/lattice/roundoff.test.ts`. Measured with zero mismatches —
   and zero ties — over 5,600 ciphertexts: ~0.1 with the private basis, 7–15 with the public
   one. Results from the current encryption stay on screen together after you run both
   decryption buttons. Encrypting again clears both results, even when it reproduces
   the same classroom ciphertext.
3. **The public-LLL baseline.** Runs the lab's own LLL on `B` alone and pushes the result
   through the real decryptor. It reports the reduced basis's worst-case bound, its
   orthogonality defect, the time, and — as clearly-labelled *lab-only* ground truth an
   attacker could not compute — how many of its rows equal `R` up to sign and order. It also
   states that the raw public basis fails as a *rate, not a law*: measured 0/30 at n = 16, 32
   and 60, but 2/30 at n = 8. The default error vectors all have length `3√n`. In those
   two trials, the transformed coordinates `e·B⁻¹` all had magnitude below one half.
4. **The Hermite normal form public key** (Micciancio, CaLC 2001), on demand in Act 1.
   Computes `HNF(R)` and `HNF(B)` independently and requires them **identical** — canonicity
   demonstrated rather than quoted — proves `L(HNF) = L(R)` in exact BigInt (both inclusions,
   `T·S = I`, and `∏Hᵢᵢ = |det R|`), and compares modeled bit counts for this key. The
   count uses one bit for zero and magnitude bits plus one sign bit for other entries. It
   sums the full public basis and the HNF upper triangle and excludes entry boundaries
   and matrix dimensions. The displayed ratio is typically **1.1–1.3×** for the lab's
   parameters. Micciancio's factor of `n` compares asymptotic encodings. Changing the
   original basis can change its bit count, while the HNF stays fixed for this lattice.
   The HNF hides the original basis choice
   and still describes the lattice. It does not by itself establish a security property.
   The HNF panel uses exact BigInt arithmetic: `|det R|` reaches ~10^113 at n = 60.
   It reports timings from the current browser run and separately shows an offline
   Apple M5 / Node v26.5.0 reference. At unmeasured dimensions the reference scales
   the dimension-60 total by `(n/60)^3`. Device and workload affect timing.
5. **Break 1 — Nguyen 1999**, as a six-step stepper: the mod-6 solve (exact, over GF(2) and
   GF(3) then CRT — never eliminating mod 6, which has zero divisors), the exact division, the
   embedding plus LLL, the read-off, the recovery, and verification **by re-encryption** rather
   than by peeking at the message. Switch the error to a non-constant magnitude and watch it
   fail.
6. **Break 2 — Nguyen–Regev 2006**, in a Web Worker: collect round-off signatures, plot the
   offsets `s − h` against the *true* projection of `P(R)` (a zonogon computed exactly from the
   secret rows), whiten by the covariance, and minimise the fourth moment on the sphere.
   The idealized full-dimensional uniform model can give a nonuniform density in the
   two-dimensional projection. The fourth-moment calculation uses the full samples
   ([Nguyen and Regev, §4.3](https://doi.org/10.1007/s00145-008-9031-0)).
   It renders **two independent checks and never collapses them**: a *forgery
   check*, which is attacker-observable (the real verifier accepted fresh signatures), and a
   *ground-truth recovery check*, which is lab-only (the candidate really is `R` up to sign and
   permutation). "Secret basis recovered" requires both; forging alone reads "forgery-capable
   basis found", because a different good basis of the same lattice forges just as well — as
   the baseline exhibit demonstrates. Sample cost is reported as **training + held-out = total
   oracle signatures observed**, never as the training half alone.
7. **Why modern schemes look different.** Falcon's sampler lineage (Klein → GPV → Peikert →
   Ducas–Prest) and its spherical Gaussian output; ML-KEM's centered binomial with η₁/η₂; and
   a note that "GGH" names three different constructions, two of which are multilinear maps —
   Shai Halevi is an author of all three.
8. **Challenge — recover the binary message in Python.** Receives a fresh 60-dimensional
   public basis and ciphertext from the lab's own GGH key generator and encryptor, solves the
   public row congruence modulo 2 and modulo 3, combines the residues modulo 6, and returns
   60 bytes, each 0 or 1. See [Challenge](#challenge-recover-the-ggh-message-in-python).

## Challenge: recover the GGH message in Python

The panel at the end of the page (and the `python/` kit) runs a student's
`def recover(oracle) -> bytes:` against fresh games.

- **Each game:** the lab's own `gghKeygen` makes a fresh 60-dimensional key, and its own
  `encrypt` encrypts a fresh message `m` in `{0, 1}^60` as `c = m·B + e` with every error
  entry +3 or −3. Every secret comes from `crypto.getRandomValues` (the kit uses
  `random.SystemRandom`).
- **What the program receives:** one call to `oracle.info()`, with no argument, returning
  `n`, `public_basis`, `ciphertext`, `sigma` (3), `modulus` (6), `constant_residue`
  (60 times 3), `message_alphabet` (`[0, 1]`) and `result_encoding`. There is no other
  oracle. A second call or an argument ends the game as an error.
- **What it returns:** exactly 60 bytes, byte i = message coordinate i, each 0 or 1.
- **Win rule:** every byte is 0 or 1, the answer equals the encrypted message, and
  `c − answer·B` is ±3 in every coordinate (the public re-encryption check). Wrong types,
  wrong lengths, exceptions and more than 4 seconds end the game as an error, never a win.
- **Expected results:** the worked solution (`python/solutions/mod6_recovery.py`) wins 10 of
  10; the starter, the solution without the constant residue, and Babai round-off with the
  public basis win none. A random guess wins with probability 2^−60, and trying all 2^60
  messages does not fit in 4 seconds. The game was 8-dimensional at first; there a search
  over all 256 messages won every game and round-off with the public basis won about one
  game in eight, so the size was raised to 60, the largest dimension on the page.
- **Limits of the lesson:** ordinary lattice reduction also decrypts keys of this size (the
  Baseline exhibit), and the game counts any exact recovery. The congruence is the route the
  exercise teaches, because it needs only linear algebra modulo 2 and modulo 3. With the
  uniform error from Act 2's menu the congruence no longer holds; a unit test shows the same
  attack failing there.
- **The kit:** `python/run_game.py` runs the program in a separate Python process that sees
  only `oracle.info()`, with the page's rules, limits and messages. `python/README.md`
  explains it; `python3 -B -m unittest discover -s python/tests` tests it.

## When to Use It

- Use it to **see what a trapdoor actually is** by comparing round-off decryption
  on two bases of the same lattice. The short private basis provides a rounding
  guarantee for the default error box. Direct rounding with the public basis can
  still succeed on some ciphertexts, as the lab’s measured trials show.
- Use it to **teach why Falcon samples instead of rounding**, because the parallelepiped is on
  screen and the Gaussian comparison runs the same attack code against both signers.
- Use it to **show that a broken scheme is not usually broken by brute force**, because both
  attacks here are about the shape of the randomness and neither needs the private key.
- Do **not** use it as a lattice-cryptography implementation, as evidence about ML-KEM or
  Falcon, or for anything real — it is a demo app and does not provide hardened operational
  controls.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-ggh-trapdoor/**

Choose a dimension and a whole-number classroom seed between 1 and 4,294,967,295.
The active key report identifies the seed used by the deterministic 32-bit generator.
An invalid seed leaves the current key and its results visible with a warning.
Generate a key pair and read the same-lattice proof, encrypt a
message, then compare the two decryptions. Compare the error row across the three modes.
The one-changed-coordinate mode guarantees an entry outside ±3. A uniform draw from
`{−3, …, 3}` can still contain only ±3, and the visible error row tells you whether
GGH’s original congruence condition holds for this ciphertext. Act 4 uses a separate
signing experiment with round-off and Gaussian sampling.
Use the callout directly below the hero to open the Python Challenge. The Python runtime and
self-hosted assets are loaded only after the first Run. The downloadable Python kit runs selected code
with your local account’s permissions. Run only your own or trusted Python files.

## What Can Go Wrong

- **Ordinary lattice reduction already breaks these keys.** This is the biggest caveat and it
  has its own exhibit. At n = 8–60, `LLL(B)` recovers a basis as good as `R` on every seeded
  key tested. Nothing on the page should be read as evidence that GGH is hard at these sizes;
  it is not, and the page says so where a reader will meet it.
- **A forging basis need not be the secret basis.** Break 2's forgeries prove the candidate is
  a good basis of the lattice, which is already fatal for a signature scheme. Proving it is
  `R` up to sign and order is a separate check, it needs the secret, and the page reports the
  two outcomes separately.
- **The classroom key filter.** Keygen resamples until the determinant is coprime to 6,
  so the public basis meets the congruence step's requirement of invertibility modulo
  both 2 and 3. In the recorded classroom runs at dimensions 8, 16, 32 and 60, about
  **13–18%** of candidate draws passed the filter. The mean ranged from 5.6 to 7.7 draws,
  including the accepted draw. The page reports the count for the current seed. These
  measurements describe this generator and sample.
- **Decryption fails even for the legitimate owner** if `k` is too small for `σ`. That is
  invariant I2, and the page displays both the per-ciphertext value and the upper bound for errors with every coordinate in
  [−3, 3]. A bound at or above 0.5 cannot establish success for all such errors.
  Act 2 grades each decryption by comparing against the sampled message. Its separate
  re-encryption check tests whether the candidate leaves a residual in the default
  ±3 distribution. A valid residual alone establishes compatibility with that rule.
- **A non-congruent error defeats Break 1 — but not the way it looks like it should.** The
  intuitive story is that the exact division by 6 comes out fractional. It does not: measured
  exact in **1120/1120** tampered trials, because `m₀` solves the congruence by construction.
  What breaks is that `m₀` is the *wrong residue* (~83% of coordinates wrong), so the residual
  problem has no short planted vector. The page says exactly this.
- **Break 2 can exceed its cap.** It then reports failure with the ladder it climbed. It never
  claims a success it did not verify against the real verifier, and a non-null candidate basis
  is explicitly *not* treated as success.
- **An in-sample score can overfit.** In a recorded Gaussian run at N=4000, the training score
  was 0.31 and the held-out score was near zero. The score is based on the fourth moment.
  The continuous Gaussian reference is 1/48 after rescaling its variance to 1/12, and finite
  discrete samples can differ. The result applies to the tested diagnostic and run.
- **Below n=8 the attack still works but is unreadable** — at n=4 it succeeds 5% of the time
  at 500 signatures and 60% at 2000, so the same code gives a different answer each run. The
  page says so rather than pretending the dimension is unsupported.

## Real-World Usage

The two GGH breaks illustrate why the structure of errors and signature offsets matters.
**Falcon** (FIPS 206, in development)[^fips206] signs by sampling a spherical discrete Gaussian over the shifted
lattice rather than rounding, using the Ducas–Prest fast-Fourier sampler in the GPV framework;
its specification §2.4 warns that inadequate sampling width loses the assurance against revealing the secret basis. The two-dimensional classroom projection cannot establish the underlying distribution or rule out basis leakage. **ML-KEM** (FIPS 203)
uses centered binomial sampling for its secret and error polynomials, with parameters η₁ and η₂.
The coefficient sampler can produce both 0 and 1, so its distribution has no fixed residue
modulo any integer greater than 1. This is the condition the GGH argument needs. See
[FIPS 203 Algorithm 8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=32). In the published **NTRUSign-251 without perturbation**
experiments, as few as 400 signatures were sufficient in the tested setting
([Nguyen and Regev, §5.1.2](https://doi.org/10.1007/s00145-008-9031-0)). **Micciancio's HNF
public key** is the standard fix for GGH-style key size and is implemented here.

[^fips206]: Not a draft — none has been published. NIST's [PQC standardization project](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) lists FN-DSA as "FIPS 206 (in development)", and FIPS 206 does not appear in the [CSRC FIPS publications list](https://csrc.nist.gov/publications/fips) at all, which holds FIPS 203, 204 and 205 as final (2024-08-13). FN-DSA is a selected-and-named algorithm rather than a published standard. Verified against CSRC 2026-09-29.

### Advanced reading: what DRS still leaked

DRS was a later GGH-style signature scheme whose outputs lay in a fixed public
region. [Yu and Ducas (ASIACRYPT 2018)](https://doi.org/10.1007/978-3-030-03329-3_18)
showed that probabilities within the region could still depend on the secret.
Their security estimate concerned the first submitted parameter set. This
example explains why sharing the same set of possible outputs is weaker than
sharing the same distribution. The browser uses its own round-off and Gaussian
classroom models.

### Advanced reading: sharing a lattice trapdoor

[Bendlin, Krehbiel and Peikert, sections 1, 3 and 4 and Appendix A](https://web.eecs.umich.edu/~cpeikert/pubs/threshtrap.pdf)
describe threshold generation and discrete Gaussian sampling for GPV-style
constructions. The corruption threshold depends on the setup, communication
model and secret-sharing scheme. Noninteractive online sampling needs
prepared randomness for a bounded number of operations, obtained through
trusted setup or interactive offline precomputation. This browser's
single-party GGH exercises do not implement those protocols.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Acts 1 and 2 — the original construction.** Oded Goldreich, Shafi Goldwasser and Shai Halevi, “Public-Key Cryptosystems from Lattice Reduction Problems,” Lecture Notes in Computer Science (CRYPTO ’97), 1997, pp. 112–131. [doi:10.1007/bfb0052231](https://doi.org/10.1007/bfb0052231). The paper that proposed GGH, in which a short, nearly orthogonal private basis and a skewed public basis of one lattice form the trapdoor for encryption and signatures; Acts 1 and 2 rebuild its key pair, encryption and round-off decryption at classroom size, and Act 4 signs the same way.
- **Baseline — lattice reduction.** Arjen K. Lenstra, Hendrik W. Lenstra Jr. and László Lovász, “Factoring Polynomials with Rational Coefficients,” Mathematische Annalen 261(4), 1982, pp. 515–534. [doi:10.1007/bf01457454](https://doi.org/10.1007/bf01457454). The paper that introduced the LLL basis-reduction algorithm, as a step towards factoring polynomials: the Baseline runs this reduction on the public basis alone, and Act 3 runs it on the embedded residual problem.
- **Act 3 — Nguyen encryption break, Challenge.** Phong Nguyen, “Cryptanalysis of the Goldreich-Goldwasser-Halevi Cryptosystem from Crypto ’97,” Lecture Notes in Computer Science, 1999, pp. 288–304. [doi:10.1007/3-540-48405-1_18](https://doi.org/10.1007/3-540-48405-1_18). Act 3 — Nguyen encryption break: Section 3 derives the constant residue modulo twice sigma and the reduced-error problem used by the six-step encryption attack. Challenge: The challenge isolates the paper’s public congruence on fresh binary messages and verifies candidates by public re-encryption.
- **Act 4 — signature leakage.** Phong Q. Nguyen and Oded Regev, “Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures,” Lecture Notes in Computer Science, 2006, pp. 271–288. [doi:10.1007/11761679_17](https://doi.org/10.1007/11761679_17). Act 4 — signature leakage: The signature attack learns the parallelepiped distribution and separates a forgery-capable basis from an exact copy of the original basis.
- **Act 4 — signature leakage.** Phong Q. Nguyen, “A Note on the Security of NTRUSign,” IACR ePrint 2006/387, 2006. [Official source (no DOI)](https://eprint.iacr.org/2006/387). Act 4 — signature leakage: The note records the NTRUSign security boundary that the exhibit discusses separately from GGH encryption.
- **Act 4 — Gaussian signatures.** Craig Gentry, Chris Peikert and Vinod Vaikuntanathan, “Trapdoors for Hard Lattices and New Cryptographic Constructions,” Proceedings of the 40th Annual ACM Symposium on Theory of Computing (STOC 2008), 2008, pp. 197–206. [doi:10.1145/1374376.1374407](https://doi.org/10.1145/1374376.1374407). Hash-and-sign signatures that sample lattice points from a discrete Gaussian whose output distribution does not depend on the geometry of the secret basis: the property that Act 4’s Gaussian signatures test against the same parallelepiped attack, and the framework that Act 5 traces to Falcon.
- **Advanced reading — DRS.** Léo Ducas and Yang Yu, “Learning Strikes Again: The Case of the DRS Signature Scheme,” Journal of Cryptology 34(1), 2021, Article 1. [doi:10.1007/s00145-020-09366-9](https://doi.org/10.1007/s00145-020-09366-9). Advanced reading — DRS: The later DRS result shows that sharing a public output region does not by itself remove secret-dependent output probabilities.
- **Advanced reading — shared trapdoors.** Rikke Bendlin, Sara Krehbiel and Chris Peikert, “How to Share a Lattice Trapdoor: Threshold Protocols for Signatures and (H)IBE,” Lecture Notes in Computer Science, 2013, pp. 218–236. [doi:10.1007/978-3-642-38980-1_14](https://doi.org/10.1007/978-3-642-38980-1_14). Advanced reading — shared trapdoors: Sections 1, 3 and 4 describe threshold trapdoor generation and sampling, including the setup and precomputation assumptions named here.

<!-- END GENERATED FURTHER READING -->

## How to Run Locally

```sh
npm ci
npm run dev          # http://localhost:5173/crypto-lab-ggh-trapdoor/
```

```sh
npm run check        # the canonical gate: build, unit, claims, accessibility
```

Or individually:

```sh
npm run build        # tsc --noEmit && vite build
npm test             # Vitest unit + KAT suite, then the Python kit's tests
npm run test:python  # only the Python kit and its shared fixtures
npm run test:challenge # only the Challenge and reading browser tests
npm run test:a11y    # axe-core WCAG 2.1 A/AA gate against the production build
npm run test:claims  # the claims suite (does the page tell the truth?) and the Challenge browser tests
npm run evidence     # regenerate evidence/baseline.json from the real modules
npm run mutate       # prove the trust-boundary tests bite; non-zero if one survives
npm run test:challenge-mutations # Tier-A Challenge condition mutations
```

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Lattice Gentle](https://systemslibrarian.github.io/crypto-lab-lattice-gentle/)
- [LLL Break](https://systemslibrarian.github.io/crypto-lab-lll-break/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)
- [NTRU Classic](https://systemslibrarian.github.io/crypto-lab-ntru-classic/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- [Lattice Gentle](https://systemslibrarian.github.io/crypto-lab-lattice-gentle/) — lattices,
  SVP and CVP from zero. Start there if the words are new.
- [LLL Break](https://systemslibrarian.github.io/crypto-lab-lll-break/) — LLL itself, as the
  subject rather than as a step.
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/) — the Gaussian
  sampler that Act 5 contrasts against round-off signing.
- [NTRU Classic](https://systemslibrarian.github.io/crypto-lab-ntru-classic/) — the lattice
  scheme that survived, next to the one that did not.

## Build & Verify

Run `npm run check` for the production build, Vitest unit tests, Playwright claims tests,
native Python kit, shared Challenge/reading browser tests, and Playwright accessibility scans.
The current run contains **246 Vitest checks, 18 Python kit checks, 41 claims
browser checks, 6 Challenge/reading browser checks, and 3 full accessibility drives**
(desktop, 380 pixels, and the normative 320-pixel reflow width).

Every number quoted in this README is regenerated by `npm run evidence`, which recomputes it
from the real modules with fixed seeds and writes `evidence/baseline.json` along with the
commit SHA, Node version, platform and seed corpus. Its runtime is dominated by the
120-key-per-dimension I1 sample. Prose is not the source of truth here; that file is — with one
caveat the artifact states itself: the wall-clock fields (`ms`, `msP50`, `msP95`) and the
generation time are the only machine-dependent values in it, and a busy machine inflates them
several-fold, so the millisecond rows below were taken on an idle one.

A measured maximum is reported **with the sample size it was taken over**, because a maximum a
larger sample can exceed is not a bound. The I1 row above is the clearest case: the same harness
reports 1.6e4 at n=60 over 3 keys and 8.4e4 over 120, so the figure is cited as "max over N=120"
and the seeds that produced it live in the evidence file.

The unit suite covers the same-lattice proof (C1), the decryption bound as a two-sided
criterion with its tie case constructed explicitly (C2),
the mod-6 solve against brute force at small dimensions, LLL reducedness checked by
independently recomputing the Lovász and size-reduction conditions, Break 1 end to end at
n = 8/16/32 verified by re-encryption (C3), the negative case (C4), the fourth-moment formula
against Monte-Carlo, Break 2 recovery verified by **forgery against the real verifier** (C5),
the Gaussian negative case (C5′), and the HNF's canonicity — asserted, not claimed, by
computing `HNF(R)` and `HNF(U·R)` and requiring them identical.

The claims suite checks that the *page* tells the truth: every headline number is either
cross-checked against another value the page printed, or re-derived from the page's own
displayed inputs by a different route than the source takes. It also covers retirement (a new
key clears every stale verdict), the no-op guard (re-selecting the same value must *not*
retire a fresh verdict), the `[hidden]` cascade probe, and the §4.1d negative claim with its
evidence fixture.

The accessibility gate scans the **production build** for zero WCAG 2.1 A/AA violations across
18 driven states at two viewports, asserting axe's `incomplete` bucket as well as `violations`
and running the tag and rule sets as separate `analyze()` calls. It blocks the deploy.

### Mutation discipline, enforced rather than described

`npm run mutate` applies each mutation below to the **source**, requires the build to succeed,
requires the bundle hash to change, runs the owning test, requires it to **fail**, then
restores and confirms the hash returns to baseline. It exits non-zero if any mutation
survives.

| mutation | owning test | verdict |
|---|---|---|
| invert the I1 unimodular decision | `lattice.test.ts` | killed |
| widen the I2 half threshold | `lattice.test.ts` | killed |
| bypass Break 1's re-encryption check | `break1.test.ts` | killed |
| tolerate one rejected Break 2 forgery | `break2.test.ts` | killed |
| remove the verifier's finiteness guard | `verify.test.ts` | killed |
| score the fourth moment on training data | `break2.test.ts` | killed |

The Tier-A Python Challenge has a separate executable harness,
`npm run test:challenge-mutations`. It applies 22 deliberate mistakes to the game,
including a dimension small enough to search, the public/private basis boundary, the real
encryptor path, what info() reports, the binary alphabet and the answer length, exact message
equality, the public re-encryption check, budgets, the return schema, fresh crypto randomness
and the result titles and explanations. Every mutant must
change the production artifact and fail its named owning assertion; the machine receipt is
`mutation-evidence-challenge.json`.

The forgery-tolerance mutation **survived** the first run: every natural attack is
all-or-nothing, so nothing distinguished "the verifier accepted all of them" from "all but
one". The fix was a test that runs the attack with `forgeries: 1` against a candidate that
forges nothing, where the two rules diverge — not a weakening of the harness.

### Measured numbers, and one correction to the plan

Everything below was measured through this implementation, not estimated.

| Quantity | Measured |
|---|---|
| I1 largest intermediate value at n=60 | 8.4e4 against 2^53 — margin 1.1e11 (36.6 spare bits). Maximum over N=120 keys, seeds 60000–60119; `evidence/baseline.json` → `i1.measurement` records the procedure |
| I2 worst case for each sampled private basis, n=8→60 | Around 0.12, below the 0.5 guarantee threshold for those bases |
| I2 actual, public basis | median 1.3–5.2 — 2.7–10× over the ½ threshold; worst observed 12.7 |
| Candidate draws passing the mod-6 classroom filter | 13.0–17.9%, by sampled dimension |
| Break 1, whole attack at n=60 | 4.6 ms median (LLL 2.9 ms) |
| Break 1 shortest reduced row, honest | exactly √(n+1); tampered 3–4× larger, zero overlap in 1120 trials |
| Break 2 at n=8 / n=16 | recovers at 8,000 / 32,000 training signatures (16,000 / 64,000 observed); 20/20 forgeries accepted |
| `LLL(B)` alone, n=8→60 | recovers a basis as good as R on 12/12 keys; decrypts 60/60; 0.04–6.2 ms |
| Break 2 held-out `Σa⁴`, round-off vs Gaussian | ~1.00 vs ~0.006 |
| HNF at n=60 | 34 ms; transform coefficients reach 10^111 |

**The plan said this could be BigInt-free. It cannot.** Fraction-free (Bareiss) LLL carries
the leading principal minors of the Gram matrix, whose final value is `det(B)²` — that is
10^25.4 at **n=8**, the smallest dimension offered, and 10^227 at n=60. Break 1's centered
embedding doubles `B`, so its own largest pivot is another 2^2n up again: 2^875, or 10^263, at
n=60, measured per dimension in `src/attack/lll.ts`. `det(B)²` is a lattice invariant, so no
reduction makes it smaller. LLL here therefore uses floating-point Gram–Schmidt with exact
integer basis updates and a runtime `Number.isSafeInteger` guard, and BigInt is confined to
the HNF path. Everything else is Number-safe with the margins above.

## Performance

Break 1 runs on the main thread: 4.6 ms at n=60, well inside one animation frame. Break 2's
descent runs in a **Web Worker** — it is the part that blocks, at ~2.1 s for n=16 — and posts
progress once per restart, which is what drives the live counter. The worker is instantiated as
`new Worker(new URL('./break2.worker.ts', import.meta.url), { type: 'module' })`, the only form
Vite rewrites into a base-prefixed chunk under a GitHub Pages project subpath.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
