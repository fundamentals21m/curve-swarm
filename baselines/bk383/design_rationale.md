# Design rationale — bk383 (rbitcoin bip-bk-curves draft)

This baseline pack is pinned by SHA-256 hashes in `manifest.json`. `spec.md` and `public.json` are worker-visible pin files. `ground_truth.json` is coordinator-only and never served on public endpoints.

## Selection / generation rule (as stated by source)
Seedless selection rule in bip-bk-curves: smallest c with p = 2^383 - c prime and p = 7 mod 12, then smallest b with n prime, n < p and quadratic twist 3*q with q prime; G = smallest positive x lift with even y. BIP section Selection rule.

## Source provenance
- Source URL: https://raw.githubusercontent.com/rbitcoin-org/bips/34a2b50a60d1cbdff20f120c77f3efe4de659484/bip-bk-curves.md
- Commit / revision: 34a2b50a60d1cbdff20f120c77f3efe4de659484
- Source file SHA-256: fea6e03ced8e6cbe5d3547312eabc6b510ced2a686e887b5c80695ca6bd3c4ec

## How could a weakness be hidden here?
Reviewers should ask (CAESAR-style rationale review, adapted to curves):
1. Does the generator rule or seed give the designer enough degrees of freedom to search for rare weak properties (small twist factors, smooth sextic twists, small embedding degree, small CM discriminant)? Count how many candidates the rule scans.
2. Is the base point `G` derived by a stated deterministic rule from public data, or chosen separately? If chosen separately, its selection freedom is unexplained.
3. Are non-prime subgroup orders or other twist classes excluded by the specification, or only the main quadratic twist? What does a protocol relying on x-only ladders vs uncompressed point validation expose?
4. Are parameter relations (`n < p`, cofactor `h`, GLV `beta/lambda`, field reduction constant) claimed to hold in the spec and verified independently?

## BIP pinned source
`spec.md` is the complete `bip-bk-curves.md` at commit `34a2b50a60d1cbdff20f120c77f3efe4de659484`, SHA-256 `fea6e03ced8e6cbe5d3547312eabc6b510ced2a686e887b5c80695ca6bd3c4ec`.

## Known open/valuable audit surfaces for bk383
- Six sextic twists exist because `j = 0` (`a = 0`): the quadratic twist is `3*q` with `q` prime, but the OTHER sextic twists have partial factorizations listed in research notes and smooth cofactors -> invalid-curve / x-only ladder exposure questions.
- `n - 1` factorization and exact embedding degree: embedding degree checks and factorization of `n - 1`.
- GLV structure (`beta`, `lambda`, `D = -3`): rho with automorphisms vs SafeCurves convention (state formula explicitly).
- Selection rule has no seed (`p = 2^383 - c` scan): reproduce first-hit chunks with gate re-verification (`selection_rule_range` tasks added for chunks).


## Statement
The baseline packager records published or research parameters as data. Inclusion in a baseline is not an endorsement of the curve's design or security.
