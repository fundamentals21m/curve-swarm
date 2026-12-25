# Design rationale — secp256k1 (Bitcoin reference control curve)

This baseline pack is pinned by SHA-256 hashes in `manifest.json`. `spec.md` and `public.json` are worker-visible pin files. `ground_truth.json` is coordinator-only and never served on public endpoints.

## Selection / generation rule (as stated by source)
Bitcoin's curve (a=0, b=7, GLV j=0 curve over 2^256 - 2^32 - 977; SEC 2 published parameters, no hash seed for b or G).

## Source provenance
- Source URL: https://www.secg.org/sec2-v2.pdf
- Commit / revision: SEC 2 (published)
- Source file SHA-256: see local public.json params verified by SEA and PARI

## How could a weakness be hidden here?
Reviewers should ask (CAESAR-style rationale review, adapted to curves):
1. Does the generator rule or seed give the designer enough degrees of freedom to search for rare weak properties (small twist factors, smooth sextic twists, small embedding degree, small CM discriminant)? Count how many candidates the rule scans.
2. Is the base point `G` derived by a stated deterministic rule from public data, or chosen separately? If chosen separately, its selection freedom is unexplained.
3. Are non-prime subgroup orders or other twist classes excluded by the specification, or only the main quadratic twist? What does a protocol relying on x-only ladders vs uncompressed point validation expose?
4. Are parameter relations (`n < p`, cofactor `h`, GLV `beta/lambda`, field reduction constant) claimed to hold in the spec and verified independently?

Control baseline: ground-truth answers are well known; use to calibrate worker honesty and gate correctness.

## Statement
The baseline packager records published or research parameters as data. Inclusion in a baseline is not an endorsement of the curve's design or security.
