# Design rationale — NIST P-521 (secp521r1)

This baseline pack is pinned by SHA-256 hashes in `manifest.json`. `spec.md` and `public.json` are worker-visible pin files. `ground_truth.json` is coordinator-only and never served on public endpoints.

## Selection / generation rule (as stated by source)
NIST SP 800-186 C.3.1 SHA-1 from seed D09E8800291CB85396CC6717393284AAA0DA64BA (b smaller root of -27/c). Anthropic (2026-10-16) reproduced seed as lrand48 candidate 1136 of srand48(871002724) (1997-08-08 01:12:04 UTC). Base point G origin not stated in SP 800-186.

## Source provenance
- Source URL: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf
- Commit / revision: SP 800-186 (Feb 2023)
- Source file SHA-256: NIST official PDF

## How could a weakness be hidden here?
Reviewers should ask (CAESAR-style rationale review, adapted to curves):
1. Does the generator rule or seed give the designer enough degrees of freedom to search for rare weak properties (small twist factors, smooth sextic twists, small embedding degree, small CM discriminant)? Count how many candidates the rule scans.
2. Is the base point `G` derived by a stated deterministic rule from public data, or chosen separately? If chosen separately, its selection freedom is unexplained.
3. Are non-prime subgroup orders or other twist classes excluded by the specification, or only the main quadratic twist? What does a protocol relying on x-only ladders vs uncompressed point validation expose?
4. Are parameter relations (`n < p`, cofactor `h`, GLV `beta/lambda`, field reduction constant) claimed to hold in the spec and verified independently?

## P-521 provenance notes (verified for this baseline)
- Seed expansion uses SHA-1 (SP 800-186 C.3.2): v=3, w=40; `b` is the smaller of the two square roots of `-27/c` mod p.
- Anthropic's Oct 16, 2026 reproduction (candidate 1,136 of `srand48(871002724)`, byte slice `lrand48() >> 23` which equals `state >> 40`) is verified in reproduction scripts.
- Base point `G` has NO published generation seed or rule in SP 800-186 (C.2.1.1 only says select a base point of order n). Smallest-x point on curve is `x = 0`, not `G`.
- Quadratic twist has smooth cofactor `5*7*69697531*635884237` (~60.43 bits) and 461-bit prime cofactor; twist rho is ~2^230.1 vs main rho ~2^260.3.


## Statement
The baseline packager records published or research parameters as data. Inclusion in a baseline is not an endorsement of the curve's design or security.
