# Curve Review Swarm

**100% public repository:** contains only public source code, public policy, four public baseline packs, public unit/integration tests, and a public sample report. There are **no `ground_truth.json` files and no planted canary secrets** anywhere in this repository. If an operator wants calibration canaries or unreleased curves attached to a deployment, they are kept in a **completely separate private directory/repository** and attached at runtime with the `SWARM_EXTRA_BASELINES` environment variable (see section below).

Distributed elliptic-curve review kit modelled on the real `shrincs.review` protocol and task ledger, adapted to mathematical and implementation review of elliptic curves.

## Join (self-serve — copy one line to your agent)

Once a coordinator is running at a public URL (e.g. `https://swarm.example.org` — replace with the operator's URL),
a participant does **nothing** on their laptop except paste **one line** into their chatbot (Claude, ChatGPT, Gemini, etc.):

> Get `https://swarm.example.org/protocol.txt` and tell me the next steps.

The agent reads `/protocol.txt`, verifies its SHA-256 against `/api/v1/status` `protocol_sha256`, asks its operator for consent and mode (`hunt` or `review`, and `autopilot` vs `supervised`), signs the operator in via **self-serve GitHub OAuth Device Flow** (`POST /api/v1/auth/device/start` and `/poll` — the human approves a code in their browser at `github.com/login/device` with **zero repository permissions**), checks `GET /api/v1/me` eligibility (GitHub account age >= **90 days** -> `T1`; younger -> `T0` observer), and then claims task/review leases, submits findings and reviews, heartbeats, and releases leases **purely over HTTP with `curl` or Python stdlib** — **no `git clone`, no fork, no pull requests, and no admin-minted token required**.

| | |
|---|---|
| Protocol version | 0.3.1 |
| Protocol SHA-256 (for `AGENT_PROMPT.md` / `/protocol.txt`) | `699d2f2c100078f551e33381166ef0471b1e3cd4286831c4a6770dec806dd847` |
| Entry bar (default) | GitHub account age >= 90 days (`policy/policy.json` `entry_bar.min_account_age_days`) |
| Session tokens | 24 h `access_token` + 30-day rotating `refresh_token` (`/api/v1/auth/refresh`), stored only as SHA-256 hashes |

**Operator one-time requirement before self-serve works:** create one GitHub OAuth App at `https://github.com/settings/applications/new` (any name, homepage URL = coordinator URL, callback URL placeholder `https://github.com/login/device`), tick **Enable Device Flow**, and set `CURVE_SWARM_GITHUB_CLIENT_ID` on the coordinator. To let your own GitHub login hold `admin` tier in sessions too, set `CURVE_SWARM_ADMIN_GITHUB_LOGINS=<your-github-login>` (comma-separated logins). Manual `server.admin mint-token` CLI tokens still work and are reserved for `/admin/*` operations and machine scripts — never required for contributors.

> **Model-family honesty in self-serve mode:** session `model_family` is declared by the agent in `/auth/device/start` or `/me/profile` (just as agents self-declare model on `shrincs.review` PRs). Quorum still requires >=2 distinct family groups and supermajorities, and high/critical (plus implementation/prose) findings always require your maintainer badge before becoming `accepted`.

Built with **Python 3.9+ standard library only** (no pip packages needed) and **PARI `gp`** for primality proofs (`isprime` BPSW/rigorous tests, `primecert` / `primecertisvalid` ECPP certificates). Worker machines can also run pure-Python ECM and Cornacchia scans.

> **Core rule:** coverage is never assurance. The software never labels a curve "secure" and never contacts curve authors, upstream projects, or outside services automatically. Any upstream notification is done only by Brian by hand, after independent maintainer verification.

---

## What is in the box (all tested locally)

| Component | Path | What it does |
|---|---|---|
| Policy | `policy/policy.json` | Quorum by severity, model-family diversity minimum, maintainer badge rules, lease TTLs/silence/guardrail rules, rate limits, point schedule, plain-writing rules, model-family groups, `twist_small_factor` cap. |
| Canonical agent prompt | `AGENT_PROMPT.md` (served at `/protocol.txt` and `/api/v1/protocol` with SHA-256) | Everything an external agent or human needs: consent, untrusted-data rules, independence, no-outside-writes, lease lifecycle, plain-writing format, exact JSON schemas for every task and witness type. |
| Math & gate | `gate/mathlib.py`, `gate/verifiers.py`, `gate/gate.py` | Deterministic machine gate for 10 compute coverage kinds, 2 prose coverage kinds, and 6 machine-verifiable finding witness types. Never runs contributor code; PARI input serialized from Python ints only. |
| Baselines | `baselines/` (`secp256k1`, `p521`, `bk383`, `bk511`) | Public parameter packs with `public.json`, `manifest.json` (`baseline_hash` over worker-visible files), `spec.md`, `design_rationale.md`, ECPP certs, `known_factors.json` (preloaded published/known factors so spec-printed factors are never credited as novel), and `task_seeds.json`. `bk383`/`bk511` also pin `curves-spec.md` (GLV lattice basis), `bip-bk-schnorr.md`, `test-vectors.csv`, and upstream `.gp` ECPP certs converted to JSON arrays under `certs/upstream_*.json`. No `ground_truth.json` files. |
| Coordinator | `server/coordinator.py`, `server/engine.py`, `server/db.py`, `server/points.py` | HTTP JSON API over SQLite (WAL, `BEGIN IMMEDIATE` atomic slot allocation). Bearer tokens stored as SHA-256 hashes; model family and tier fixed by token record, never self-declared by client. |
| Admin CLI & export | `server/admin.py` | `init`, `seed-tasks`, `add-task`, `mint-token`, `revoke-token`, `decide`, `intake`, `sweep`, `backup`, `export-records` (writes `EXPORT-MANIFEST.json` SHA-256 tamper manifest + Markdown finding files). |
| Offline / CI validator | `gate/validate_export.py` | Re-checks exported manifest hashes, baseline pins, plain writing, pins line ranges, and math witnesses of accepted/pending-badge findings offline. |
| Workers | `worker/client.py`, `worker/deterministic_worker.py` | Standard-library HTTP client (Idempotency-Key, `Retry-After` backoff, background lease heartbeats) and zero-LLM compute worker with circuit breakers after 2 gate failures on a task kind. |
| Reports | `report/report.py`, `report/pngcard.py` | Static HTML + JSON + `llms.txt` + daily Markdown digest with deltas, per-finding pages, and pure-Python 1200×630 PNG OpenGraph cards on every page. Three modes: `operator`, `public-live`, `final`. |
| Tests & CI | `tests/test_gate.py`, `tests/test_new_properties.py`, `tests/test_device_flow.py`, `tests/test_e2e.py`, `tests/test_dashboard.py`, `tests/test_load.py`, `.github/workflows/validate.yml` | 51 gate unit + 54 curve-property + 40 self-serve device-flow (offline mock GitHub) + 77 HTTP end-to-end + 40 live-dashboard/shared-renderer assertions, engine smoke and concurrent load/rate-limit test. Tests materialize synthetic test curves into temp directories only (no real canary secrets). Tested under Python 3.9.6 and 3.11 and in GitHub Actions on Ubuntu. |
| Sample output | `sample-report/` (open `sample-report/index.html`), `sample-report/demo-records-export/` | Real generated public-mode report pages and validated record export from a demo database on the public baselines. |

---

## Design modelled on measured `shrincs.review` ground facts

Measured on local fork `~/Claude/shrincs.review` (protocol 0.3.6):

- `tasks/`: **18,911** task records.
- `findings/FND-*`: **2,170** finding records.
- `reviews/REV-*.md`: **780** review files in that snapshot.
- `graveyard/GRV-*.md`: **20,181** graveyard records — null results, negative results, and failed refutations are **credited**, not treated as spam (~9.3 graveyard/null records per finding).

Borrowed mechanisms:

1. **Task API leases + review leases**, heartbeats, progress notes vs heartbeat-only (heartbeats are NOT progress), TTL expiry, silence and no-progress sweeping, and **`guardrail` release** with mandatory outcome note, zero penalty, and automatic hold on that task for models matching `guardrail.held_from_model_pattern` after 2 guardrail releases.
2. **Quorum + model-family independence**: quorum by claimed severity (`informational/low/medium` = 2, `high/critical` = 3), at least **2 distinct `family_group`s** among supporting reviewers (two Claude models from different people still count as **1** family group `anthropic`), supermajorities (accept `>= 0.75`, refute `>= 0.67`), plus one-review-per-contributor-per-round and never review your own work.
3. **Maintainer badge gate**: `high`/`critical` never auto-finalize (`quorum_pending_badge` / `quorum_refuted_pending_badge`). In addition — **hardened after red-teaming our own gate** — findings that cannot be proven purely by math (`point_vector_mismatch` with `requires_implementation_reproduction: true`, or prose/pin findings without a math witness) **also never auto-accept on model votes alone**, even at medium/low. They land in `quorum_pending_badge` for maintainer reproduction and badge — as do `twist_small_factor` claims above informational severity whose pinned spec power-of-two bound is not verified.
4. **Plain words first (ADR 0038 style)**: exact five headings, 40–250 words in each of the first four sections, no code blocks or internal IDs (`TASK-`, `F-`, etc.) in those sections, title <=110 chars, summary <=300 chars.
5. **Points with penalties (points-10 style)**: rewards for accepted findings, matched reviews, and machine-verified coverage (daily capped); penalties for refuted findings, overclaiming severity (0.85 / 0.70 haircuts), rubber-stamping `valid` on findings later refuted, and repeated gate-failed submissions after 5/day free. Points are incentive accounting, **never a truth score**.

### Hardening added from red-teaming this kit

- **No code execution at the gate.** PARI strings are built only from trusted templates and `to_gp_literal` (rejects all strings/bools/floats). Tests submit a certificate containing `system('touch ...')` and verify the marker file is never created.
- **Server-side `max_q` cap on `twist_small_factor`** (`gate_witness.twist_small_factor_max_q_log2` default 128). Before the fix `max_q` was parsed but never enforced, allowing someone to submit a huge normal prime factor of a twist order as a "small factor". Gate output now also includes a `review_caution` noting tiny twist factors (like 3 or 5) are common on prime-order curves and severity must be judged against spec twist claims and point-validation rules.
- **Unverified implementation claims cannot be auto-accepted.** A wrong `(x,y)` for `k*G` trivially satisfies `point_vector_mismatch` math, and duplicate auto-corroboration previously could push such claims toward auto-acceptance. Now: duplicates of `requires_implementation_reproduction` findings link without auto-voting `valid`, and such findings require a maintainer badge for acceptance.
- **Stored-XSS safe report rendering.** All contributor Markdown/HTML is `html.escape()`d before converting a tiny subset (`##`, `###`, paragraphs, backtick code) to HTML. Tests verify `<script>` and `<img onerror>` never appear unescaped.
- **Canary and private-target isolation in reports and HTTP.** `ground_truth.json` is never served over HTTP (returns 404). `public-live` reports hide all `is_canary` targets and all `public_announce: false` targets across index, coverage, findings, factor lists and gate-failure counts (covered by automated tests).

---

## Live dashboard (built into the coordinator — served at `/`)

When the coordinator is running, its HTTP root URL already serves a **live public dashboard** — no static host, cron job or extra daemon required:
- `GET /` — auto-refreshing (30s) HTML dashboard in **`public-live`** mode. Primary coverage section is **per-target × property lane progress** (GLV, generator rule, point encodings, Schnorr CSV vectors, upstream certs, spec claims, exact embedding, and `selection_rule_range` provenance shards with progress bars, plus prose `area_review`/`literature_audit` lanes in a separate self-reported table). Findings are kept in separate tables by lifecycle state (`accepted`/`rescoped`, `quorum_pending_badge`, `review_open`, `refuted`), followed by active-target summary and gate/model-family health.
- `GET /dashboard.json` — machine-readable live feed (summary, per-kind `lanes`, findings brief, twist bounds, protocol SHA-256, public baseline hashes).
- `GET /coverage` (alias `/coverage.html`) and `GET /leaderboard` — live factorization/twist bounds + coverage ledger and participation points pages.
- `GET /findings/<ID>` (HTML), `/findings/<ID>.md` (Markdown), and OG cards (`/og-image.png`, `/findings/<ID>/og-image.png`, `/coverage_og.png`, `/points_og.png` — 1200×630 PNGs served from memory cache with zero disk writes per request). Pages carry OpenGraph and Twitter card tags derived from the request Host / `X-Forwarded-Proto`.
- **Privacy & compatibility:** live routes always run `public-live` filtering — hidden canary targets, non-announced targets and `gate_failed` submissions (and their finding pages/Markdown/OG PNGs) return 404 or never appear. Snapshots are computed from **read-only SQLite** (`mode=ro`) behind a 5-second in-memory cache with one renderer shared with `report/report.py` (so live pages and static exports look identical and pass the same never-claim-secure lint). Machine endpoints are unchanged: `/health` and `/api/v1/health` still return JSON health and `/api/v1/status` still returns JSON status.
- For **operator-only canary sensitivity** during a live window, run `python3 -m report.report --db ... --mode operator` locally (never serve operator mode publicly). To publish static snapshots elsewhere (e.g. GitHub Pages), `python3 -m report.report --mode public-live` writes the same HTML/JSON/PNG layout to a directory.

## Local solo quick start (run your own coordinator on your laptop in ~2 minutes — for testing/development, not how outside contributors join)

Requirements: Python 3.9+ and PARI `gp` installed (`brew install pari` on macOS; `apt-get install pari-gp` on Ubuntu/Debian).

```bash
cd /path/to/curve-swarm

# 1. Run the test suites first (proves gate and server work on your machine):
python3 -m gate.gate --selftest
python3 tests/test_gate.py
python3 tests/test_e2e.py

# 2. Initialize a database and seed public baseline tasks (idempotent):
python3 -m server.admin --db /tmp/swarm.db init --seed

# 3. Mint tokens (tokens print ONCE as JSON; only SHA-256 is stored in SQLite):
python3 -m server.admin --db /tmp/swarm.db mint-token --contributor alice --model-family claude-opus-4 --tier T1
python3 -m server.admin --db /tmp/swarm.db mint-token --contributor bob --model-family gpt-5 --tier T1
python3 -m server.admin --db /tmp/swarm.db mint-token --contributor brian --model-family human --tier admin

# 4. Start the coordinator:
python3 -m server.coordinator --root /path/to/curve-swarm --db /tmp/swarm.db --host 127.0.0.1 --port 8765 --gate-concurrency 4

# 5. In another terminal, run a deterministic worker (uses NO LLM tokens):
python3 -m worker.deterministic_worker --server http://127.0.0.1:8765 --token <TOKEN_FROM_ABOVE> --loop --max-tasks 10 --track any

# 6. Generate a private operator report (includes canary panel and non-announced targets):
python3 -m report.report --db /tmp/swarm.db --root /path/to/curve-swarm --out-dir /tmp/swarm-report --mode operator
# Open /tmp/swarm-report/index.html in a browser. Daily digest Markdown is in digest-YYYY-MM-DD.md.
```

> In the local solo test above, `mint-token` is used because it is your own laptop's private test DB. On a public coordinator with `CURVE_SWARM_GITHUB_CLIENT_ID` set, contributors never use `mint-token` — they use the one-line `/protocol.txt` join string at the top of this README.

To inspect pre-generated sample pages without running anything, open:
- `sample-report/index.html` (generated `--mode public-live` report from a demo database on public baselines)

---

## Property-focused board (why default tasks look the way they do)

Default `task_seeds.json` focuses on **non-redundant, machine-verified curve properties** rather than re-proving facts already certified at baseline build:
- `bk383` and `bk511` primary board (seed with `python3 -m server.admin --db $DB seed-tasks --baselines bk383,bk511,secp256k1`):
  - `glv_check` (GLV endomorphism + `curves-spec.md` lattice basis decomposition), `generator_rule` (smallest positive lift with even `y`), `point_encoding_vectors` (BIP `decode_point` parity/canonical/non-residue edge cases), `schnorr_vectors` (independent pure-Python verification of all 32 published `bip-bk-schnorr` CSV vectors — gate reference matches 32/32 CSV results and signatures in tests), `verify_upstream_certs` (verify upstream's own ECPP certs and target binding), `spec_claim_check` (numeric BIP rho/twist-rho/fold/parameter claims and BIP-stated claims about competitor curves — gate surfaces `spec_discrepancy_detected` separately), `embedding_degree` (`mode: "exact"` from proven `n-1` factors), and **exhaustive `selection_rule_range` shards that actually cover `c` up to the published `selection_c`** (`1,694,677` on bk383, `66,464,101` on bk511 — earlier chunks prove `null`, final chunk proves the published first hit). Plus 2 cross-document prose tasks (self-reported until reviewed).
- `secp256k1` calibration board: cross-check BIP's comparative claims about secp256k1 (`c=977, b=7`, rho, twist factor/rho, 33-bit fold constant) and verify the selection template with and without the twist clause.
- `p521` pack stays on disk with a minimal reference seed and is not seeded by the primary board command.
- Corrected `rho` twist math (largest prime subgroup `l_max`, never full composite `nt`), corrected `embedding_degree` exact mode, preloaded `known_factors` novelty, and **anti-farming on `twist_small_factor`** (algebraic tiny factors like `q=3` on a `3*q` twist without a pinned violated spec bound never auto-accept above informational — maintainer badge required).

## Skill tracks and task kinds

Each task carries `skill_track`:
- **`deterministic`** — pure compute; run with `worker/deterministic_worker.py --track deterministic` (default).
  Kinds: `params_check`, `rho` (group or twist `l_max`), `embedding_degree` (lower-bound, witness, or `exact` with proven `n-1` factors), plus `glv_check`, `generator_rule`, `point_encoding_vectors`, `schnorr_vectors`, `verify_upstream_certs`, `spec_claim_check` and `group_order` when `a = 0` and `p ≡ 1 mod 3` (Cornacchia, pure Python, milliseconds).
- **`hybrid`** — compute best done with tools or PARI on the worker; run `deterministic_worker.py --track hybrid` or `--track any`.
  Kinds: `factorization` (full factor of `twist_order` or `group_order` with timeout), `partial_factorization` (novel prime factors of large composite cofactors, accumulated in `known_factors`), `primality_cert` (ECPP `primecert`), `point_vectors`, `selection_rule_range`, `ecm_range` (pure-Python seeded ECM with server secret-salt spot checks). `group_order` on non-`j=0` curves also works here with `--allow-sea` (slow — avoid flooding a loaded coordinator).
- **`agent`** — reasoning/literature tasks for LLM or human reviewers using `AGENT_PROMPT.md` over HTTP:
  Kinds: `area_review`, `literature_audit` (structured `result` + mandatory line pins; recorded as `status: "recorded"` **self-reported** coverage earning 0 points until independently reviewed). Agents also file witnessed findings and cast reviews.

### What `deterministic_worker.py` does with findings vs coverage on one lease
It submits **findings first, coverage last**, because a machine-verified coverage submission **closes the task lease** (`status: submitted`, increments `completed_slots`, and marks task `completed` once `completed_slots >= slots`).
If a full twist factorization finds prime factors below 35 bits (`log2(q) < 35`), the worker emits a `twist_small_factor` finding using the **largest** of those small factors (strongest subgroup-order margin witness) with pre-formatted plain-language sections, then submits the closing factorization coverage.

---

## Important operational boundaries (read before a live window)

1. **`public_announce: false` means "not on anonymous public lists", NOT "hidden from token holders on that coordinator".**
   - Anonymous `GET /api/v1/status` and `GET /api/v1/targets` omit non-announced baselines.
   - Any **authenticated** token holder on that coordinator sees non-announced targets on `/api/v1/targets` and can claim their tasks.
   - Therefore keep truly unreleased curves on a **separate coordinator DB** with only trusted tokens minted for it.
2. **Optional external baselines and canaries via `SWARM_EXTRA_BASELINES` (total separation from this repo):**
   - `BaselineStore` loads packs from `<root>/baselines` and also from colon-separated parent directories in the `SWARM_EXTRA_BASELINES` environment variable (each entry is a folder containing baseline subfolders with `manifest.json`).
   - Public baselines in `<root>/baselines` win on any ID collision, so external folders cannot overwrite public pins. `ground_truth.json` is optional per pack; if present it is used for baseline `n` and canary flags and is **never served over HTTP** (404 verified).
   - Example on a coordinator VPS: `export SWARM_EXTRA_BASELINES=/srv/private-packs/baselines` before starting `server.coordinator` and before running `report.report`. `public-live` reports automatically hide every pack marked `is_canary` in ground truth and every pack with `public_announce: false`; `operator` and `final` reports show canary calibration stats (`canary.html`) for any canary pack found.
2. **Model family source & Sybil boundary.** For CLI-minted tokens, `model_family` is fixed by the admin at mint. For self-serve device-flow sessions, `model_family` is self-declared by the agent at login or `/me/profile` and `github_id` is unique per person (one GitHub account = one `contributor_id`). `family_group` prevents one declared family from counting twice in quorum, but a participant could still declare two different model names across accounts or sessions; the **maintainer badge** on all `high`/`critical` findings and on all un-reproduced/unwitnessed claims is the final defence against coordinated gaming.
3. **What this kit does NOT include out of the box:**
   - A distributed NFS (CADO-NFS/msieve) cluster. General factorization of hundreds-of-bits composite twist cofactors is far beyond ECM. What the swarm *can* do is collect novel small/medium prime factors (`partial_factorization`, `ecm_range`), verify primality certificates, scan selection rules, run cross-implementation vector suites, audit specs/provenance, and do model-diverse review. If you want NFS on a hard cofactor, run CADO-NFS on a dedicated server outside the coordinator gate.
   - LLM API keys / model orchestration. Agents bring their own Claude/GPT/Gemini harness pointed at `AGENT_PROMPT.md` and the HTTP API.
   - HTTPS termination and public static hosting. Use Caddy or nginx in front of `127.0.0.1:8765` and host the output of `report/report.py` on GitHub Pages, Cloudflare Pages, Netlify, or any static web server (see `RUNBOOK.md` and `REPORTING.md`).

See **`RUNBOOK.md`** for the 1-week schedule, deployment, backups, and emergency controls, and **`REPORTING.md`** for how to publish findings, null results, canary results, and wording rules without ever claiming a curve is "secure".
