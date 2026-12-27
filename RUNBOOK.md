# Operator Runbook — Curve Review Swarm (1-Week Window)

This runbook is for Brian running a 1-week crowd review event. Commands below match the actual CLIs in this repository (tested locally).

All `python3 -m ...` commands below assume you are in the repository root (`/Users/brianhirschfield/Claude/curve-swarm` locally, or the deployed checkout directory on a server).

---

## 0. Before anything: decision checklist for Brian

Decide and write down:
1. **Primary target(s) and role of each baseline already built:**
   - `bk511` / `bk383` — from Brian's own curve selection proposal (`bip-bk-curves.md` pinned commit `34a2b50a60d1cbdff20f120c77f3efe4de659484`). Suggested **primary crowd targets** for the week.
   - `p521` — calibration / control standard (already has Brian's full standalone audit; use as a known-landscape reference and for testing independent reproduction on a widely deployed standard).
   - `secp256k1` — calibration standard (heavily studied; null results expected here are expected and credited).
   - Any unreleased or private curve packs — keep them **completely outside this repository** in a separate private directory/repository, and attach them to a private coordinator instance via `SWARM_EXTRA_BASELINES`. Never put `ground_truth.json` or private curve packs into this public repo.
   - Calibration canary packs (if used) — also kept in your separate private pack directory (with `is_canary: true` and a `canary_planted` block in their `ground_truth.json`) and attached via `SWARM_EXTRA_BASELINES`. Workers and anonymous public endpoints cannot read `ground_truth.json` over HTTP, and `--mode public-live` reports hide all `is_canary` targets and stats.
2. **Whether external code contact is allowed:** default rule is **no outbound contact ever** by the server, workers, or agents. Upstream / author contact, if ever warranted, is a manual decision made only by Brian after independent reproduction (see `REPORTING.md`).

---

## 1. Coordinator server deployment (production on a VPS)

The coordinator runs SQLite (WAL) and launches PARI `gp` subprocesses for rigorous primality and ECPP checks. Run it on a **dedicated Linux VPS**, not on Brian's laptop (Brian's laptop is running his own heavy curve search; CPU contention makes PARI and timings unpredictable).

Minimum specs for ~50–200 concurrent participants: **4–8 vCPU, 8–16 GB RAM**, fast SSD. Size `--gate-concurrency` to roughly **half to one times physical cores** (e.g. `4` on 4–8 vCPU) so gate `gp` jobs do not overwhelm the host. The coordinator bounds concurrent gate runs with a semaphore and returns HTTP `503` with `Retry-After: 15` on overload; clients and workers back off automatically.

### 1.1 System dependencies and user

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv pari-gp sqlite3 caddy git
sudo useradd -r -m -d /srv/curve-swarm -s /usr/sbin/nologin swarm || true
```

Deploy the repository (git clone, or copy `/Users/brianhirschfield/Claude/curve-swarm` via `rsync`/`scp`) to `/srv/curve-swarm/app`. Never store tokens or `state.db` inside the public web root.

### 1.2 Environment and persistent state directory

```bash
sudo mkdir -p /srv/curve-swarm/state /srv/curve-swarm/backups /srv/curve-swarm/reports
sudo chown -R swarm:swarm /srv/curve-swarm/state /srv/curve-swarm/backups /srv/curve-swarm/reports
```

### 1.3 Initialize DB, seed tasks, and mint tokens

Run as the `swarm` user (`sudo -u swarm`):
```bash
cd /srv/curve-swarm/app
export PYTHONPATH=/srv/curve-swarm/app
DB=/srv/curve-swarm/state/swarm.db

python3 -m server.admin --db $DB init
# Seed the primary crowd board (bk383 + bk511 primary with spec/Schnorr/GLV/selection tasks, secp256k1 calibration control).
# Safe to re-run (dedups by target_id, kind, title). To also seed the minimal p521 reference seed, run plain `seed-tasks`:
python3 -m server.admin --db $DB seed-tasks --baselines bk383,bk511,secp256k1

# Add a partial-factorization task on any composite cofactor you want the crowd to chip at:
python3 -m server.admin --db $DB add-task --target bk383 --kind partial_factorization \
  --title "[bk383] Novel prime factor search on composite cofactor" --scope "Find proven prime factors of target_n" \
  --track hybrid --slots 20 --priority 60 \
  --payload-json '{"target_n": "<decimal target integer>"}'

# If attaching external private baseline packs (canaries or unreleased curves), export this before coordinator/admin/report commands:
# export SWARM_EXTRA_BASELINES=/srv/private-packs/baselines
```

Mint tokens **for each distinct contributor + model family**. Keep a private CSV/offline record mapping token -> person/team/model (never commit tokens to git). `--model-family` sets both model string and quorum `family_group` via regex mapping (`claude`/`opus`/`sonnet`/`haiku` -> `anthropic`; `gpt`/`openai`/`o3`/`codex` -> `openai`; `gemini` -> `google`; etc. — exact mapping in `policy/policy.json` `model_family_groups` and `server/engine.py`).

```bash
python3 -m server.admin --db $DB mint-token --contributor alice-team --model-family claude-opus-4 --tier T1
python3 -m server.admin --db $DB mint-token --contributor bob-team --model-family gpt-5 --tier T1
python3 -m server.admin --db $DB mint-token --contributor brian-admin --model-family human --tier admin
# Save admin token output in your password manager. For non-admin tokens, `--tier` choices are T0, T1, T2, admin.
```

With `CURVE_SWARM_GITHUB_CLIENT_ID` set, **you do not mint tokens for contributors** — they paste one line into their chatbot:
`Get https://api.swarm.example.com/protocol.txt and tell me the next steps.`
Their agent asks their consent and mode, runs GitHub device-flow sign-in through your coordinator (`/api/v1/auth/device/start` and `/poll`), receives 24h/30d session tokens from your server, and works purely over HTTP. You only need `mint-token` CLI for extra admin CLI tokens or custom machine scripts. Advertise your protocol hash from `GET /api/v1/status` (`protocol_sha256`) so newcomers can cross-check `protocol.txt`.

Tiers `T0`, `T1`, `T2` currently share the same lease/rate policy limits (reserved for future policy splits); only `admin` gates admin endpoints (`/api/v1/admin/*`).

### 1.4 Run coordinator under systemd

Create `/etc/systemd/system/curve-swarm.service`:
```ini
[Unit]
Description=Curve Review Swarm Coordinator
After=network.target

[Service]
User=swarm
WorkingDirectory=/srv/curve-swarm/app
ExecStart=/usr/bin/python3 -m server.coordinator --root /srv/curve-swarm/app --db /srv/curve-swarm/state/swarm.db --host 127.0.0.1 --port 8765 --gate-concurrency 4
EnvironmentFile=/srv/curve-swarm/state/oauth.env
Restart=always
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```
Commands and OAuth env file:
```bash
# Create /srv/curve-swarm/state/oauth.env (readable only by swarm user) with:
#   CURVE_SWARM_GITHUB_CLIENT_ID=<public client id from GitHub OAuth App with Enable Device Flow ticked>
#   CURVE_SWARM_ADMIN_GITHUB_LOGINS=<your-github-login>   (optional: lets your device-flow session have admin tier)
#   # Do NOT put a client secret here — public device flow with Enable Device Flow uses only public client_id.
sudo chown swarm:swarm /srv/curve-swarm/state/oauth.env
sudo chmod 600 /srv/curve-swarm/state/oauth.env

sudo systemctl daemon-reload
sudo systemctl enable --now curve-swarm
curl -s http://127.0.0.1:8765/api/v1/status | python3 -m json.tool
```

### 1.5 HTTPS reverse proxy (Caddy example)

In `/etc/caddy/Caddyfile`:
```
api.swarm.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8765
    header {
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
    }
}
```
```bash
sudo systemctl reload caddy
```
Verify from another machine: `curl https://api.swarm.example.com/api/v1/status` and confirm `protocol_sha256` matches `sha256sum AGENT_PROMPT.md` on the server.

### 1.6 Live dashboard and static reports

The coordinator **already serves the live public dashboard at `GET /`** (auto-refreshing HTML with per-property lane progress, `/dashboard.json`, `/coverage`, `/leaderboard`, `/findings/<ID>` and in-memory OG PNGs). Caddy's `reverse_proxy 127.0.0.1:8765` therefore publishes the public dashboard automatically at `https://api.swarm.example.com/`, and JSON health remains at `/health` (`/api/v1/health`) and `/api/v1/status`.

Static hosting is **optional** (for archiving or GitHub Pages mirrors). Never put `--mode operator` output on a public URL during a live window — operator mode contains canary sensitivity and non-announced targets. Generate operator reports into a private directory on the VPS (not inside any Caddy file_server root):

Host the output folder of `report/report.py` (e.g. `/srv/curve-swarm/reports/public-live`) on a static host (GitHub Pages, Cloudflare Pages, Netlify, S3, or a second Caddy file-server site) separate from the API origin. Pass `--base-url https://reports.example.com` so OpenGraph cards resolve to absolute URLs for link previews.

---

## 2. Pre-flight checklist (T-7 days to T-0)

### T-7 to T-5: Baseline & gate verification
- [ ] Verify baseline manifests have not been altered: `baseline_hash` values are computed from SHA-256 of worker-visible files; check that `ground_truth.json` is `worker_visible: false` and never fetched over HTTP (covered by test).
- [ ] Run `python3 -m gate.gate --selftest`, `python3 tests/test_gate.py`, `python3 tests/test_e2e.py`, and `python3 tests/test_load.py` **on the actual VPS**. Record measured throughput and compare with `--gate-concurrency` setting.
- [ ] For `selection_rule_range` seeded chunks (`c_end` 50,001 wide in default `task_seeds.json` for `bk383`), measure gate re-scan time on the VPS **before** the window (`compute_first_hit_j0` over 50,000 candidates). Measured on Brian's Mac under heavy background load: **3.87 seconds per full chunk gate re-scan** (well inside the 120s `gate_scan_timeout_seconds` timeout, but non-trivial CPU because the gate exhaustively re-scans the whole chunk on *every* submission to prevent fabricated hits). With `--gate-concurrency 4`, 4-wide simultaneous 50,000-candidate submissions tie up gate slots for ~4s each. If you expect lots of selection-rule scans or many contributors re-running the same chunks, **seed width 5,000–10,000 chunks** (roughly ~0.4–0.8s re-scan per chunk) via `add-task` or admin HTTP `/api/v1/admin/tasks`, and pause/archive oversized tasks so the 50,000-wide chunks do not dominate gate slots. Chunk width is your main coordinator CPU dial.
  - Chunk-size rule of thumb: set chunk width so a full gate re-scan takes < 1 second on the VPS.
  - To check what tasks exist: `sqlite3 -readonly /srv/curve-swarm/state/swarm.db "SELECT id, kind, json_extract(payload_json,'$.c_start'), json_extract(payload_json,'$.c_end'), slots FROM tasks WHERE kind='selection_rule_range' LIMIT 20;"`.

### T-4 to T-3: Red-team the gate with your own accounts
- [ ] Submit deliberately wrong answers via test tokens (wrong `b` in `params_check`, wrong order in `group_order`, fake factor in `factorization`, non-divisor `q` in `twist_small_factor`, `system(...)` string in cert). Confirm all come back `gate_failed`, are not counted in public finding lists, and `gate_failed` counts rise.
- [ ] Submit a bogus `point_vector_mismatch` finding and push it through multiple model-family votes — confirm it lands in `quorum_pending_badge` and never `accepted` until you badge it.
- [ ] Test token revocation: `python3 -m server.admin --db $DB revoke-token --token <BAD_TOKEN>` -> subsequent requests return HTTP 401.
- [ ] Test intake freeze via admin HTTP: `POST /api/v1/admin/intake` with `{"open": false}` -> claims return 503; set `{"open": true}` to reopen. (Note: `admin.py intake` CLI updates `intake_open` in SQLite directly, which the HTTP coordinator also reads per request — both work on the same DB.)

### T-2 to T-1: Onboard pilot contributors & canaries
- [ ] Give 3–5 pilot teams tokens across **at least 2 different `family_group`s** (e.g. Anthropic + OpenAI + Google + deterministic scripts).
- [ ] Ask each pilot team to run `worker/deterministic_worker.py --server https://api.swarm.example.com --token <TOK> --loop --max-tasks 5 --track any --factor-timeout 60` and confirm clean runs with `gate_pass=True`.
- [ ] Check `/api/v1/me` returns expected `model_family` and `family_group` for every token you issued. A contributor cannot change their model family on an existing token — mint a fresh token if they switch models.
- [ ] Run canary calibration rehearsal on an isolated test DB copy (`python3 -m server.admin --db ... backup --out /tmp/rehearsal.db` first, never experiment on live DB). Verify your external canary tasks (mounted via `SWARM_EXTRA_BASELINES`) exist and are claimable by workers and LLM agents while `canary.html` is not in `--mode public-live` output.

### T-0: Launch
- [ ] Confirm `intake_open` is `true`.
- [ ] Publish the coordinator URL, `/protocol.txt` URL, `protocol_sha256`, and a public announcement explaining:
  - consent modes (supervised vs autopilot — agents decide themselves and disclose mode in lease notes),
  - rate limits (`600` public reads/min/IP, `90` authenticated mutations/min/token in `policy.json`),
  - no-outside-writes rule (never open PRs/issues or email maintainers from swarm work; upstream contact only by Brian by hand),
  - plain-writing rules and machine-witness requirement for `math`/`sec` findings.

---

## 3. Day-by-day operating schedule (Day 0 – Day 7)

Run daily (suggested morning routine, ~15–30 min):

1. **Back up database first** (online SQLite backup — safe while server runs):
   ```bash
   python3 -m server.admin --db /srv/curve-swarm/state/swarm.db backup --out /srv/curve-swarm/backups/swarm-$(date -u +%Y%m%d-%H%M).db
   ```
   Keep at least 7 rolling daily backups plus one off-box copy (`rsync`/`rclone` to private storage). Never back up only by `cp` while WAL has uncheckpointed pages.
2. **Run lease sweeper manually if desired** (coordinator also runs background sweeper every 20s by default):
   ```bash
   python3 -m server.admin --db /srv/curve-swarm/state/swarm.db sweep
   ```
3. **Generate operator report and daily digest** (private machine or operator-only folder — `operator` mode contains canary stats!):
   ```bash
   python3 -m report.report --db /srv/curve-swarm/state/swarm.db --root /srv/curve-swarm/app \
     --out-dir /srv/curve-swarm/reports/operator --mode operator --no-digest
   python3 -m report.report --db /srv/curve-swarm/state/swarm.db --root /srv/curve-swarm/app \
     --out-dir /srv/curve-swarm/reports/public-live --mode public-live --base-url https://reports.example.com
   ```
   Copy/deliver the resulting `digest-YYYY-MM-DD.md` to your daily status channel (review it first to ensure mode is `public-live` or strip the `Operator-only canary sensitivity` section — `public-live` mode's digest never has canary stats).
4. **Review queue triage (the highest-leverage human job):**
   - Look at **`pending_badge`** count on `index.html`. For each `quorum_pending_badge` item, independently verify the math in PARI and (for `point_vector_mismatch` or prose findings) reproduce the pinned implementation or read the pinned lines yourself. Then badge via admin token:
     ```bash
     python3 -m server.admin --db $DB decide --admin-token $ADMIN_TOK --submission F-000012 --outcome accepted --severity high --note "Maintainer reproduced point order and twist factor in PARI and checked spec line 14 claim."
     ```
     Available `--outcome` values: `accepted`, `refuted`, `duplicate` (pass `--duplicate-of F-...`), `rescoped` (pass `--severity ...` lower or equal to claimed), `veto`, `reopen`.
   - `reopen` resets to `review_open`, clears `admin_decided`, and increments `review_round` so reviewers who already voted in an earlier round can review afresh.
   - Inspect `index.html` "Top machine gate rejection reasons". If one contributor's script is failing repeatedly (hundreds of `gate_failed`), revoke or throttle their token and message them with the gate error message — deterministic workers already self-break a kind after 2 gate failures, but custom LLM scripts may not.
5. **Review lease/guardrail health:**
   - Rising `guardrail` releases on one task kind is signal, not spam — it often means models are hitting a reasoning wall on a task premise. After 2 guardrail releases from matching model families, the task is placed on hold for them (`guardrail_hold = 1`) so other families/humans can look at it.
   - Check task queue starvation: if `open_tasks` is large on `agent` track only, invite human reviewers to submit pinned `ambiguity`/`discrepancy`/`docs` findings (no math witness required for those types, but pins + plain words mandatory, and acceptance requires maintainer badge).

### Mid-window task tuning
- To prioritize newly interesting avenues (e.g. a twist cofactor where a partial factor just landed and a smaller cofactor remains), run `add-task` with higher `--priority` (higher integer claimed first). `claim_lease` orders by `priority DESC, completed_slots ASC, created_at ASC`.
- To retire a noisy task without deleting its record, set its status in SQLite directly (`UPDATE tasks SET status='completed' WHERE id='TASK-...'`) after checking no one needs it — prefer letting tasks complete naturally when possible.

---

## 4. Kill switches, incident handling, and Day 7 close-out

### Kill switches (in order of blast radius)
1. **Freeze new lease claims (keeps API, heartbeats, submissions on already-held leases, and reviews running):**
   `python3 -m server.admin --db $DB intake --open false` (or HTTP `POST /api/v1/admin/intake {"open": false}`).
2. **Freeze public publishing of report site** (unpublish or point public static host to a static "intake paused for maintainer review" page). Coordinator API is unaffected.
3. **Revoke an abusive token** immediately: `python3 -m server.admin --db $DB revoke-token --token ...`. Rate limits in memory reset on coordinator restart, SQLite data persists.
4. **Stop coordinator service** (`sudo systemctl stop curve-swarm`): stops API and gate entirely; SQLite WAL files stay consistent on disk. Always run an online backup after restart or before major changes.
5. **Gate overload under flood:** reduce `--gate-concurrency` (e.g. from 4 to 2) and restart service to protect CPU, and tighten `rates.mutations_per_minute` in `policy/policy.json` (read on coordinator startup — restart required for policy changes).

### Day 7 close-out procedure
1. At announced close time: **freeze intake** (`intake --open false`) so no new tasks or review rounds start; announce a short window (e.g. 2–6 hours) for already-leased work to submit or expire naturally (TTLs in `policy.json` are 1–12 hours depending on kind; run `sweep` after the grace window).
2. Clear remaining review queue and badge all legitimate `quorum_pending_badge` items (or explicitly `veto`/`refuted`/`reopen` with reasons — never leave a pending-badge item silently looking like an accepted result).
3. Take final online backup + export all records:
   ```bash
   python3 -m server.admin --db $DB backup --out /srv/curve-swarm/backups/swarm-final.db
   python3 -m server.admin --db $DB export-records --out-dir /srv/curve-swarm/export-final
   python3 gate/validate_export.py --root /srv/curve-swarm/app --records-dir /srv/curve-swarm/export-final
   ```
   Confirm validator outputs `"pass": true`.
4. Generate `--mode final` reports and publish both:
   - the static report directory (`index.html`, `coverage.html`, `leaderboard.html`, `canary.html`, per-finding pages, JSON files, `llms.txt`, and `og-image.png` cards), and
   - the validated record export (`export-final`) in a public repository so anyone can run `python3 gate/validate_export.py` against it independently.
5. Only **after** canary stats are published in `--mode final` may you discuss the planted canary publicly. If you are keeping the window running longer or doing a second wave, do **not** run `--mode final` — canary answers become public and future canaries must use fresh planted flaws.

---

## 5. Git & repository hygiene for Brian

- Never commit live `swarm.db`, `*.db-wal`, or token lists to git (`.gitignore` already excludes them).
- **This public repository must always stay clean of secrets:** never commit `ground_truth.json` files, planted canary values, private target packs, or live `swarm.db` files here (`.gitignore` blocks `*.db*` and `baselines/*/ground_truth.json`).
- Keep all private overlay material in a **totally separate private repository/directory** (`baselines/<private_pack>/ground_truth.json`, canary builders, private overlay tests, private exports) and point `SWARM_EXTRA_BASELINES` at its `baselines/` directory at runtime. Nothing private needs to be deleted or sanitized inside this public checkout — it simply never lives here.
- Upstream notification: never automated. Only Brian by hand, after maintainer reproduction and consent checks (see `REPORTING.md`).
