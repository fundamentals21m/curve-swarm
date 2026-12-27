"""Business logic engine for the curve review swarm.

Pure functions over SQLite transactions and the deterministic gate. Used by both the HTTP
coordinator and the admin CLI so tests can verify exact semantics at both levels.
"""
import json
import math
import os
import re
import secrets
import time

from gate import mathlib as m
from gate.verifiers import verify_submission, verify_witness, verify_pins
from server import db as dbmod

SEV_ORDER = ["informational", "low", "medium", "high", "critical"]
FINAL_STATUSES = ("accepted", "rescoped", "refuted", "duplicate", "veto")


class EngineError(Exception):
    def __init__(self, status_code, message, extra=None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.extra = extra or {}


def load_policy(root):
    with open(os.path.join(root, "policy", "policy.json"), "r", encoding="utf-8") as f:
        return json.load(f)


def family_group_for(model_family, policy):
    mf = (model_family or "unknown").strip().lower()
    for g in policy.get("model_family_groups", []):
        if re.search(g["pattern"], mf, re.I):
            return g["family"]
    slug = re.sub(r"[^a-z0-9]+", "-", mf).strip("-")[:40]
    return slug or "unknown"


def sev_rank(sev):
    try:
        return SEV_ORDER.index(sev)
    except ValueError:
        return 0


def sev_lower_of(a, b):
    return SEV_ORDER[min(sev_rank(a), sev_rank(b))]


class BaselineStore:
    """Loads baseline packs from <root>/baselines plus optional external baseline directories.

    External directories are never part of the public repo: pass them at runtime via `extra_dirs`
    or the colon-separated environment variable `SWARM_EXTRA_BASELINES` (each entry is a directory
    containing baseline subdirectories with manifest.json). Public baselines in `baselines_dir`
    take precedence on ID collision so private overlays cannot shadow public pins.
    ground_truth.json is optional per baseline pack (defaults to n from public.json).
    """

    def __init__(self, root, baselines_dir=None, extra_dirs=None):
        self.root = root
        self.baselines_dir = baselines_dir or os.path.join(root, "baselines")
        if extra_dirs is None:
            extra_dirs = [p for p in os.environ.get("SWARM_EXTRA_BASELINES", "").split(":") if p.strip()]
        self.extra_dirs = [os.path.abspath(p) for p in extra_dirs]
        self._cache = {}

    def _search_dirs(self):
        return [self.baselines_dir] + self.extra_dirs

    def _find_bdir(self, bid):
        if not isinstance(bid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", bid):
            raise EngineError(404, f"invalid baseline_id {bid!r}")
        for parent in self._search_dirs():
            bdir = os.path.join(parent, bid)
            if os.path.isfile(os.path.join(bdir, "manifest.json")):
                return bdir
        raise EngineError(404, f"unknown baseline_id {bid!r}")

    def get(self, bid):
        bdir = self._find_bdir(bid)
        mf_path = os.path.join(bdir, "manifest.json")
        mtime = os.path.getmtime(mf_path)
        cached = self._cache.get(bid)
        if cached and cached[0] == mtime and cached[1]["dir"] == bdir:
            return cached[1]
        manifest = json.load(open(mf_path))
        pub = json.load(open(os.path.join(bdir, "public.json")))
        gt_path = os.path.join(bdir, "ground_truth.json")
        ground = json.load(open(gt_path)) if os.path.isfile(gt_path) else {}
        obj = {"dir": bdir, "manifest": manifest, "pub": pub, "ground": ground}
        self._cache[bid] = (mtime, obj)
        return obj

    def list_ids(self):
        out = set()
        for parent in self._search_dirs():
            if not os.path.isdir(parent):
                continue
            for name in sorted(os.listdir(parent)):
                if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name) and os.path.isfile(os.path.join(parent, name, "manifest.json")):
                    out.add(name)
        return sorted(out)

    def public_baseline_info(self, bid, include_non_announced=False):
        b = self.get(bid)
        if not include_non_announced and not b["manifest"].get("public_announce", True):
            raise EngineError(404, f"unknown baseline_id {bid!r}")
        return {
            "id": bid,
            "label": b["pub"].get("label", bid),
            "category": b["pub"].get("category", ""),
            "public_announce": b["manifest"].get("public_announce", True),
            "baseline_hash": b["manifest"]["baseline_hash"],
            "parameters": {k: b["pub"].get(k) for k in ("p", "a", "b", "n", "h", "Gx", "Gy", "beta", "lambda", "seed") if k in b["pub"]},
            "files": [k for k, v in b["manifest"].get("files", {}).items() if v.get("worker_visible")],
        }


def next_id_tx(conn, meta_key, prefix, width=6):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (meta_key,)).fetchone()
    cur = int(row["value"]) if row else 1
    conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (meta_key, str(cur + 1)))
    return f"{prefix}-{cur:0{width}d}"


# ---------------------------------------------------------------------------
# Tokens and tasks (admin / setup)
# ---------------------------------------------------------------------------

def mint_token(db_path, policy, contributor_id, model_family, tier="T1", label=""):
    if tier not in ("T0", "T1", "T2", "admin"):
        raise EngineError(400, f"invalid tier {tier!r}")
    if not contributor_id or not model_family:
        raise EngineError(400, "contributor_id and model_family required")
    token = secrets.token_urlsafe(32)
    th = dbmod.hash_token(token)
    fg = family_group_for(model_family, policy)
    conn = dbmod.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO tokens (token_hash, contributor_id, model_family, family_group, tier, label, created_at) VALUES (?,?,?,?,?,?,?)",
            (th, contributor_id, model_family, fg, tier, label, time.time()),
        )
    finally:
        conn.close()
    return token


def revoke_token(db_path, token):
    conn = dbmod.connect(db_path)
    try:
        conn.execute("UPDATE tokens SET revoked=1 WHERE token_hash=?", (dbmod.hash_token(token),))
    finally:
        conn.close()


def create_task_tx(conn, target_id, kind, title, scope, priority, slots, skill_track, record_type, payload):
    tid = next_id_tx(conn, "next_task_num", "TASK", width=6)
    now = time.time()
    conn.execute(
        "INSERT INTO tasks (id, target_id, kind, title, scope, priority, slots, skill_track, record_type, payload_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (tid, target_id, kind, title, scope, int(priority), int(slots), skill_track, record_type, dbmod.canonical_json(payload or {}), now),
    )
    return tid


def seed_tasks_from_baselines(db_path, root, baseline_ids=None, policy=None, max_per_kind_override=None):
    policy = policy or load_policy(root)
    store = BaselineStore(root)
    ids = baseline_ids or [b for b in store.list_ids() if store.get(b)["manifest"].get("public_announce", True)]
    created = []
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for bid in ids:
            store.get(bid)  # ensure exists
            tpath = os.path.join(store.get(bid)["dir"], "task_seeds.json")
            if not os.path.isfile(tpath):
                continue
            seeds = json.load(open(tpath))
            seen_counts = {}
            for s in seeds:
                if max_per_kind_override is not None and max_per_kind_override.get(s["kind"]) is not None:
                    cap = max_per_kind_override[s["kind"]]
                    if seen_counts.get(s["kind"], 0) >= cap:
                        continue
                seen_counts[s["kind"]] = seen_counts.get(s["kind"], 0) + 1
                # Avoid exact duplicate seed insertion if task with same (target_id, kind, title) already exists:
                dup = conn.execute("SELECT id FROM tasks WHERE target_id=? AND kind=? AND title=?", (bid, s["kind"], s["title"])).fetchone()
                if dup:
                    continue
                tid = create_task_tx(conn, bid, s["kind"], s["title"], s["scope"], s.get("priority", 50),
                                     s.get("slots", 1), s.get("skill_track", "deterministic"), s.get("record_type", "coverage"), s.get("payload", {}))
                created.append(tid)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return created


# ---------------------------------------------------------------------------
# Lease helpers & lifecycle
# ---------------------------------------------------------------------------

def _row_to_dict(r):
    return dict(r) if r is not None else None


def _task_public(t):
    d = _row_to_dict(t)
    if d is None:
        return None
    d["payload"] = json.loads(d.pop("payload_json") or "{}")
    return d


def _lease_public(l):
    return _row_to_dict(l)


def _find_lease_for_token(conn, lease_id, token_row):
    r = conn.execute("SELECT * FROM leases WHERE id=?", (lease_id,)).fetchone()
    if not r:
        raise EngineError(404, f"unknown lease {lease_id}")
    if token_row.get("session_id"):
        # Self-serve session: leases belong to the GitHub person (survives access-token refresh / new chat login):
        ok_holder = r["contributor_id"] == token_row["contributor_id"]
    else:
        ok_holder = (r["token_hash"] == token_row["token_hash"] and r["contributor_id"] == token_row["contributor_id"])
    if not ok_holder:
        raise EngineError(403, "lease belongs to a different contributor token")
    return r


def _require_task_tier(tier):
    if tier == "T0":
        raise EngineError(403, "T0 observer account is not eligible to claim tasks or submit work (entry bar: GitHub account age requirement not met)", {"next_action": "POST /api/v1/auth/recheck-tier"})


def _live_tier_tx(conn, token_row, default_tier, policy):
    sid = token_row.get("session_id")
    if not sid:
        return default_tier
    s = conn.execute("SELECT tier, github_login, github_created_at FROM sessions WHERE id=? AND revoked=0", (sid,)).fetchone()
    if not s:
        raise EngineError(401, "session revoked")
    if s["tier"] == "admin":
        return "admin"
    min_days = float(policy.get("entry_bar", {}).get("min_account_age_days", 90))
    import time as _t
    age_days = (_t.time() - float(s["github_created_at"] or 0)) / 86400.0 if s["github_created_at"] else 0.0
    return "T1" if age_days >= min_days else "T0"


def _task_review_open_slots(conn, s, policy):
    q = policy["quorum"]
    sev = s["claimed_severity"] or "informational"
    qn = q["by_severity"].get(sev, 2)
    cap = qn + q.get("spare_review_slots", 1)
    cur_round = s["review_round"]
    done_cnt = conn.execute(
        "SELECT COUNT(*) AS c FROM reviews WHERE submission_id=? AND review_round=?",
        (s["id"], cur_round),
    ).fetchone()["c"]
    active_leases = conn.execute(
        "SELECT COUNT(*) AS c FROM leases WHERE lease_type='review' AND subject_submission_id=? AND status='active'",
        (s["id"],),
    ).fetchone()["c"]
    return max(0, cap - done_cnt - active_leases), done_cnt, active_leases


def claim_lease(db_path, policy, token_row, body, store):
    _require_task_tier(token_row.get("tier"))
    c0 = dbmod.connect(db_path)
    try:
        intake_open = dbmod.get_meta(c0, "intake_open", "1")
    finally:
        c0.close()
    if intake_open != "1":
        raise EngineError(503, "intake is temporarily closed by coordinator (freeze window)")
    lease_type = body.get("lease_type", "task")
    now = time.time()
    max_active = policy["leases"].get("max_active_per_contributor", 8)
    guard_re = policy["leases"]["guardrail"]["held_from_model_pattern"]

    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        # Re-read token tier/revocation inside tx:
        trow = conn.execute("SELECT * FROM tokens WHERE token_hash=? AND revoked=0", (token_row["token_hash"],)).fetchone()
        if not trow:
            raise EngineError(401, "token revoked or invalid")
        _require_task_tier(_live_tier_tx(conn, token_row, trow["tier"], policy))
        active_cnt = conn.execute("SELECT COUNT(*) AS c FROM leases WHERE contributor_id=? AND status='active'", (trow["contributor_id"],)).fetchone()["c"]
        if active_cnt >= max_active:
            raise EngineError(429, f"active lease cap reached ({active_cnt}/{max_active}); release or submit existing leases first")

        if lease_type == "review":
            cand_subs = []
            if body.get("submission_id"):
                s = conn.execute("SELECT * FROM submissions WHERE id=?", (body["submission_id"],)).fetchone()
                if s:
                    cand_subs = [s]
            else:
                rows = conn.execute(
                    "SELECT * FROM submissions WHERE record_type='finding' AND status IN ('gate_passed','review_open') ORDER BY created_at ASC LIMIT 200"
                ).fetchall()
                cand_subs = list(rows)
            chosen_s = None
            for s in cand_subs:
                if s["contributor_id"] == trow["contributor_id"]:
                    continue  # never review own work
                open_slots, _, _ = _task_review_open_slots(conn, s, policy)
                if open_slots <= 0:
                    continue
                already = conn.execute(
                    "SELECT 1 FROM reviews WHERE submission_id=? AND reviewer_contributor_id=? AND review_round=?",
                    (s["id"], trow["contributor_id"], s["review_round"]),
                ).fetchone()
                if already:
                    continue
                chosen_s = s
                break
            if chosen_s is None:
                conn.execute("COMMIT")
                return None  # no review work available right now
            ttl_h = float(policy["leases"]["ttl_hours"].get("review", 2))
            lid = next_id_tx(conn, "next_lse_num", "LSE")
            conn.execute(
                "INSERT INTO leases (id, lease_type, task_id, subject_submission_id, contributor_id, token_hash, model_family, family_group, status, created_at, updated_at, last_heartbeat, last_progress_at, expires_at) VALUES (?,?,?,?,?,?,?,?, 'active', ?,?,?,?,?)",
                (lid, "review", chosen_s["task_id"], chosen_s["id"], trow["contributor_id"], trow["token_hash"], trow["model_family"], trow["family_group"], now, now, now, now, now + ttl_h * 3600),
            )
            conn.execute("COMMIT")
            reviews = conn.execute(
                "SELECT id, reviewer_contributor_id, model_family, family_group, verdict, severity_assessment, rationale, created_at FROM reviews WHERE submission_id=? AND review_round=?",
                (chosen_s["id"], chosen_s["review_round"]),
            ).fetchall()
            sub_d = _row_to_dict(chosen_s)
            sub_d["payload"] = json.loads(sub_d.pop("payload_json"))
            sub_d["gate"] = json.loads(sub_d.pop("gate_json"))
            lrow = conn.execute("SELECT * FROM leases WHERE id=?", (lid,)).fetchone()
            return {
                "lease": _lease_public(lrow),
                "packet_type": "review",
                "subject": sub_d,
                "prior_reviews": [_row_to_dict(r) for r in reviews],
            }

        # Task lease:
        want_task = body.get("task_id")
        kind_filter = body.get("kind")
        track_filter = body.get("skill_track")
        if want_task:
            t = conn.execute("SELECT * FROM tasks WHERE id=?", (want_task,)).fetchone()
            candidates = [t] if t else []
        else:
            q_sql = "SELECT * FROM tasks WHERE status='open' ORDER BY priority DESC, completed_slots ASC, created_at ASC LIMIT 500"
            candidates = list(conn.execute(q_sql).fetchall())
        chosen_t = None
        for t in candidates:
            if t is None or t["status"] != "open":
                continue
            if kind_filter and t["kind"] != kind_filter:
                continue
            if track_filter and t["skill_track"] != track_filter:
                continue
            if t["guardrail_hold"]:
                if re.search(guard_re, trow["model_family"], re.I):
                    continue
            act = conn.execute("SELECT COUNT(*) AS c FROM leases WHERE task_id=? AND status='active'", (t["id"],)).fetchone()["c"]
            if t["completed_slots"] + act >= t["slots"]:
                continue
            # Avoid offering identical non-reproducible task to same contributor again if already completed by them:
            done_by_me = conn.execute(
                "SELECT 1 FROM submissions WHERE task_id=? AND contributor_id=? AND record_type='coverage' AND status IN ('verified','accepted','recorded')",
                (t["id"], trow["contributor_id"]),
            ).fetchone()
            if done_by_me:
                continue
            chosen_t = t
            break
        if chosen_t is None:
            conn.execute("COMMIT")
            return None

        kind = chosen_t["kind"]
        ttl_h = float(policy["leases"]["ttl_hours"].get(kind, 4))
        lid = next_id_tx(conn, "next_lse_num", "LSE")
        conn.execute(
            "INSERT INTO leases (id, lease_type, task_id, subject_submission_id, contributor_id, token_hash, model_family, family_group, status, created_at, updated_at, last_heartbeat, last_progress_at, expires_at) VALUES (?,?,?,?,?,?,?,?, 'active', ?,?,?,?,?)",
            (lid, "task", chosen_t["id"], None, trow["contributor_id"], trow["token_hash"], trow["model_family"], trow["family_group"], now, now, now, now, now + ttl_h * 3600),
        )
        b = store.get(chosen_t["target_id"])
        binfo = {
            "id": chosen_t["target_id"],
            "label": b["pub"].get("label", chosen_t["target_id"]),
            "baseline_hash": b["manifest"]["baseline_hash"],
            "public_parameters": b["pub"],
            "manifest_files": [k for k, v in b["manifest"]["files"].items() if v.get("worker_visible")],
        }
        conn.execute("COMMIT")
        return {
            "lease": _lease_public(conn.execute("SELECT * FROM leases WHERE id=?", (lid,)).fetchone()),
            "packet_type": "task",
            "task": _task_public(chosen_t),
            "baseline": binfo,
        }
    except EngineError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    except Exception as e:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise EngineError(500, f"lease claim failed: {type(e).__name__}: {e}")
    finally:
        conn.close()


def heartbeat_lease(db_path, policy, token_row, lease_id):
    now = time.time()
    min_sec = policy["leases"].get("min_heartbeat_interval_seconds", 10)
    conn = dbmod.connect(db_path)
    try:
        l = _find_lease_for_token(conn, lease_id, token_row)
        if l["status"] != "active":
            raise EngineError(400, f"lease is {l['status']}, cannot heartbeat")
        if now - l["last_heartbeat"] < min_sec:
            return {"lease_id": lease_id, "status": "active", "throttled": True, "expires_at": l["expires_at"]}
        conn.execute("UPDATE leases SET last_heartbeat=?, updated_at=? WHERE id=?", (now, now, lease_id))
        return {"lease_id": lease_id, "status": "active", "throttled": False}
    finally:
        conn.close()


def add_lease_note(db_path, policy, token_row, lease_id, body):
    ntype = body.get("type", "progress")
    text = body.get("text", "")
    if ntype not in policy["leases"]["note_types"]:
        raise EngineError(400, f"note type must be one of {policy['leases']['note_types']}")
    if not isinstance(text, str) or not text.strip() or len(text) > policy["leases"]["note_max_chars"]:
        raise EngineError(400, f"note text must be non-empty and <= {policy['leases']['note_max_chars']} chars")
    now = time.time()
    conn = dbmod.connect(db_path)
    try:
        l = _find_lease_for_token(conn, lease_id, token_row)
        if l["status"] != "active":
            raise EngineError(400, f"lease is {l['status']}")
        if ntype != "progress" and l["note_count"] >= 40:
            raise EngineError(400, "lease non-progress note limit reached (40)")
        conn.execute("INSERT INTO lease_notes (lease_id, note_type, text, created_at) VALUES (?,?,?,?)", (lease_id, ntype, text, now))
        if ntype in ("progress", "outcome"):
            conn.execute("UPDATE leases SET last_progress_at=?, last_heartbeat=?, updated_at=?, note_count=note_count+1 WHERE id=?", (now, now, now, lease_id))
        else:
            conn.execute("UPDATE leases SET last_heartbeat=?, updated_at=?, note_count=note_count+1 WHERE id=?", (now, now, lease_id))
        return {"lease_id": lease_id, "note_type": ntype, "recorded": True}
    finally:
        conn.close()


def release_lease(db_path, policy, token_row, lease_id, body):
    reason = body.get("reason", "other")
    if reason in ("no-progress",):
        raise EngineError(400, "no-progress is a system release reason only")
    if reason not in policy["leases"]["release_reasons"]:
        raise EngineError(400, f"invalid release reason {reason!r}")
    now = time.time()
    note = body.get("note")
    if reason == "guardrail":
        if not (isinstance(note, str) and note.strip()):
            raise EngineError(400, "guardrail release requires an outcome note explaining where the model stopped (policy guardrail.note_required)")
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        l = _find_lease_for_token(conn, lease_id, token_row)
        if l["status"] != "active":
            raise EngineError(400, f"lease is already {l['status']}")
        if isinstance(note, str) and note.strip():
            ntype = "outcome" if reason in ("guardrail", "submitted", "cannot-assess") else "progress"
            if len(note) <= policy["leases"]["note_max_chars"]:
                conn.execute("INSERT INTO lease_notes (lease_id, note_type, text, created_at) VALUES (?,?,?,?)", (lease_id, ntype, note, now))
        conn.execute("UPDATE leases SET status='released', reason=?, updated_at=? WHERE id=?", (reason, now, lease_id))
        if reason == "guardrail" and l["task_id"]:
            t = conn.execute("SELECT guardrail_count FROM tasks WHERE id=?", (l["task_id"],)).fetchone()
            gc = (t["guardrail_count"] if t else 0) + 1
            hold_after = policy["leases"]["guardrail"]["hold_after_releases"]
            hold = 1 if gc >= hold_after else 0
            conn.execute("UPDATE tasks SET guardrail_count=?, guardrail_hold=? WHERE id=?", (gc, hold, l["task_id"]))
        conn.execute("COMMIT")
        return {"lease_id": lease_id, "status": "released", "reason": reason}
    except EngineError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()


def extend_lease(db_path, policy, token_row, lease_id):
    now = time.time()
    max_ext = policy["leases"].get("max_extensions", 2)
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        l = _find_lease_for_token(conn, lease_id, token_row)
        if l["status"] != "active":
            raise EngineError(400, f"lease is {l['status']}")
        if l["extensions"] >= max_ext:
            raise EngineError(400, f"max lease extensions reached ({max_ext})")
        ext_sec = (l["expires_at"] - l["created_at"]) * 0.5
        new_exp = max(l["expires_at"], now) + ext_sec
        conn.execute("UPDATE leases SET expires_at=?, extensions=extensions+1, updated_at=? WHERE id=?", (new_exp, now, lease_id))
        conn.execute("COMMIT")
        return {"lease_id": lease_id, "expires_at": new_exp, "extensions": l["extensions"] + 1}
    finally:
        conn.close()


def sweep_leases(db_path, policy):
    now = time.time()
    released = []
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("SELECT * FROM leases WHERE status='active'").fetchall()
        for l in rows:
            task_kind = None
            if l["lease_type"] == "review":
                task_kind = "review"
            elif l["task_id"]:
                t = conn.execute("SELECT kind FROM tasks WHERE id=?", (l["task_id"],)).fetchone()
                task_kind = t["kind"] if t else None
            sil_min_cfg = policy["leases"].get("expire_after_silence_minutes", 30)
            np_min_cfg = policy["leases"].get("no_progress_minutes", 20)
            sil_min = sil_min_cfg.get(task_kind, sil_min_cfg.get("default", 30)) if isinstance(sil_min_cfg, dict) else sil_min_cfg
            np_min = np_min_cfg.get(task_kind, np_min_cfg.get("default", 20)) if isinstance(np_min_cfg, dict) else np_min_cfg
            expired = l["expires_at"] <= now
            silent = (now - l["last_heartbeat"]) > sil_min * 60
            no_prog = (now - l["last_progress_at"]) > np_min * 60
            if expired or silent or no_prog:
                reason = "no-progress" if (no_prog and not expired and not silent) else "time-exhausted"
                conn.execute("UPDATE leases SET status='released', reason=?, updated_at=? WHERE id=?", (reason, now, l["id"]))
                released.append({"lease_id": l["id"], "reason": reason})
        conn.execute("COMMIT")
    finally:
        conn.close()
    return released


# ---------------------------------------------------------------------------
# Quorum derivation and decisions
# ---------------------------------------------------------------------------

def _counted_reviews_tx(conn, submission_id, review_round):
    rows = conn.execute(
        "SELECT * FROM reviews WHERE submission_id=? AND review_round=? ORDER BY created_at ASC",
        (submission_id, review_round),
    ).fetchall()
    # SQL UNIQUE(submission_id, reviewer_contributor_id, review_round) already ensures distinct contributors
    return [dict(r) for r in rows]


def quorum_snapshot_tx(conn, s, policy):
    q = policy["quorum"]
    revs = _counted_reviews_tx(conn, s["id"], s["review_round"])
    sup_v = policy["finding_verdicts"]["support"]
    ref_v = policy["finding_verdicts"]["refute"]
    sup = [r for r in revs if r["verdict"] in sup_v]
    ref = [r for r in revs if r["verdict"] in ref_v]
    dup_r = [r for r in revs if r["verdict"] == "duplicate-of"]
    sup_fams = sorted(set(r["family_group"] for r in sup))
    sev = s["claimed_severity"] or "informational"
    qn = q["by_severity"].get(sev, 2)
    decisive = len(sup) + len(ref)
    accept_ratio = (len(sup) / decisive) if decisive else 0.0
    refute_ratio = (len(ref) / decisive) if decisive else 0.0
    min_mf = q.get("min_model_families", 2)
    accept_ready = (len(sup) >= qn and len(sup_fams) >= min_mf and accept_ratio >= q.get("accept_ratio", 0.75))
    refute_ready = (len(ref) >= qn and refute_ratio >= q.get("refute_ratio", 0.67))
    # severity decision from supporters' severity_assessment (mode; tie-break toward lower severity):
    sev_votes = {}
    for r in sup:
        sa = r["severity_assessment"] or sev
        sev_votes[sa] = sev_votes.get(sa, 0) + 1
    best_sev = sev
    if sev_votes:
        best_sev = sorted(sev_votes.items(), key=lambda kv: (-kv[1], sev_rank(kv[0])))[0][0]
    return {
        "review_round": s["review_round"],
        "reviews_count": len(revs),
        "support_count": len(sup), "refute_count": len(ref), "duplicate_review_count": len(dup_r),
        "support_model_families": sup_fams, "support_family_count": len(sup_fams),
        "quorum_required": qn, "min_model_families_required": min_mf,
        "accept_ratio_observed": round(accept_ratio, 4), "refute_ratio_observed": round(refute_ratio, 4),
        "accept_threshold_met": accept_ready, "refute_threshold_met": refute_ready,
        "assessed_severity_from_support": best_sev,
    }


def evaluate_quorum_tx(conn, submission_id, policy):
    s = conn.execute("SELECT * FROM submissions WHERE id=?", (submission_id,)).fetchone()
    if not s:
        return None
    s = dict(s)
    q = policy["quorum"]
    now = time.time()
    if s["record_type"] == "coverage":
        if s["status"] == "recorded" and not s["admin_decided"]:
            revs = _counted_reviews_tx(conn, s["id"], s["review_round"])
            valids = [r for r in revs if r["verdict"] in ("valid", "valid-narrower")]
            if len(valids) >= 2:
                conn.execute("UPDATE submissions SET status='accepted', decided_severity=?, updated_at=?, decided_at=? WHERE id=?",
                             (s["decided_severity"] or "informational", now, now, submission_id))
                return "accepted"
        return s["status"]

    snap = quorum_snapshot_tx(conn, s, policy)
    if s["admin_decided"] or s["status"] in ("gate_failed", "duplicate", "withdrawn"):
        # Still update stored quorum snapshot for display:
        gj = json.loads(s["gate_json"])
        gj["quorum_snapshot"] = snap
        conn.execute("UPDATE submissions SET gate_json=?, updated_at=? WHERE id=?", (dbmod.canonical_json(gj), now, submission_id))
        return s["status"]

    gj_state = json.loads(s["gate_json"])
    badge_needed = s["claimed_severity"] in q.get("badge_required_at", ["high", "critical"])
    # Findings that cannot be verified purely by math witness (claimed implementation output mismatch, or prose/pin findings)
    # NEVER auto-accept on model votes alone; they require an explicit maintainer badge after reproduction/pin check.
    req_impl = bool((gj_state.get("recomputed") or {}).get("requires_implementation_reproduction", gj_state.get("requires_implementation_reproduction", False)))
    req_badge_flag = bool((gj_state.get("recomputed") or {}).get("requires_maintainer_badge", False))
    accept_badge_needed = badge_needed or req_impl or req_badge_flag or not bool(gj_state.get("witness_verified", False))
    new_status = s["status"]
    dec_sev = s["decided_severity"]
    decided_at = s["decided_at"]

    if snap["refute_threshold_met"]:
        if badge_needed:
            new_status = "quorum_refuted_pending_badge"
        else:
            new_status = "refuted"
            dec_sev = s["claimed_severity"]
            decided_at = now
    elif snap["accept_threshold_met"]:
        assessed = snap["assessed_severity_from_support"]
        # valid-narrower cannot increase severity above claimed:
        if sev_rank(assessed) > sev_rank(s["claimed_severity"]):
            assessed = s["claimed_severity"]
        if accept_badge_needed:
            new_status = "quorum_pending_badge"
            dec_sev = assessed
        else:
            new_status = "accepted" if sev_rank(assessed) == sev_rank(s["claimed_severity"]) else "rescoped"
            dec_sev = assessed
            decided_at = now
    else:
        if s["status"] in ("gate_passed", "review_open", "quorum_pending_badge"):
            new_status = "review_open"

    gj = json.loads(s["gate_json"])
    gj["quorum_snapshot"] = snap
    conn.execute("UPDATE submissions SET status=?, decided_severity=?, decided_at=?, gate_json=?, updated_at=? WHERE id=?",
                 (new_status, dec_sev, decided_at, dbmod.canonical_json(gj), now, submission_id))
    return new_status


# ---------------------------------------------------------------------------
# Submissions
# ---------------------------------------------------------------------------

def get_known_factors_tx(conn, target_n):
    rows = conn.execute("SELECT factor FROM known_factors WHERE target_n=?", (str(target_n),)).fetchall()
    return [int(r["factor"]) for r in rows]


def _lease_findings_count_tx(conn, lease_id):
    r = conn.execute(
        "SELECT COUNT(*) AS c FROM submissions WHERE lease_id=? AND record_type='finding' AND status != 'gate_failed'",
        (lease_id,),
    ).fetchone()
    return r["c"]


def _lease_gate_fail_count_tx(conn, lease_id):
    return conn.execute("SELECT COUNT(*) AS c FROM submissions WHERE lease_id=? AND status='gate_failed'", (lease_id,)).fetchone()["c"]


def submit_bundle(db_path, policy, store, token_row, body, instance_secret_hex=None, gate_runner=None):
    """Validate lease ownership, run machine gate (outside write tx), persist results atomically."""
    _require_task_tier(token_row.get("tier"))
    b = body if isinstance(body, dict) else {}
    lease_id = b.get("lease_id")
    if not lease_id:
        raise EngineError(400, "submission requires lease_id")

    # Peek lease (non-locking read for target routing):
    conn0 = dbmod.connect(db_path)
    try:
        lease = _find_lease_for_token(conn0, lease_id, token_row)
        if lease["status"] != "active":
            raise EngineError(400, f"lease is {lease['status']}, cannot submit")
        if lease["lease_type"] == "review":
            raise EngineError(400, "review leases must be submitted via POST /api/v1/reviews")
        task_row = conn0.execute("SELECT * FROM tasks WHERE id=?", (lease["task_id"],)).fetchone()
        task = _task_public(task_row)
        bstore = store.get(task["target_id"])
        sub = dict(b)
        sub["baseline_id"] = task["target_id"]
        sub["baseline_hash"] = bstore["manifest"]["baseline_hash"]
        sub["task_id"] = task["id"]
        rtype = sub.get("record_type", "coverage")
        sub["record_type"] = rtype
        if rtype == "coverage" and not sub.get("kind"):
            sub["kind"] = task["kind"]
        # Force server token's model_family into gate view (never trust client-supplied family):
        sub["model_family"] = token_row["model_family"]
        known_factors = []
        t_payload = task.get("payload", {})
        target_for_factors = t_payload.get("target_n")
        if target_for_factors:
            known_factors = list(get_known_factors_tx(conn0, target_for_factors))
            # Merge baseline-preloaded published/known factors from known_factors.json so spec-published factors cannot be claimed novel:
            kf_path = os.path.join(bstore["dir"], "known_factors.json")
            if os.path.isfile(kf_path):
                try:
                    kf_map = json.load(open(kf_path, "r", encoding="utf-8"))
                    pre_list = kf_map.get(str(target_for_factors)) or kf_map.get(str(int(target_for_factors))) or []
                    for fv in pre_list:
                        fi = int(m.to_int(fv, "preloaded_factor")) if isinstance(fv, str) else int(fv)
                        if fi not in known_factors:
                            known_factors.append(fi)
                except Exception:
                    pass
        instance_secret = instance_secret_hex or dbmod.get_meta(conn0, "instance_secret", "default")
        if isinstance(instance_secret, str):
            instance_secret = instance_secret.encode()
    finally:
        conn0.close()

    max_gf = policy["leases"].get("max_gate_failed_per_lease", 10)
    max_ff = policy["leases"].get("max_findings_per_lease", 4)
    # Pre-check caps on current DB:
    conn1 = dbmod.connect(db_path)
    try:
        gf_now = _lease_gate_fail_count_tx(conn1, lease_id)
        ff_now = _lease_findings_count_tx(conn1, lease_id)
    finally:
        conn1.close()
    if rtype == "finding" and ff_now >= max_ff:
        raise EngineError(400, f"max non-failed findings per lease reached ({max_ff}); close coverage or release lease")
    if gf_now >= max_gf:
        raise EngineError(429, f"max gate-failed attempts per lease reached ({max_gf})")

    sid_preview = "PENDING-GATE"
    if gate_runner is not None:
        gate_res = gate_runner(sub, task, bstore["dir"], bstore["pub"], bstore["manifest"], bstore["ground"], known_factors, policy)
    else:
        gate_res = verify_submission(sub, task, bstore["dir"], bstore["pub"], bstore["manifest"], bstore["ground"],
                                     known_factors, policy, instance_secret=instance_secret if isinstance(instance_secret, bytes) else str(instance_secret).encode(),
                                     submission_id="attempt-" + secrets.token_hex(8))

    now = time.time()
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        # Re-verify lease & token state under write lock:
        trow = conn.execute("SELECT * FROM tokens WHERE token_hash=? AND revoked=0", (token_row["token_hash"],)).fetchone()
        if not trow:
            raise EngineError(401, "token revoked")
        _require_task_tier(_live_tier_tx(conn, token_row, trow["tier"], policy))
        lease = _find_lease_for_token(conn, lease_id, token_row)
        if lease["status"] != "active":
            raise EngineError(400, f"lease became {lease['status']} while gate ran")

        if not gate_res["pass"]:
            sid = next_id_tx(conn, "next_gatefail_num", "GF", width=6)
            conn.execute(
                "INSERT INTO submissions (id, task_id, lease_id, target_id, contributor_id, model_family, family_group, record_type, kind, summary, status, claimed_severity, payload_json, gate_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'gate_failed', ?,?,?,?,?)",
                (sid, task["id"], lease_id, task["target_id"], trow["contributor_id"], trow["model_family"], trow["family_group"], sub["record_type"], task["kind"], str(sub.get("summary", ""))[:300],
                 (sub.get("finding") or {}).get("claimed_severity"), dbmod.canonical_json(sub), dbmod.canonical_json(gate_res), now, now),
            )
            conn.execute("COMMIT")
            return {"submission_id": sid, "status": "gate_failed", "gate_pass": False, "errors": gate_res["errors"], "gate": gate_res}

        if sub["record_type"] == "coverage":
            sid = next_id_tx(conn, "next_c_num", "C")
            if gate_res["is_coverage"] and gate_res["witness_verified"]:
                status = "verified"
            else:
                status = "recorded"  # LLM coverage structure/pins checked, self-reported until reviewed
            conn.execute(
                "INSERT INTO submissions (id, task_id, lease_id, target_id, contributor_id, model_family, family_group, record_type, kind, summary, claim_key, status, payload_json, gate_json, created_at, updated_at, decided_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?, ?,?,?,?)",
                (sid, task["id"], lease_id, task["target_id"], trow["contributor_id"], trow["model_family"], trow["family_group"], "coverage", task["kind"], sub.get("summary", ""),
                 gate_res.get("claim_key"), status, dbmod.canonical_json(sub), dbmod.canonical_json(gate_res), now, now, now if status == "verified" else None),
            )
            # Update known_factors for factor-bearing coverage:
            rec = gate_res.get("recomputed", {})
            novel_strs = rec.get("novel_prime_factors") or rec.get("verified_novel_factors") or []
            target_n = rec.get("target_n") or str(task.get("payload", {}).get("target_n", ""))
            added_factors = []
            if target_n and novel_strs:
                for fs in novel_strs:
                    fi = int(fs)
                    ex = conn.execute("SELECT 1 FROM known_factors WHERE target_n=? AND factor=?", (str(target_n), str(fi))).fetchone()
                    if not ex:
                        conn.execute("INSERT INTO known_factors (target_n, factor, source_submission_id, created_at) VALUES (?,?,?,?)", (str(target_n), str(fi), sid, now))
                        added_factors.append(str(fi))
            # Handle partial_factorization race: if another worker added all these factors while our gate ran:
            if task["kind"] in ("partial_factorization", "ecm_range") and not added_factors and not errors_if_zero_is_ok(task["kind"]):
                # All factors found were simultaneously recorded by someone else -> mark duplicate corroboration
                conn.execute("UPDATE submissions SET status='duplicate', updated_at=? WHERE id=?", (now, sid))
                status = "duplicate"
            # Increment task completed_slots and close lease for verified coverage:
            if status in ("verified", "recorded"):
                conn.execute("UPDATE tasks SET completed_slots = completed_slots + 1 WHERE id=?", (task["id"],))
                t_after = conn.execute("SELECT slots, completed_slots FROM tasks WHERE id=?", (task["id"],)).fetchone()
                if t_after and t_after["completed_slots"] >= t_after["slots"]:
                    conn.execute("UPDATE tasks SET status='completed' WHERE id=? AND status='open'", (task["id"],))
            # Close task lease on verified coverage or LLM coverage note:
            conn.execute("UPDATE leases SET status='submitted', reason='submitted', updated_at=? WHERE id=?", (now, lease_id))
            conn.execute("COMMIT")
            return {"submission_id": sid, "status": status, "gate_pass": True, "gate": gate_res, "novel_factors_recorded": added_factors}

        # Finding submission:
        claim_key = gate_res.get("claim_key")
        dup_of = None
        if claim_key:
            ex = conn.execute(
                "SELECT id, contributor_id, status, claimed_severity FROM submissions WHERE claim_key=? AND record_type='finding' AND status NOT IN ('gate_failed','duplicate','refuted','veto') ORDER BY created_at ASC LIMIT 1",
                (claim_key,),
            ).fetchone()
            if ex and ex["contributor_id"] != trow["contributor_id"]:
                dup_of = ex["id"]

        sid = next_id_tx(conn, "next_f_num", "F")
        fobj = sub.get("finding", {})
        status = "duplicate" if dup_of else "review_open"
        conn.execute(
            "INSERT INTO submissions (id, task_id, lease_id, target_id, contributor_id, model_family, family_group, record_type, kind, summary, claim_key, status, claimed_severity, dedup_of, payload_json, gate_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, task["id"], lease_id, task["target_id"], trow["contributor_id"], trow["model_family"], trow["family_group"], "finding", fobj.get("finding_type", "math"),
             fobj.get("summary", sub.get("summary", "")), claim_key, status, fobj.get("claimed_severity"), dup_of, dbmod.canonical_json(sub), dbmod.canonical_json(gate_res), now, now),
        )
        linked_review = False
        if dup_of:
            # Auto-corroborate primary if this contributor hasn't reviewed primary this round:
            pri = conn.execute("SELECT * FROM submissions WHERE id=?", (dup_of,)).fetchone()
            if pri:
                already_r = conn.execute("SELECT 1 FROM reviews WHERE submission_id=? AND reviewer_contributor_id=? AND review_round=?",
                                         (dup_of, trow["contributor_id"], pri["review_round"])).fetchone()
                req_impl_dup = bool((gate_res.get("recomputed") or {}).get("requires_implementation_reproduction", gate_res.get("requires_implementation_reproduction", False)))
                if not already_r and pri["status"] not in FINAL_STATUSES and not req_impl_dup:
                    sa = sev_lower_of(fobj.get("claimed_severity", pri["claimed_severity"]), pri["claimed_severity"])
                    rid = next_id_tx(conn, "next_r_num", "R")
                    conn.execute(
                        "INSERT INTO reviews (id, submission_id, review_round, reviewer_contributor_id, model_family, family_group, verdict, severity_assessment, rationale, gate_json, is_reproduction, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (rid, dup_of, pri["review_round"], trow["contributor_id"], trow["model_family"], trow["family_group"], "valid", sa,
                         "Independent gate-verified reproduction of the identical canonical witness (auto-linked corroboration).",
                         dbmod.canonical_json({"reproduction_of": sid, "witness_verified": True}), 1, now),
                    )
                    linked_review = True
                    evaluate_quorum_tx(conn, dup_of, policy)
        else:
            evaluate_quorum_tx(conn, sid, policy)

        conn.execute("COMMIT")
        s_after = conn.execute("SELECT status, decided_severity FROM submissions WHERE id=?", (sid,)).fetchone()
        return {
            "submission_id": sid, "status": s_after["status"], "decided_severity": s_after["decided_severity"],
            "gate_pass": True, "dedup_of": dup_of, "linked_review_added": linked_review, "gate": gate_res,
        }
    except EngineError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    except Exception as e:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise EngineError(500, f"submission persistence failed: {type(e).__name__}: {e}")
    finally:
        conn.close()


def errors_if_zero_is_ok(kind):
    # partial_factorization with zero novel factors was already rejected by gate; ecm_range null results legitimately have zero novel factors:
    return kind in ("partial_factorization",)


# ---------------------------------------------------------------------------
# Reviews
# ---------------------------------------------------------------------------

def submit_review(db_path, policy, store, token_row, body):
    _require_task_tier(token_row.get("tier"))
    sid = body.get("submission_id")
    lease_id = body.get("lease_id")
    verdict = body.get("verdict")
    sev_assess = body.get("severity_assessment")
    rationale = body.get("rationale", "")
    if not sid or not lease_id:
        raise EngineError(400, "review requires submission_id and active review lease_id")
    allowed_verdicts = (policy["finding_verdicts"]["support"] + policy["finding_verdicts"]["refute"] + policy["finding_verdicts"]["other"])
    if verdict not in allowed_verdicts:
        raise EngineError(400, f"verdict must be one of {allowed_verdicts}")
    if not isinstance(rationale, str) or len(rationale.strip()) < 60:
        raise EngineError(400, "review rationale must be at least 60 characters explaining what you checked")
    if sev_assess is not None and sev_assess not in policy["severity_levels"]:
        raise EngineError(400, f"severity_assessment {sev_assess!r} invalid")

    now = time.time()
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        lease = _find_lease_for_token(conn, lease_id, token_row)
        if lease["lease_type"] != "review" or lease["subject_submission_id"] != sid:
            raise EngineError(400, "lease is not a review lease for this submission")
        if lease["status"] != "active":
            raise EngineError(400, f"review lease is {lease['status']}")

        srow = conn.execute("SELECT * FROM submissions WHERE id=?", (sid,)).fetchone()
        if not srow:
            raise EngineError(404, f"submission {sid} not found")
        s = dict(srow)
        if s["contributor_id"] == token_row["contributor_id"]:
            raise EngineError(403, "independence rule: cannot review your own work")
        if s["status"] in ("gate_failed", "duplicate", "withdrawn", "verified"):
            raise EngineError(400, f"submission status {s['status']} is not open for review leases")
        # Reviewer token's fixed family group (re-read live from tokens table):
        trow = conn.execute("SELECT * FROM tokens WHERE token_hash=? AND revoked=0", (token_row["token_hash"],)).fetchone()
        if not trow:
            raise EngineError(401, "token revoked")
        _require_task_tier(_live_tier_tx(conn, token_row, trow["tier"], policy))

        if s["record_type"] == "finding":
            cl_sev = s["claimed_severity"] or "informational"
            if sev_assess is None:
                sev_assess = cl_sev
            if verdict == "valid-narrower" and sev_rank(sev_assess) >= sev_rank(cl_sev):
                raise EngineError(400, f"valid-narrower requires severity_assessment strictly below claimed {cl_sev}")

        dup_of = body.get("duplicate_of")
        if verdict == "duplicate-of":
            if not dup_of:
                raise EngineError(400, "duplicate-of verdict requires duplicate_of submission ID")
            if not conn.execute("SELECT 1 FROM submissions WHERE id=?", (dup_of,)).fetchone():
                raise EngineError(400, f"duplicate_of target {dup_of} does not exist")

        # Machine re-verification of stored finding witness (independent server-side check):
        gate_recheck = {}
        if s["record_type"] == "finding":
            payload = json.loads(s["payload_json"])
            fobj = payload.get("finding", {})
            wtype = fobj.get("witness_type")
            bstore = store.get(s["target_id"])
            if wtype:
                wok, werrs, cw, wrec = verify_witness(wtype, dict(fobj.get("witness") or {}, _pins=fobj.get("pins") or []), bstore["pub"], bstore["ground"], policy, baseline_dir=bstore["dir"], manifest=bstore["manifest"])
                gate_recheck = {"witness_type": wtype, "reproduced_math_witness": wok, "errors": werrs}
                if not wok and verdict in policy["finding_verdicts"]["support"]:
                    raise EngineError(400, f"server re-check failed to reproduce math witness ({werrs[:2]}); cannot cast support verdict")

        rid = next_id_tx(conn, "next_r_num", "R")
        try:
            conn.execute(
                "INSERT INTO reviews (id, submission_id, review_round, reviewer_contributor_id, model_family, family_group, verdict, severity_assessment, duplicate_of, rationale, gate_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, sid, s["review_round"], trow["contributor_id"], trow["model_family"], trow["family_group"], verdict, sev_assess, dup_of, rationale, dbmod.canonical_json(gate_recheck), now),
            )
        except Exception as e:
            raise EngineError(400, f"review already recorded for this contributor in current review round (or constraint error): {type(e).__name__}")

        conn.execute("UPDATE leases SET status='submitted', reason='submitted', updated_at=? WHERE id=?", (now, lease_id))
        new_status = evaluate_quorum_tx(conn, sid, policy)
        snap = quorum_snapshot_tx(conn, dict(conn.execute("SELECT * FROM submissions WHERE id=?", (sid,)).fetchone()), policy)
        conn.execute("COMMIT")
        return {"review_id": rid, "submission_id": sid, "status": new_status, "quorum": snap}
    except EngineError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    except Exception as e:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise EngineError(500, f"review failed: {type(e).__name__}: {e}")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Admin decisions
# ---------------------------------------------------------------------------

def apply_admin_decision(db_path, policy, admin_row, body):
    if admin_row["tier"] != "admin":
        raise EngineError(403, "admin tier token required for maintainer decisions")
    sid = body.get("submission_id")
    outcome = body.get("outcome")
    sev = body.get("severity")
    note = body.get("note", "")
    if sev is not None and sev not in policy["severity_levels"]:
        raise EngineError(400, f"invalid severity {sev!r}")
    now = time.time()
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        s = conn.execute("SELECT * FROM submissions WHERE id=?", (sid,)).fetchone()
        if not s:
            raise EngineError(404, f"submission {sid} not found")
        dec_sev = s["decided_severity"] or s["claimed_severity"]
        new_status = s["status"]
        dedup_of = s["dedup_of"]
        if outcome in ("accepted", "rescoped"):
            if not sev:
                raise EngineError(400, f"{outcome} decision requires severity")
            if outcome == "rescoped" and sev_rank(sev) > sev_rank(s["claimed_severity"]):
                raise EngineError(400, "rescoped severity must be <= claimed_severity")
            new_status = outcome
            dec_sev = sev
            admin_decided = 1
        elif outcome == "refuted":
            new_status = "refuted"
            dec_sev = sev or s["claimed_severity"]
            admin_decided = 1
        elif outcome == "duplicate":
            if not body.get("duplicate_of"):
                raise EngineError(400, "duplicate outcome requires duplicate_of")
            if not conn.execute("SELECT 1 FROM submissions WHERE id=?", (body["duplicate_of"],)).fetchone():
                raise EngineError(404, "duplicate_of target not found")
            new_status = "duplicate"
            dedup_of = body["duplicate_of"]
            admin_decided = 1
        elif outcome == "veto":
            new_status = "veto"
            admin_decided = 1
        elif outcome in ("reopen", "reopened"):
            new_status = "review_open"
            admin_decided = 0
            dec_sev = None
        else:
            raise EngineError(400, "outcome must be accepted|refuted|duplicate|rescoped|veto|reopen")

        if outcome in ("reopen", "reopened"):
            conn.execute("UPDATE submissions SET status='review_open', review_round=review_round+1, decided_at=NULL, decided_severity=NULL, admin_decided=0, updated_at=? WHERE id=?",
                         (now, sid))
        else:
            conn.execute("UPDATE submissions SET status=?, decided_severity=?, dedup_of=?, admin_decided=?, decided_at=?, updated_at=? WHERE id=?",
                         (new_status, dec_sev, dedup_of, admin_decided, now, now, sid))
        outcome_str = "reopened" if outcome in ("reopen", "reopened") else outcome
        conn.execute("INSERT INTO decisions (submission_id, admin_id, kind, outcome, severity, note, created_at) VALUES (?,?,?,?,?,?,?)",
                     (sid, admin_row["contributor_id"], "decision", outcome_str, sev or dec_sev, note, now))
        if outcome in ("reopen", "reopened"):
            evaluate_quorum_tx(conn, sid, policy)
        conn.execute("COMMIT")
        row_after = conn.execute("SELECT status, decided_severity, review_round FROM submissions WHERE id=?", (sid,)).fetchone()
        return {"submission_id": sid, "status": row_after["status"], "decided_severity": row_after["decided_severity"], "review_round": row_after["review_round"]}
    except EngineError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()


def public_submission_dict(conn, row, include_payload=True):
    s = dict(row)
    s["payload"] = json.loads(s.pop("payload_json"))
    s["gate"] = json.loads(s.pop("gate_json"))
    return s
