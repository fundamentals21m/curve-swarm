"""Deterministic points engine (policy-driven, transparent and unit-testable).

Scoring rewards confirmed findings, matched reviews and machine-verified coverage, and penalizes
refuted findings, rubber-stamp approvals on later-refuted findings, false refutations of later-accepted
findings, overclaiming severity, and repeated gate-failing submissions. Points alone never confer truth:
statuses come from the gate + quorum + admin badge rules, not from points.
"""
import time
from collections import defaultdict

SEV_ORDER = ["informational", "low", "medium", "high", "critical"]
ACCEPTED_OUTCOMES = ("accepted", "rescoped")


def compute_points(submissions, reviews, policy):
    """submissions and reviews are lists of dict-like rows (dicts or sqlite3.Row)."""
    pts_cfg = policy["points"]
    rates = policy.get("rates", {})
    now_day = int(time.time() // 86400)

    sub_by_id = {s["id"]: s for s in submissions}
    by_contrib = defaultdict(lambda: {"total": 0, "findings": 0, "reviews": 0, "coverage": 0, "penalties": 0, "gate_fail_penalties": 0, "details": []})

    def add(cid, bucket, amount, reason, ref_id=""):
        amount = int(round(amount))
        if amount == 0:
            return
        rec = by_contrib[cid]
        rec[bucket] += amount
        rec["total"] += amount
        rec["details"].append({"amount": amount, "reason": reason, "ref": ref_id})

    # Per-day counters for gate failures and duplicates:
    gate_fails_day = defaultdict(int)
    dup_day = defaultdict(int)
    cov_day = defaultdict(lambda: defaultdict(int))
    today = int(time.time() // 86400)

    for s in submissions:
        st = s["status"]
        cid = s["contributor_id"]
        day = int((s["created_at"] or time.time()) // 86400)
        if st == "gate_failed":
            gate_fails_day[(cid, day)] += 1
            if gate_fails_day[(cid, day)] > rates.get("daily_gate_failed_free", 5):
                pen = pts_cfg.get("gate_failed_after_free_penalty", -10)
                rec = by_contrib[cid]
                rec["gate_fail_penalties"] += pen
                rec["total"] += pen
            continue
        if s["record_type"] == "coverage":
            if st == "verified":
                cov_day[cid][day] += 0  # accumulate amount below respecting cap per UTC day
            continue
        # Finding submissions:
        dec_sev = s["decided_severity"] or s["claimed_severity"] or "informational"
        cl_sev = s["claimed_severity"] or dec_sev
        if st in ACCEPTED_OUTCOMES:
            base = pts_cfg["finding_accepted"].get(dec_sev, 0)
            ci = SEV_ORDER.index(cl_sev) if cl_sev in SEV_ORDER else 0
            di = SEV_ORDER.index(dec_sev) if dec_sev in SEV_ORDER else 0
            if ci - di >= 2:
                base = int(round(base * pts_cfg.get("overclaim_two_plus_tier_haircut", 0.7)))
            elif ci - di == 1:
                base = int(round(base * pts_cfg.get("overclaim_one_tier_haircut", 0.85)))
            add(cid, "findings", base, f"finding {st} at {dec_sev}", s["id"])
        elif st == "refuted":
            pen = pts_cfg["finding_refuted"].get(dec_sev or cl_sev, 0)
            add(cid, "penalties", pen, f"finding refuted ({dec_sev})", s["id"])
        elif st == "duplicate" and s.get("dedup_of"):
            # Linked independent reproduction/corroboration:
            key = (cid, day)
            dup_day[key] += 1
            if dup_day[key] <= rates.get("daily_duplicate_free", 2):
                add(cid, "findings", pts_cfg.get("duplicate_points", 10), "independent corroboration (duplicate witness linked)", s["dedup_of"])
            else:
                add(cid, "penalties", pts_cfg.get("duplicate_spam_penalty", -20), "duplicate spam beyond daily allowance", s["id"])

    # Coverage daily caps applied cleanly:
    cov_amounts = defaultdict(int)
    cov_cap = pts_cfg.get("coverage_daily_point_cap", 60)
    for s in submissions:
        if s["record_type"] == "coverage" and s["status"] == "verified":
            cid = s["contributor_id"]
            day = int((s["created_at"] or time.time()) // 86400)
            already = cov_amounts[(cid, day)]
            amt = pts_cfg.get("coverage_machine_verified", 5)
            give = max(0, min(amt, cov_cap - already))
            cov_amounts[(cid, day)] += give
            add(cid, "coverage", give, "machine-verified deterministic coverage", s["id"])
        elif s["record_type"] == "coverage" and s["status"] == "accepted":
            add(s["contributor_id"], "coverage", pts_cfg.get("coverage_reviewed_null", 10), "reviewed coverage note accepted", s["id"])

    # Review matching on final decided submissions (current review_round):
    for r in reviews:
        s = sub_by_id.get(r["submission_id"])
        if not s:
            continue
        if s["record_type"] != "finding":
            continue
        if int(r["review_round"]) != int(s["review_round"]):
            continue
        if r["reviewer_contributor_id"] == s["contributor_id"]:
            continue
        st = s["status"]
        if st not in ACCEPTED_OUTCOMES and st not in ("refuted",):
            continue
        dec_sev = s["decided_severity"] or s["claimed_severity"] or "informational"
        verdict = r["verdict"]
        support = verdict in ("valid", "valid-narrower")
        rcid = r["reviewer_contributor_id"]
        if st in ACCEPTED_OUTCOMES and support:
            add(rcid, "reviews", pts_cfg["review_matched_accept"].get(dec_sev, 0), f"matched support review on accepted finding ({dec_sev})", s["id"])
        elif st in ACCEPTED_OUTCOMES and not support and verdict != "duplicate-of":
            add(rcid, "penalties", pts_cfg["review_mismatched_refute"].get(dec_sev, 0), f"refute verdict on later-accepted finding ({dec_sev})", s["id"])
        elif st == "refuted" and verdict == "valid":
            add(rcid, "penalties", pts_cfg["review_mismatched_accept"].get(dec_sev, 0), f"rubber-stamp valid review on later-refuted finding ({dec_sev})", s["id"])

    out = {}
    for cid, rec in by_contrib.items():
        rec2 = dict(rec)
        rec2["details"] = rec2["details"][:100]
        out[cid] = rec2
    return out
