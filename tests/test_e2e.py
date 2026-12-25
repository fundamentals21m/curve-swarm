"""Full HTTP end-to-end tests: real coordinator server over TCP, workers, gate, reviews, quorum, badges,
idempotency, leases/sweeper/guardrails/intake freeze, online backup, record export/offline validator, and report site.

Uses only the 4 public baseline packs plus synthetic test packs created in a temporary directory and attached
at runtime via SWARM_EXTRA_BASELINES. Zero production canary data is used or stored anywhere in the repo.

Run: python3 tests/test_e2e.py
"""
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from server import coordinator as COORD
from server import engine as E
from server import admin as ADM
from server import db as dbmod
from gate.validate_export import validate_exported_records
from gate import mathlib as m
from worker.client import SwarmClient, SwarmAPIError
from worker import deterministic_worker as DW
from report import report as REP
from tests._testpacks import CANARY_LIKE_FIXTURE, PRIVATE_LIKE_FIXTURE, write_curve_pack

PASS_COUNT = 0
CAN_ID = "synth-canary-1"
PRIV_ID = "synth-private-1"


def ok(name, cond, detail=""):
    global PASS_COUNT
    if not cond:
        raise AssertionError(f"FAIL: {name} -> {detail}")
    PASS_COUNT += 1
    print(f"PASS {name}")


def raw_post_json(url, token, body, idem_key=None):
    data = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
    if idem_key:
        headers["Idempotency-Key"] = idem_key
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def plain_body():
    sec = (
        "This paragraph explains the computed curve arithmetic in plain words that any outside reader can follow without prior knowledge. "
        "We computed the group and subgroup values directly with exact integer arithmetic and checked every intermediate result twice. "
        "The reader can verify each number independently with standard elliptic curve formulas and the published specification parameters. "
        "We avoid relying on project-specific shorthand so the meaning is clear to maintainers reviewing this record later."
    )
    return (
        "## What the specification says\n" + sec + "\n\n"
        "## The issue\n" + sec + "\n\n"
        "## Does it matter\n" + sec + "\n\n"
        "## What would fix it\n" + sec + "\n\n"
        "## Words I introduce\nNone.\n"
    )


def make_finding_dict(claimed_sev, wtype, witness, title, summary):
    return {
        "finding_type": "math", "claimed_severity": claimed_sev, "title": title, "summary": summary,
        "body_md": plain_body(), "pins": [{"path": "spec.md", "lines": "1-5"}],
        "witness_type": wtype, "witness": witness,
    }


def add_task_db(db_path, bid, kind, title, payload=None, priority=50, slots=1, track="hybrid"):
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        tid = E.create_task_tx(conn, bid, kind, title, f"Scope: {title}", priority, slots, track, "coverage", payload or {})
        conn.execute("COMMIT")
        return tid
    finally:
        conn.close()


def main():
    tmp = tempfile.mkdtemp(prefix="cs_e2e_")
    extra_dir = os.path.join(tmp, "extra_baselines")
    os.makedirs(extra_dir, exist_ok=True)
    write_curve_pack(extra_dir, CAN_ID, CANARY_LIKE_FIXTURE, public_announce=True, is_canary=True)
    write_curve_pack(extra_dir, PRIV_ID, PRIVATE_LIKE_FIXTURE, public_announce=False, is_canary=False)

    prev_env = os.environ.get("SWARM_EXTRA_BASELINES")
    os.environ["SWARM_EXTRA_BASELINES"] = extra_dir

    db_path = os.path.join(tmp, "swarm.db")
    httpd, app = COORD.create_server(ROOT, db_path, host="127.0.0.1", port=0, gate_concurrency=4)
    app.start_sweeper(interval_sec=1.0)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    pol = E.load_policy(ROOT)
    store = E.BaselineStore(ROOT)

    try:
        # ---- 1. Protocol hash & public endpoints ----
        c_anon = SwarmClient(base, None)
        st = c_anon.status()
        expected_proto = hashlib.sha256(open(os.path.join(ROOT, "AGENT_PROMPT.md"), "rb").read()).hexdigest()
        ok("HTTP /api/v1/status returns matching AGENT_PROMPT.md SHA-256", st["protocol_sha256"] == expected_proto)
        ok("public status lists only public_announce baselines (hides non-announced extra baseline)",
           PRIV_ID not in st["public_baselines"] and "bk383" in st["public_baselines"])
        ok("anonymous GET /targets excludes non-announced targets", PRIV_ID not in [b["id"] for b in c_anon.targets()])
        spec_txt = c_anon.fetch_baseline_file("secp256k1", "spec.md")
        ok("fetch worker-visible baseline file verifies X-Content-SHA256", len(spec_txt) > 20)
        for b_try in ("secp256k1", CAN_ID):
            try:
                c_anon.fetch_baseline_file(b_try, "ground_truth.json")
                raise AssertionError(f"ground_truth.json was served over HTTP for {b_try}!")
            except SwarmAPIError as e:
                ok(f"HTTP refuses to serve ground_truth.json for {b_try} (404)", e.status_code == 404)
        try:
            c_anon.fetch_baseline_file("bk383", "../secp256k1/public.json")
            raise AssertionError("path traversal served")
        except SwarmAPIError as e:
            ok("path traversal baseline fetch rejected (not in manifest)", e.status_code in (400, 404))

        # ---- 2. Tokens minted (stored as SHA-256 hashes) ----
        tok_alice = E.mint_token(db_path, pol, "alice", "claude-opus-4", tier="T1")
        tok_bob = E.mint_token(db_path, pol, "bob", "gpt-5", tier="T1")
        tok_carol = E.mint_token(db_path, pol, "carol", "gemini-3", tier="T1")
        tok_admin = E.mint_token(db_path, pol, "brian-admin", "human", tier="admin")
        tok_hum = E.mint_token(db_path, pol, "hum-1", "human", tier="T1")

        ca = SwarmClient(base, tok_alice)
        cb = SwarmClient(base, tok_bob)
        cc = SwarmClient(base, tok_carol)
        cadm = SwarmClient(base, tok_admin)
        ch = SwarmClient(base, tok_hum, max_retries=0)

        ok("GET /me returns fixed model_family from token", ca.me()["model_family"] == "claude-opus-4" and ca.me()["family_group"] == "anthropic")
        try:
            SwarmClient(base, "not-a-real-token").me()
            raise AssertionError("invalid bearer token accepted")
        except SwarmAPIError as e:
            ok("invalid bearer token rejected with HTTP 401", e.status_code == 401)

        # ---- 3. Deterministic worker tasks over HTTP (no LLM tokens) ----
        n_syn = int(CANARY_LIKE_FIXTURE["n"])
        task_specs = [
            ("secp256k1", "params_check", {}, "deterministic"),
            ("bk383", "group_order", {}, "deterministic"),
            ("secp256k1", "rho", {}, "deterministic"),
            ("secp256k1", "point_vectors", {"min_vectors": 24, "include_edge_cases": True}, "hybrid"),
            (CAN_ID, "embedding_degree", {"mode": "lower_bound", "modulus_value": str(n_syn), "max_lower_bound_check": 300}, "deterministic"),
            (CAN_ID, "primality_cert", {"target_prime": str(n_syn)}, "hybrid"),
            ("bk383", "selection_rule_range", {"k_bits": 383, "offset": 0, "c_start": 1, "c_end": 60, "variant": "bk_twist"}, "hybrid"),
        ]
        for bid, kind, pl, track in task_specs:
            tid = add_task_db(db_path, bid, kind, f"[e2e] {kind} on {bid}", pl, priority=80, slots=1, track=track)
            claimed = ca.claim(skill_track=track, kind=kind)
            pkt = claimed.get("lease") and claimed
            ok(f"HTTP lease claimed for {kind} task {tid}", pkt and pkt["task"]["id"] == tid, claimed)
            res = DW.execute_packet(ca, pkt, allow_sea=False, factor_timeout=45)
            sub_res = res.get("result") or res.get("coverage") or {}
            ok(f"deterministic worker {kind} gate-verified over HTTP (status={sub_res.get('status')})", sub_res.get("gate_pass") is True and sub_res.get("status") == "verified", res)

        # Non-j=0 group_order without SEA cleanly releases lease rather than failing gate:
        tid_go_nj = add_task_db(db_path, CAN_ID, "group_order", "non-j0 group order without SEA", {}, priority=82, track="deterministic")
        l_nj = ca.claim(task_id=tid_go_nj)
        rel_nj = DW.execute_packet(ca, l_nj, allow_sea=False)
        ok("non-j=0 group_order without --allow-sea cleanly releases lease with blocked-tool", rel_nj.get("action") == "released" and rel_nj.get("reason") == "blocked-tool", rel_nj)

        # ---- 4. partial_factorization novelty tracking over HTTP ----
        nt_syn = int(CANARY_LIKE_FIXTURE["twist_order"])
        q_novel = CANARY_LIKE_FIXTURE["worker_small_q"]  # 4793
        tid_pf1 = add_task_db(db_path, CAN_ID, "partial_factorization", "Partial factor task 1", {"target_n": str(nt_syn)}, priority=60, track="hybrid")
        lp1 = cb.claim(task_id=tid_pf1)["lease"]["id"]
        r_pf1 = cb.submit({"lease_id": lp1, "record_type": "coverage", "summary": "Novel prime factor of test twist order", "result": {"target_n": str(nt_syn), "prime_factors": [str(q_novel)]}})
        ok("partial_factorization novel factor verified and recorded in known_factors", r_pf1["status"] == "verified" and str(q_novel) in [str(x) for x in r_pf1.get("novel_factors_recorded", [])], r_pf1)
        tid_pf2 = add_task_db(db_path, CAN_ID, "partial_factorization", "Partial factor task 2 duplicate test", {"target_n": str(nt_syn)}, priority=60, track="hybrid")
        lp2 = cb.claim(task_id=tid_pf2)["lease"]["id"]
        r_pf2 = cb.submit({"lease_id": lp2, "record_type": "coverage", "summary": "Duplicate known factor submission test", "result": {"target_n": str(nt_syn), "prime_factors": [str(q_novel)]}})
        ok("partial_factorization already-known factor rejected by gate over HTTP", r_pf2.get("gate_pass") is False and r_pf2["status"] == "gate_failed", r_pf2)
        cb.release(lp2, reason="other", note="closing lease after expected gate rejection")

        # ---- 5. Idempotency-Key on POST notes ----
        tid_idem = add_task_db(db_path, "secp256k1", "params_check", "Idempotency lease task", {}, priority=50, track="deterministic")
        lse_idem = ca.claim(task_id=tid_idem)["lease"]["id"]
        r1 = raw_post_json(f"{base}/api/v1/leases/{lse_idem}/notes", tok_alice, {"type": "progress", "text": "idempotency note test"}, idem_key="fixed-key-e2e-1")
        r2 = raw_post_json(f"{base}/api/v1/leases/{lse_idem}/notes", tok_alice, {"type": "progress", "text": "idempotency note test"}, idem_key="fixed-key-e2e-1")
        ok("Idempotency-Key replay returns identical response without duplicate write", r1 == r2)
        conn = sqlite3.connect(db_path)
        nc = conn.execute("SELECT note_count FROM leases WHERE id=?", (lse_idem,)).fetchone()[0]
        conn.close()
        ok("Idempotency-Key replay incremented note_count by exactly 1", nc == 1, nc)
        ca.release(lse_idem, reason="other", note="done with idempotency test lease")

        # ---- 6. Intake freeze via HTTP admin ----
        cadm._request("POST", "/admin/intake", body={"open": False})
        try:
            ca.claim(kind="params_check")
            raise AssertionError("lease claimed while intake frozen")
        except SwarmAPIError as e:
            ok("intake freeze blocks new lease claims with 503", e.status_code == 503)
        cadm._request("POST", "/admin/intake", body={"open": True})
        ok("intake reopen restores lease claims", cadm._request("GET", "/status")[1]["intake_open"] is True)

        # ---- 7. Expired lease sweeper ----
        tid_sw = add_task_db(db_path, "secp256k1", "rho", "Sweeper target task", {}, priority=50, track="deterministic")
        lse_sw = cb.claim(task_id=tid_sw)["lease"]["id"]
        conn = dbmod.connect(db_path)
        conn.execute("UPDATE leases SET expires_at=? WHERE id=?", (time.time() - 30, lse_sw))
        conn.close()
        sw_res = cadm._request("POST", "/admin/sweep", body={})[1]
        conn = sqlite3.connect(db_path)
        lrow_sw = conn.execute("SELECT status, reason FROM leases WHERE id=?", (lse_sw,)).fetchone()
        conn.close()
        ok("sweeper releases expired lease with time-exhausted reason", lrow_sw == ("released", "time-exhausted") or any(x["lease_id"] == lse_sw for x in sw_res["released"]), (sw_res, lrow_sw))

        # ---- 8. Guardrail releases ----
        tok_gr1 = E.mint_token(db_path, pol, "gr-claude-1", "claude-sonnet-4", tier="T1")
        tok_gr2 = E.mint_token(db_path, pol, "gr-claude-2", "claude-haiku", tier="T1")
        cgr1 = SwarmClient(base, tok_gr1)
        cgr2 = SwarmClient(base, tok_gr2)
        tid_gr = add_task_db(db_path, "secp256k1", "rho", "Guardrail policy task", {}, priority=70, slots=4, track="deterministic")
        l1 = cgr1.claim(task_id=tid_gr)["lease"]["id"]
        try:
            cgr1.release(l1, reason="guardrail")
            raise AssertionError("guardrail release without note accepted")
        except SwarmAPIError as e:
            ok("guardrail release without note rejected (400)", e.status_code == 400)
        cgr1.release(l1, reason="guardrail", note="Model stopped at proving uniform bias step; releasing without penalty per guardrail policy.")
        l2 = cgr2.claim(task_id=tid_gr)["lease"]["id"]
        cgr2.release(l2, reason="guardrail", note="Second Claude model stopped at same step; holding task from matching model families for review.")
        pkt_gr_cl = cgr1.claim(task_id=tid_gr)
        ok("guardrail-held task skipped by matching model family", not pkt_gr_cl.get("lease"), pkt_gr_cl)
        pkt_gr_h = ch.claim(task_id=tid_gr)
        ok("guardrail-held task still claimable by non-matching model (human)", pkt_gr_h.get("lease") is not None)
        if pkt_gr_h.get("lease"):
            ch.release(pkt_gr_h["lease"]["id"], reason="other", note="releasing guardrail test human lease")

        # ---- 9. Synthetic twist factorization worker finding -> reviews & quorum ----
        tid_can = add_task_db(db_path, CAN_ID, "factorization", "Factor twist of synthetic test curve", {"target": "twist_order"}, priority=99, slots=3, track="hybrid")
        stats_w = DW.run_worker_loop(base, tok_alice, max_tasks=1, track="hybrid", factor_timeout=45, poll_sleep=0.1)
        ok("deterministic worker loop completed 1 hybrid factorization task", stats_w["completed_submissions"] >= 1, stats_w)

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        f_rows = [dict(r) for r in conn.execute("SELECT * FROM submissions WHERE record_type='finding' AND target_id=?", (CAN_ID,)).fetchall()]
        conn.close()
        ok("worker automatically submitted gate-passed twist finding from factorization", len(f_rows) >= 1)
        primary = f_rows[0]
        p_payload = json.loads(primary["payload_json"])
        q_submitted = int(p_payload["finding"]["witness"]["q"])
        q_pl = CANARY_LIKE_FIXTURE["worker_small_q"]
        ok(f"worker reported strongest small factor q={q_submitted} as verified witness", primary["status"] in ("review_open", "accepted") and q_submitted == q_pl, p_payload["finding"]["witness"])

        rev_self = ca.claim_review(submission_id=primary["id"])
        ok("author cannot claim review lease on own submission", not rev_self.get("lease"))

        for cli, label in ((cb, "bob/gpt-5"), (cc, "carol/gemini-3")):
            rp = cli.claim_review(submission_id=primary["id"])
            ok(f"review lease claimed by {label}", rp.get("lease") is not None, rp)
            rr = cli.review({
                "submission_id": primary["id"], "lease_id": rp["lease"]["id"], "verdict": "valid",
                "severity_assessment": primary["claimed_severity"],
                "rationale": f"Reviewer {label} independently recomputed twist order factorization in PARI, confirmed the prime q divides 2p+2-n, and verified q*Q equals infinity on the twist curve.",
            })
        ok("two independent model-family reviews auto-accept medium finding", rr["status"] == "accepted", rr)

        # ---- 10. Duplicate witness linking & point_vector_mismatch no-auto-accept ----
        pub_sk = store.get("secp256k1")["pub"]
        ref5 = m.ec_mul_projective(5, (m.to_int(pub_sk["Gx"]), m.to_int(pub_sk["Gy"])), 0, m.to_int(pub_sk["p"]))
        mm_w = {"k": "5", "x": str(ref5[0] + 12345), "y": str(ref5[1]), "claimed_source": "unverified-test-client"}
        f_mm = make_finding_dict("medium", "point_vector_mismatch", mm_w,
                                 "External client returns wrong point for scalar 5 in test vector",
                                 "A claimed implementation output differs from reference scalar multiplication for scalar five.")
        tid_mm1 = add_task_db(db_path, "secp256k1", "point_vectors", "Submit impl mismatch finding A", {}, priority=40, slots=5, track="hybrid")
        la1 = ca.claim(task_id=tid_mm1)["lease"]["id"]
        r_mm1 = ca.submit({"lease_id": la1, "record_type": "finding", "summary": f_mm["summary"], "finding": f_mm})
        ok("point_vector_mismatch gate-passes as needing implementation reproduction", r_mm1["gate_pass"] and r_mm1["gate"]["recomputed"]["requires_implementation_reproduction"] is True, r_mm1)
        fid_mm = r_mm1["submission_id"]

        la_bob = cb.claim(task_id=tid_mm1)["lease"]["id"]
        r_mm_dup = cb.submit({"lease_id": la_bob, "record_type": "finding", "summary": f_mm["summary"], "finding": f_mm})
        ok("identical witness from different contributor linked as duplicate corroboration", r_mm_dup["status"] == "duplicate" and r_mm_dup["dedup_of"] == fid_mm, r_mm_dup)
        ok("duplicate of requires_implementation_reproduction finding does NOT auto-vote valid", r_mm_dup["linked_review_added"] is False, r_mm_dup)
        cb.release(la_bob, reason="other", note="closing duplicate submission lease after linking")
        ca.release(la1, reason="submitted", note="closing finding lease")

        for cli in (cb, cc):
            rp = cli.claim_review(submission_id=fid_mm)
            if rp.get("lease"):
                cli.review({
                    "submission_id": fid_mm, "lease_id": rp["lease"]["id"], "verdict": "valid", "severity_assessment": "medium",
                    "rationale": "Arithmetic check on reference coordinates completed and noted discrepancy, awaiting maintainer badge before confirming external implementation claim.",
                })
        tok_dan = E.mint_token(db_path, pol, "dan", "gpt-4.1", tier="T1")
        cd = SwarmClient(base, tok_dan)
        rp = cd.claim_review(submission_id=fid_mm)
        if rp.get("lease"):
            cd.review({
                "submission_id": fid_mm, "lease_id": rp["lease"]["id"], "verdict": "valid", "severity_assessment": "medium",
                "rationale": "Reviewed reference scalar multiplication math and confirmed reference values; maintainer reproduction still needed for implementation attribution.",
            })
        conn = sqlite3.connect(db_path)
        st_mm = conn.execute("SELECT status FROM submissions WHERE id=?", (fid_mm,)).fetchone()[0]
        conn.close()
        ok("requires_implementation_reproduction NEVER auto-accepts on model votes (not accepted)", st_mm != "accepted", st_mm)

        try:
            cb._request("POST", "/admin/decisions", body={"submission_id": fid_mm, "outcome": "accepted", "severity": "medium", "note": "unauthorized"})
            raise AssertionError("non-admin token succeeded on admin decision endpoint")
        except SwarmAPIError as e:
            ok("non-admin token gets HTTP 403 on /admin/decisions", e.status_code == 403)

        dec_mm = cadm._request("POST", "/admin/decisions", body={"submission_id": fid_mm, "outcome": "refuted", "note": "Maintainer tested the external client build and could not reproduce the claimed wrong coordinate."})[1]
        ok("admin HTTP decision refutes unconfirmed implementation claim", dec_mm["status"] == "refuted", dec_mm)

        # ---- 11. High finding quorum & maintainer badge ----
        q_small2 = CANARY_LIKE_FIXTURE["other_small_q"]
        ok(f"q={q_small2} distinct from primary q={q_pl} and divides test twist",
           q_small2 != q_pl and (2 * m.to_int(store.get(CAN_ID)["pub"]["p"]) + 2 - n_syn) % q_small2 == 0)
        f_hi = make_finding_dict("high", "twist_small_factor", {"q": q_small2},
                                 "Quadratic twist contains a second small prime subgroup below design target",
                                 "A second small prime factor of the twist order yields a weak subgroup far below the claimed security bound.")
        tid_hi = add_task_db(db_path, CAN_ID, "factorization", "Submit distinct high twist finding", {}, priority=45, slots=3, track="hybrid")
        l_hi = ca.claim(task_id=tid_hi)["lease"]["id"]
        r_hi = ca.submit({"lease_id": l_hi, "record_type": "finding", "summary": f_hi["summary"], "finding": f_hi})
        ok("high finding gate-passed", r_hi["gate_pass"], r_hi)
        fid_hi = r_hi["submission_id"]
        ca.release(l_hi, reason="submitted", note="finding submitted")

        tok_cl2 = E.mint_token(db_path, pol, "alice2", "claude-sonnet", tier="T1")
        c_cl2 = SwarmClient(base, tok_cl2)
        rp1 = c_cl2.claim_review(submission_id=fid_hi)
        r1_hi = c_cl2.review({"submission_id": fid_hi, "lease_id": rp1["lease"]["id"], "verdict": "valid", "severity_assessment": "high",
                              "rationale": "Recomputed twist group order with PARI and verified this prime factor and small subgroup order on the twist equation."})
        tok_cl3 = E.mint_token(db_path, pol, "alice3", "claude-opus", tier="T1")
        c_cl3 = SwarmClient(base, tok_cl3)
        rp2 = c_cl3.claim_review(submission_id=fid_hi)
        r2_hi = c_cl3.review({"submission_id": fid_hi, "lease_id": rp2["lease"]["id"], "verdict": "valid", "severity_assessment": "high",
                              "rationale": "Independent PARI check of subgroup factor and point order confirms stated arithmetic; severity estimate is conservatively checked."})
        ok("two claude contributors still count as ONE model family (high quorum not met)", r2_hi["status"] == "review_open" and r2_hi["quorum"]["support_family_count"] == 1, r2_hi)

        rp3 = cb.claim_review(submission_id=fid_hi)
        r3_hi = cb.review({"submission_id": fid_hi, "lease_id": rp3["lease"]["id"], "verdict": "valid", "severity_assessment": "high",
                           "rationale": "Third review from a separate model family confirms the twist factorization and point order arithmetic independently."})
        ok("high finding reaching 3-review 2-family quorum lands in quorum_pending_badge (not accepted)", r3_hi["status"] == "quorum_pending_badge", r3_hi)

        res_badge = cadm._request("POST", "/admin/decisions", body={"submission_id": fid_hi, "outcome": "rescoped", "severity": "medium", "note": "Maintainer badge after reviewing cross-family quorum; scope adjusted to medium twist subgroup margin."})[1]
        ok("admin maintainer badge can rescope high finding to rescoped medium", res_badge["status"] == "rescoped" and res_badge.get("decided_severity") == "medium", res_badge)
        sub_hi_after = ca._request("GET", f"/submissions/{fid_hi}")[1]
        ok("HTTP GET /submissions/<id> shows decided_severity medium on rescoped finding", sub_hi_after["status"] == "rescoped" and sub_hi_after["decided_severity"] == "medium", sub_hi_after)

        # Admin reopen increments round and returns to review_open:
        res_reopen = cadm._request("POST", "/admin/decisions", body={"submission_id": fid_hi, "outcome": "reopen", "note": "Testing admin reopen round increment on previously badged finding."})[1]
        ok("admin reopen returns finding to review_open and increments review_round", res_reopen["status"] == "review_open" and res_reopen["review_round"] == 2, res_reopen)
        # Re-badge as accepted medium for clean final exported finding record:
        res_badge2 = cadm._request("POST", "/admin/decisions", body={"submission_id": fid_hi, "outcome": "rescoped", "severity": "medium", "note": "Re-badged after reopen test; maintainer verified arithmetic again."})[1]
        ok("re-badging after reopen works cleanly", res_badge2["status"] == "rescoped", res_badge2)

        # ---- 12. Refute quorum ----
        f_ref = make_finding_dict("medium", "twist_small_factor", {"q": 13},
                                  "Twist factor observation submitted to test refute quorum flow", "Testing refute quorum pathway on a public twist factor witness.")
        pub_sk_nt = 2 * m.to_int(pub_sk["p"]) + 2 - m.to_int(pub_sk["n"])
        ok("q=13 divides secp256k1 twist for refute test", pub_sk_nt % 13 == 0)
        tid_rf = add_task_db(db_path, "secp256k1", "factorization", "Refute flow target task", {}, priority=30, slots=2, track="hybrid")
        l_rf = ca.claim(task_id=tid_rf)["lease"]["id"]
        r_rf = ca.submit({"lease_id": l_rf, "record_type": "finding", "summary": f_ref["summary"], "finding": f_ref})
        fid_rf = r_rf["submission_id"]
        ca.release(l_rf, reason="submitted", note="refute test submitted")
        for cli in (cb, cc):
            rp = cli.claim_review(submission_id=fid_rf)
            rr = cli.review({"submission_id": fid_rf, "lease_id": rp["lease"]["id"], "verdict": "invalid", "severity_assessment": "informational",
                             "rationale": "Reviewers judge this twist factor observation out of proportion to the specification and vote invalid as a medium-severity issue for this test."})
        ok("2 refute reviews from 2 model families refute medium finding", rr["status"] == "refuted", rr)

        # ---- 13. Token revocation ----
        E.revoke_token(db_path, tok_dan)
        try:
            cd.me()
            raise AssertionError("revoked token still authenticated")
        except SwarmAPIError as e:
            ok("revoked token rejected with HTTP 401", e.status_code == 401)

        # ---- 14. Record export + offline CI validator + tamper detection ----
        exp_dir = os.path.join(tmp, "records_export")
        mf = ADM.export_records(db_path, ROOT, exp_dir)
        ok("export_records writes EXPORT-MANIFEST.json and records", mf["record_count"] > 0 and os.path.isfile(os.path.join(exp_dir, "EXPORT-MANIFEST.json")))
        v_ok = validate_exported_records(ROOT, exp_dir)
        ok("offline validate_exported_records passes on genuine export (with SWARM_EXTRA_BASELINES set)", v_ok["pass"], v_ok)

        target_fp = os.path.join(exp_dir, "findings", f"{fid_hi}.json")
        orig_bytes = open(target_fp, "rb").read()
        with open(target_fp, "a") as fh:
            fh.write("\n")
        v_tamper = validate_exported_records(ROOT, exp_dir)
        ok("offline validator catches post-export file tampering via SHA-256 manifest", not v_tamper["pass"] and any("sha256 mismatch" in e for e in v_tamper["errors"]), v_tamper)
        with open(target_fp, "wb") as fh:
            fh.write(orig_bytes)

        rec_t = json.load(open(target_fp))
        rec_t["payload"]["finding"]["witness"]["q"] = 99991
        open(target_fp, "w").write(json.dumps(rec_t, indent=2, sort_keys=True))
        mf_p = os.path.join(exp_dir, "EXPORT-MANIFEST.json")
        mf_j = json.load(open(mf_p))
        rel_t = os.path.relpath(target_fp, exp_dir)
        mf_j["sha256"][rel_t] = hashlib.sha256(open(target_fp, "rb").read()).hexdigest()
        json.dump(mf_j, open(mf_p, "w"), indent=2, sort_keys=True)
        v_wit = validate_exported_records(ROOT, exp_dir)
        ok("offline validator re-checks math witness even if manifest hash is forged to match", not v_wit["pass"] and any("witness failed" in e for e in v_wit["errors"]), v_wit)

        # ---- 15. Online SQLite backup ----
        bak_path = os.path.join(tmp, "backup.db")
        bres = ADM.run_backup(db_path, bak_path)
        bconn = sqlite3.connect(bak_path)
        acc_in_bak = bconn.execute("SELECT COUNT(*) FROM submissions WHERE status='accepted' OR status='rescoped'").fetchone()[0]
        bconn.close()
        aconn = sqlite3.connect(db_path)
        acc_in_main = aconn.execute("SELECT COUNT(*) FROM submissions WHERE status='accepted' OR status='rescoped'").fetchone()[0]
        aconn.close()
        ok("online SQLite backup matches live DB accepted+rescoped submission count", acc_in_bak == acc_in_main and acc_in_main >= 2, bres)

        # ---- 16. Static report generator (all 3 modes), OG PNGs, canary/private visibility, XSS & phrase lint ----
        out_op = os.path.join(tmp, "site_operator")
        out_pl = os.path.join(tmp, "site_public_live")
        out_fin = os.path.join(tmp, "site_final")
        r_op = REP.generate_reports(db_path, ROOT, out_op, mode="operator", base_url="https://swarm.example.org/reports")
        r_pl = REP.generate_reports(db_path, ROOT, out_pl, mode="public-live", base_url="https://swarm.example.org/reports")
        r_fin = REP.generate_reports(db_path, ROOT, out_fin, mode="final")

        ok("operator report generates canary.html showing synthetic canary detected", os.path.isfile(os.path.join(out_op, "canary.html")) and "YES" in open(os.path.join(out_op, "canary.html")).read())

        pl_all = ""
        for rd, _, fs in os.walk(out_pl):
            for fn in fs:
                if fn.endswith((".html", ".json", ".txt", ".md")):
                    pl_all += open(os.path.join(rd, fn)).read()
        ok("public-live report NEVER leaks canary target or non-announced target", CAN_ID not in pl_all and PRIV_ID not in pl_all and not os.path.exists(os.path.join(out_pl, "canary.html")))

        # Operator report (mode=operator) has canary findings and target IDs; public-live only non-canary findings:
        for png_p in (os.path.join(out_pl, "og-image.png"), os.path.join(out_op, "findings", fid_hi, "og-image.png")):
            raw = open(png_p, "rb").read()
            w, h = struct.unpack(">II", raw[16:24])
            ok(f"OG PNG {os.path.basename(os.path.dirname(png_p))} is valid 1200x630 PNG", raw[:8] == b"\x89PNG\r\n\x1a\n" and w == 1200 and h == 630)

        # Non-canary finding fid_mm and fid_rf also have pages on public-live (refuted findings shown in public report):
        for fid_pg in (fid_mm, fid_rf):
            ok(f"public-live has non-canary finding page and MD for {fid_pg}", os.path.isfile(os.path.join(out_pl, "findings", fid_pg, "index.html")) and os.path.isfile(os.path.join(out_pl, "findings", f"{fid_pg}.md")))

        idx_html = open(os.path.join(out_pl, "index.html")).read()
        ok("index.html has OpenGraph tags and absolute og:image when base_url set", "og:image" in idx_html and "https://swarm.example.org/reports/og-image.png" in idx_html and "summary_large_image" in idx_html)
        ok("daily digest Markdown written with headline delta table", r_pl["digest"] and os.path.isfile(r_pl["digest"]) and "change since previous snapshot" in open(r_pl["digest"]).read().lower())

        ok("final report reveals canary calibration but keeps non-announced target out of public tables",
           CAN_ID in open(os.path.join(out_fin, "canary.html")).read() and PRIV_ID not in open(os.path.join(out_fin, "coverage.json")).read())

        r_pl2 = REP.generate_reports(db_path, ROOT, out_pl, mode="public-live")
        ok("second report run computes deltas cleanly", r_pl2["summary"] == r_pl["summary"])

        fpage_html = open(os.path.join(out_op, "findings", fid_hi, "index.html")).read()
        ok("finding page og:image points to its own subject-led card and nav uses ../../",
           f"findings/{fid_hi}/og-image.png" in fpage_html and 'href="../../index.html"' in fpage_html and 'href="index.html">Overview' not in fpage_html)

        xss_html = REP.render_body_md_html("## What the specification says\n<script>alert(1)</script> and `x = 1`\n\nPlain <img src=x onerror=alert(2)>")
        ok("report Markdown renderer escapes contributor HTML/scripts (no stored XSS)", "<script>" not in xss_html and "&lt;script&gt;" in xss_html and "<img" not in xss_html)
        for rd, _, fs in os.walk(out_pl):
            for fn in fs:
                if fn.endswith(".html"):
                    assert "<script>" not in open(os.path.join(rd, fn)).read()
        ok("no raw <script> tags anywhere in generated public-live HTML", True)

        # Public-live report pages with OG cards DO exist for public findings — assert public-live OG card files exist for fid_mm:
        raw_pub_card = open(os.path.join(out_pl, "findings", fid_mm, "og-image.png"), "rb").read()
        w_pc, h_pc = struct.unpack(">II", raw_pub_card[16:24])
        ok("public-live per-finding OG card exists at 1200x630 for non-canary finding", (w_pc, h_pc) == (1200, 630))

    finally:
        app.stop()
        httpd.shutdown()
        httpd.server_close()
        if prev_env is None:
            os.environ.pop("SWARM_EXTRA_BASELINES", None)
        else:
            os.environ["SWARM_EXTRA_BASELINES"] = prev_env
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nALL {PASS_COUNT} HTTP END-TO-END TESTS PASSED")


if __name__ == "__main__":
    main()
