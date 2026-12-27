"""Unit tests for the expanded curve property gates and witnesses (GLV, encodings, Schnorr, upstream certs,
spec claims, exact embedding degree, corrected twist rho, anti-farming twist factors, preloaded factor novelty,
fast selection-rule scans and O(1) selection provenance witnesses).

Self-contained: uses public baselines and synthetic curves materialized into a tempfile directory only.
Run: python3 tests/test_new_properties.py
"""
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from gate import mathlib as m
from gate import verifiers as V
from gate import curveprops as CP
from server import engine as E, db as dbmod
from tests._testpacks import CANARY_LIKE_FIXTURE, write_curve_pack

pol = E.load_policy(ROOT)
store = E.BaselineStore(ROOT)
PASS_COUNT = 0


def ok(name, cond, detail=""):
    global PASS_COUNT
    if not cond:
        raise AssertionError(f"FAIL: {name} -> {detail}")
    PASS_COUNT += 1
    print(f"PASS {name}")


def run_cov(bid, kind, result, payload, task_id="TASK-NEW01", known=None):
    b = store.get(bid)
    task = {"id": task_id, "kind": kind, "target_id": bid, "payload": payload}
    sub = {"baseline_id": bid, "baseline_hash": b["manifest"]["baseline_hash"], "task_id": task_id,
           "record_type": "coverage", "kind": kind, "summary": f"Test coverage {kind} on {bid}", "result": result}
    return V.verify_submission(sub, task, b["dir"], b["pub"], b["manifest"], b["ground"], known or [], pol, instance_secret=b"test", submission_id="s-new")


def run_finding_on_dir(bdir, fobj, task_id="TASK-FNEW"):
    pub = json.load(open(os.path.join(bdir, "public.json")))
    manifest = json.load(open(os.path.join(bdir, "manifest.json")))
    gt_path = os.path.join(bdir, "ground_truth.json")
    ground = json.load(open(gt_path)) if os.path.isfile(gt_path) else {}
    task = {"id": task_id, "kind": "spec_claim_check", "target_id": pub["id"], "payload": {}}
    sub = {"baseline_id": pub["id"], "baseline_hash": manifest["baseline_hash"], "task_id": task_id,
           "record_type": "finding", "summary": fobj["summary"], "finding": fobj}
    return V.verify_submission(sub, task, bdir, pub, manifest, ground, [], pol, instance_secret=b"test", submission_id="f-new")


def plain_body():
    sec = ("This paragraph gives a plain language explanation of the arithmetic check performed for this specification test. "
           "Every number can be verified directly from the published elliptic curve parameters using exact integer arithmetic. "
           "A reader with standard elliptic curve formulas can reproduce each intermediate value without any special tools. "
           "We state clearly what was measured and compare it against the number stated in the cited specification line.")
    return ("## What the specification says\n" + sec + "\n\n## The issue\n" + sec + "\n\n## Does it matter\n" + sec +
            "\n\n## What would fix it\n" + sec + "\n\n## Words I introduce\nNone.\n")


def parse_glv(cs_text, curve_id):
    sec = cs_text.split(f"## {curve_id}")[1].split("\n## ")[0]
    vals = {}
    for ln in sec.splitlines():
        m2 = re.match(r"(glv_\w+)\s*=\s*(-?0x[0-9a-fA-F]+|\d+)", ln.strip())
        if m2:
            s = m2.group(2)
            v = -int(s[1:], 16) if s.startswith("-0x") else (int(s, 16) if s.startswith("0x") else int(s))
            vals[m2.group(1)] = v
    return {"a1": vals["glv_a1"], "b1": vals["glv_b1"], "a2": vals["glv_a2"], "b2": vals["glv_b2"],
            "g1": vals["glv_g1"], "g2": vals["glv_g2"], "shift": int(vals["glv_shift"])}


def make_temp_spec_baseline(parent_tmp, curve_id, bdir_source, spec_text):
    dst = os.path.join(parent_tmp, curve_id)
    os.makedirs(dst, exist_ok=True)
    pub = json.load(open(os.path.join(bdir_source, "public.json")))
    pub["id"] = curve_id
    json.dump(pub, open(os.path.join(dst, "public.json"), "w"), indent=2, sort_keys=True)
    open(os.path.join(dst, "spec.md"), "w").write(spec_text)
    open(os.path.join(dst, "design_rationale.md"), "w").write("temp test spec baseline\n")
    files = {}
    for rel in ("public.json", "spec.md", "design_rationale.md"):
        sha = hashlib.sha256(open(os.path.join(dst, rel), "rb").read()).hexdigest()
        files[rel] = {"sha256": sha, "worker_visible": True}
    pub_map = {k: v["sha256"] for k, v in files.items()}
    mf = {"baseline_id": curve_id, "baseline_hash": hashlib.sha256(json.dumps(pub_map, sort_keys=True).encode()).hexdigest(),
          "public_announce": True, "files": files}
    json.dump(mf, open(os.path.join(dst, "manifest.json"), "w"), indent=2, sort_keys=True)
    return dst


def main():
    tmp = tempfile.mkdtemp(prefix="cs_newprops_")
    try:
        # ---- 1. to_int negative strings ----
        ok("to_int parses negative decimal and hex strings", m.to_int("-123") == -123 and m.to_int("-0x10") == -16 and m.to_int("-0X1A") == -26)
        bad_ok = True
        for bad in ("1e5", "12; system('id')", "0xZZ", "--5", "-"):
            try:
                m.to_int(bad)
                bad_ok = False
            except ValueError:
                pass
        ok("to_int still rejects floats/scientific/exprs/double-minus", bad_ok)

        # ---- 2. Corrected twist rho on l_max prime subgroup ----
        b3 = store.get("bk383")
        p3, n3 = m.to_int(b3["pub"]["p"]), m.to_int(b3["pub"]["n"])
        nt3 = 2 * p3 + 2 - n3
        q3 = nt3 // 3
        good_tw_rho = m.log2_rho(q3, 6, "aut")
        r = run_cov("bk383", "rho", {"target": "twist", "formula": "aut", "aut": 6, "rho_log2": good_tw_rho, "l_max": str(q3)}, {"target": "twist"})
        ok("twist rho on largest prime subgroup q (~189.74 bits) passes verifier", r["pass"], r)
        old_wrong = m.log2_rho(nt3, 6, "aut")
        r2 = run_cov("bk383", "rho", {"target": "twist", "formula": "aut", "aut": 6, "rho_log2": old_wrong, "l_max": str(q3)}, {"target": "twist"})
        ok("old buggy twist rho computed on full twist order nt (~190.53) rejected", not r2["pass"])
        r3 = run_cov("bk383", "rho", {"target": "twist", "formula": "aut", "aut": 6, "rho_log2": good_tw_rho, "factors": ["3", str(q3)]}, {"target": "twist"})
        ok("twist rho with full proven twist factor list [3, q] verifies exact l_max basis", r3["pass"] and r3["recomputed"]["rho_basis"].startswith("twist_largest"), r3)
        r4 = run_cov("bk383", "rho", {"target": "twist", "formula": "aut", "aut": 6, "rho_log2": good_tw_rho, "l_max": str(q3 + 2)}, {"target": "twist"})
        ok("twist rho with non-divisor l_max rejected", not r4["pass"])

        # ---- 3. Preloaded published factors not novel via engine submit_bundle ----
        pol_l = E.load_policy(ROOT)
        dbp = os.path.join(tmp, "preload.db")
        dbmod.init_db(dbp)
        tok = E.mint_token(dbp, pol_l, "fact-worker", "gpt-5")
        c_tok = dbmod.connect(dbp)
        trow = dbmod.token_from_hash(c_tok, dbmod.hash_token(tok))
        c_tok.close()
        b5 = store.get("bk511")
        n5 = m.to_int(b5["pub"]["n"])
        bip_lines = open(f"{ROOT}/baselines/bk511/spec.md", encoding="utf-8").read().splitlines()
        line_fac = [ln for ln in bip_lines if "1451" in ln and "2011010467" in ln][0]
        pairs5 = []
        for mm in re.finditer(r"(\d+)(?:<sup>(\d+)</sup>)?", line_fac.split(":", 1)[1].strip()):
            pairs5.append([int(mm.group(1)), int(mm.group(2)) if mm.group(2) else 1])
        conn = dbmod.connect(dbp)
        conn.execute("BEGIN IMMEDIATE")
        tid_pf = E.create_task_tx(conn, "bk511", "partial_factorization", "Test partial on preloaded n-1", "Scope", 10, 1, "hybrid", "coverage", {"target_n": str(n5 - 1)})
        conn.execute("COMMIT")
        conn.close()
        pkt = E.claim_lease(dbp, pol_l, trow, {"task_id": tid_pf}, store)
        known_two = sorted(set(q for q, e in pairs5))[:2]
        rb = E.submit_bundle(dbp, pol_l, store, trow, {
            "lease_id": pkt["lease"]["id"], "record_type": "coverage", "summary": "Submitting published n-1 factors expecting non-novel rejection",
            "result": {"target_n": str(n5 - 1), "prime_factors": [str(q) for q in known_two]},
        })
        ok("engine preloads known_factors.json so submitting BIP-published n-1 factors is rejected as already-known", rb.get("status") == "gate_failed" and any("already recorded" in e for e in rb.get("errors", [])), rb)

        # ---- 4. Embedding exact mode ----
        r_ex = run_cov("bk511", "embedding_degree", {"mode": "exact", "k": str(n5 - 1), "n_minus_1_factors": pairs5}, {"modulus_value": str(n5)})
        ok("embedding_degree exact mode verifies exact ord_n(p)=n-1 for bk511", r_ex["pass"] and r_ex["recomputed"]["exact_order_verified"], r_ex)
        r_ex_bad = run_cov("bk511", "embedding_degree", {"mode": "exact", "k": str(n5 - 2), "n_minus_1_factors": pairs5}, {"modulus_value": str(n5)})
        ok("embedding_degree exact mode rejects wrong k", not r_ex_bad["pass"])
        fake_pairs = [[pairs5[0][0], pairs5[0][1]], [pairs5[1][0], pairs5[1][1] + 1]]
        r_ex_bad2 = run_cov("bk511", "embedding_degree", {"mode": "exact", "k": str(n5 - 1), "n_minus_1_factors": fake_pairs}, {"modulus_value": str(n5)})
        ok("embedding_degree exact mode rejects wrong n-1 factor product", not r_ex_bad2["pass"])

        # ---- 5. GLV & generator_rule ----
        for bid in ("bk383", "bk511"):
            b = store.get(bid)
            g_dict = parse_glv(open(os.path.join(b["dir"], "curves-spec.md")).read(), bid)
            n_b = m.to_int(b["pub"]["n"])
            ks = [0, 1, 2, 3, 17, n_b - 1, n_b] + [12345 + i * 99991 for i in range(8)]
            pl_g = {"glv": g_dict, "ks": [str(k) for k in ks]}
            res_g = CP.compute_glv_worker_result(b["pub"], pl_g)
            r_g = run_cov(bid, "glv_check", res_g, pl_g)
            ok(f"{bid} glv_check passes basis/endomorphism/split verification on {len(ks)} scalars", r_g["pass"], r_g)
            bad_splits = json.loads(json.dumps(res_g))
            bad_splits["splits"][2]["k1"] = str(int(bad_splits["splits"][2]["k1"]) + 7)
            r_gb = run_cov(bid, "glv_check", bad_splits, pl_g)
            ok(f"{bid} glv_check rejects altered k1 breaking decomposition congruence", not r_gb["pass"])
            bad_beta = dict(res_g, beta="2")
            r_gbb = run_cov(bid, "glv_check", bad_beta, pl_g)
            ok(f"{bid} glv_check rejects non-cube-root beta", not r_gbb["pass"])

        b = store.get("bk383")
        pl_gr = {"rule": "smallest_positive_x_even_y"}
        r_gr = run_cov("bk383", "generator_rule", CP.compute_generator_worker_result(pl_gr, b["pub"]), pl_gr)
        ok("generator_rule smallest positive x even y passes on bk383 (Gx=3, Gy even)", r_gr["pass"], r_gr)
        r_gr_bad = run_cov("bk383", "generator_rule", {"Gx": "4", "Gy": b["pub"]["Gy"]}, pl_gr)
        ok("generator_rule rejects non-minimal x G", not r_gr_bad["pass"])
        bsk = store.get("secp256k1")
        pl_fix = {"rule": "fixed_spec"}
        r_fix = run_cov("secp256k1", "generator_rule", {"Gx": bsk["pub"]["Gx"], "Gy": bsk["pub"]["Gy"]}, pl_fix)
        ok("generator_rule fixed_spec passes on SEC 2 secp256k1 G", r_fix["pass"], r_fix)

        # ---- 6. Encoding vectors & point encoding mismatch witness ----
        pl_enc = json.load(open(f"{ROOT}/baselines/bk383/task_seeds.json"))
        enc_seed = [s for s in pl_enc if s["kind"] == "point_encoding_vectors"][0]
        enc_res = CP.compute_encoding_worker_result(enc_seed["payload"], b["pub"])
        r_enc = run_cov("bk383", "point_encoding_vectors", enc_res, enc_seed["payload"])
        ok("point_encoding_vectors reference vectors pass with valid decode subset", r_enc["pass"] and r_enc["recomputed"]["valid_point_decodes_in_set"] > 3, r_enc)
        bad_enc = json.loads(json.dumps(enc_res))
        for v in bad_enc["vectors"]:
            if v["ok"]:
                v["y"] = str((int(v["y"]) + 1) % p3)
                break
        r_enc_bad = run_cov("bk383", "point_encoding_vectors", bad_enc, enc_seed["payload"])
        ok("point_encoding_vectors rejects altered decoded y coordinate", not r_enc_bad["pass"])

        # ---- 7. Schnorr vectors full published CSV parity ----
        for bid, name, L in (("bk383", "BK383", 48), ("bk511", "BK511", 64)):
            b = store.get(bid)
            all_rows = CP.load_schnorr_rows(b["dir"], name, None)
            all_vecs = CP.compute_schnorr_row_results(all_rows, b["pub"], name, L)
            r_sch = run_cov(bid, "schnorr_vectors", {"vectors": all_vecs}, {"name": name, "indices": list(range(16)), "L": L})
            ok(f"{bid} pure-Python Schnorr reference matches ALL 16 published CSV results and 5 signatures (0 CSV disagreements)",
               r_sch["pass"] and r_sch["recomputed"]["reference_vs_csv_disagreements"] == [], r_sch)
        # Cross-check direct reference decode of CSV public keys on all 10 valid signable rows:
        csv_match_cnt = 0
        for bid, L in (("bk383", 48), ("bk511", 64)):
            b = store.get(bid)
            for ridx, r in CP.load_schnorr_rows(b["dir"], bid.upper(), None):
                if r.get("secret key"):
                    pt = m.bip_decode_point(bytes.fromhex(r["public key"]), L, m.to_int(b["pub"]["a"]), m.to_int(b["pub"]["b"]), m.to_int(b["pub"]["p"]))
                    assert pt is not None and m.bip_encode_point(pt, L).hex() == r["public key"].lower()
                    csv_match_cnt += 1
        ok("decode_point round-trips all 10 CSV positive public keys byte-exactly", csv_match_cnt == 10)

        # ---- 8. Upstream certificates ----
        for bid in ("bk383", "bk511"):
            pl_uc = [s for s in store_seeds(bid) if s["kind"] == "verify_upstream_certs"][0]["payload"]
            uc_res = CP.compute_upstream_certs_worker_result(store.get(bid)["dir"], store.get(bid)["pub"], pl_uc)
            r_uc = run_cov(bid, "verify_upstream_certs", uc_res, pl_uc)
            ok(f"{bid} all pinned upstream ECPP certs verified by primecertisvalid and bound to pinned targets",
               r_uc["pass"] and r_uc["recomputed"]["all_upstream_certificates_valid_and_bound_to_targets"], r_uc)
        # Wrong worker prime claim rejected:
        bad_uc = {"certificates": [dict(uc_res["certificates"][0], prime="7")] + uc_res["certificates"][1:]}
        r_uc_bad = run_cov("bk511", "verify_upstream_certs", bad_uc, pl_uc)
        ok("verify_upstream_certs rejects worker misreporting certified prime", not r_uc_bad["pass"])

        # ---- 9. spec_claim_check mismatch surfacing vs worker value checking ----
        claims_sc = [{"id": "fold_ok", "kind": "fold_bits", "claimed": 22, "L_bytes": 48},
                     {"id": "fold_wrong_claim_in_spec", "kind": "fold_bits", "claimed": 23, "L_bytes": 48}]
        pl_sc = {"claims": claims_sc}
        w_sc = CP.compute_spec_claim_worker_result(store.get("bk383")["pub"], claims_sc)
        r_sc = run_cov("bk383", "spec_claim_check", w_sc, pl_sc)
        ok("spec_claim_check passes honest worker computation AND flags injected false spec claim (22 vs 23)",
           r_sc["pass"] and r_sc["recomputed"]["mismatch_count"] == 1 and r_sc["recomputed"]["spec_discrepancy_detected"], r_sc)
        bad_w_sc = {"results": [{"id": "fold_ok", "value": 99}, {"id": "fold_wrong_claim_in_spec", "value": 22}]}
        r_sc_bad = run_cov("bk383", "spec_claim_check", bad_w_sc, pl_sc)
        ok("spec_claim_check rejects worker returning wrong value 99", not r_sc_bad["pass"])

        # ---- 10. twist_small_factor anti-farming & spec bound rule ----
        syn_bdir = write_curve_pack(tmp, "syn-twist-anti", CANARY_LIKE_FIXTURE, public_announce=True, is_canary=False)
        # Synthetic spec.md has bound 2^24 around line 7; compute q=3 divides twist:
        syn_pub = json.load(open(os.path.join(syn_bdir, "public.json")))
        p_s = m.to_int(syn_pub["p"]); n_s = m.to_int(syn_pub["n"])
        syn_nt = 2 * p_s + 2 - n_s
        ok("synthetic test curve twist divisible by 3 (algebraic j=0 torsion)", syn_nt % 3 == 0)
        base_t = {"finding_type": "math", "claimed_severity": "medium", "title": "Twist factor anti-farming rule test title",
                  "summary": "Testing twist factor spec bound gating.", "body_md": plain_body(),
                  "pins": [{"path": "spec.md", "lines": "1-8"}], "witness_type": "twist_small_factor", "witness": {"q": 3}}
        r_t_no_bound = run_finding_on_dir(syn_bdir, base_t)
        ok("twist_small_factor q=3 medium without spec bound still gate-passes math BUT sets requires_maintainer_badge",
           r_t_no_bound["pass"] and r_t_no_bound["recomputed"].get("requires_maintainer_badge") is True, r_t_no_bound["recomputed"])
        f_bound = dict(base_t, witness={"q": 4793, "spec_bound_log2": 24})
        r_t_bound = run_finding_on_dir(syn_bdir, f_bound)
        ok("twist_small_factor q=4793 < 2^24 with verified pinned spec bound 2^24 clears badge flag (spec_bound_verified=True)",
           r_t_bound["pass"] and r_t_bound["recomputed"].get("spec_bound_verified") is True and not r_t_bound["recomputed"].get("requires_maintainer_badge"), r_t_bound)
        # Wrong spec_bound_log2 not present in spec -> badge required:
        f_wrong_b = dict(base_t, witness={"q": 4793, "spec_bound_log2": 20})
        r_t_wrongb = run_finding_on_dir(syn_bdir, f_wrong_b)
        ok("twist_small_factor with fabricated spec_bound_log2=20 not in spec text still requires maintainer badge",
           r_t_wrongb["pass"] and r_t_wrongb["recomputed"].get("requires_maintainer_badge") is True)
        # Informational does not require spec bound:
        f_info = dict(base_t, claimed_severity="informational")
        r_t_info = run_finding_on_dir(syn_bdir, f_info)
        ok("twist_small_factor informational passes cleanly without requiring maintainer badge",
           r_t_info["pass"] and not r_t_info["recomputed"].get("requires_maintainer_badge"))

        # ---- 11. spec_numeric_claim_mismatch witness with pin-bound check ----
        spec_t = make_temp_spec_baseline(
            tmp, "temp-claim-b3", b3["dir"],
            "Line one intro.\nLine two fold constant.\nThe fold constant for this parameter block is 23 bits in size.\nLine four end.\n"
        )
        m_claim = {"finding_type": "math", "claimed_severity": "medium",
                   "title": "Fold constant bit length stated in spec differs from computed value",
                   "summary": "Spec states 23 fold bits where modular arithmetic gives 22.",
                   "body_md": plain_body(), "pins": [{"path": "spec.md", "lines": "3-3"}],
                   "witness_type": "spec_numeric_claim_mismatch",
                   "witness": {"claim_kind": "fold_bits", "computed_value": 22, "spec_value": 23, "params": {"L_bytes": 48}, "spec_lines": "3"}}
        r_m1 = run_finding_on_dir(spec_t, m_claim)
        ok("spec_numeric_claim_mismatch verifies computed value against math AND spec text pin -> witness passes",
           r_m1["pass"] and r_m1["recomputed"]["witness_verified"], r_m1)
        m_bad_comp = dict(m_claim, witness=dict(m_claim["witness"], computed_value=21))
        r_m_bad = run_finding_on_dir(spec_t, m_bad_comp)
        ok("spec_numeric_claim_mismatch rejects false worker computed_value (21 != gate 22)", not r_m_bad["pass"])
        m_no_mismatch = dict(m_claim, witness=dict(m_claim["witness"], spec_value=22))
        r_m_nom = run_finding_on_dir(spec_t, m_no_mismatch)
        ok("spec_numeric_claim_mismatch rejects witness when spec_value equals computed (no mismatch)", not r_m_nom["pass"])
        m_wrong_pin = dict(m_claim, witness=dict(m_claim["witness"], spec_lines="1"))
        r_m_wp = run_finding_on_dir(spec_t, m_wrong_pin)
        ok("spec_numeric_claim_mismatch rejects spec_lines where spec_value text absent", not r_m_wp["pass"])

        # ---- 12. encoding_vector_mismatch & schnorr_vector_mismatch witnesses ----
        bdir_b3 = store.get("bk383")["dir"]
        em_f = {"finding_type": "impl-bug", "claimed_severity": "medium",
                "title": "External decoder accepts all-zero point encoding in test claim",
                "summary": "Claimed decoder output disagrees with reference point decode.",
                "body_md": plain_body(), "pins": [{"path": "spec.md", "lines": "108-116"}],
                "witness_type": "encoding_vector_mismatch",
                "witness": {"L": 48, "input_hex": "00" * 48, "claimed_ok": True, "claimed_x": "1", "claimed_y": "2", "claimed_source": "external-decoder"}}
        r_em = run_finding_on_dir(bdir_b3, em_f)
        ok("encoding_vector_mismatch on all-zero input flags reference_ok=False and requires_implementation_reproduction",
           r_em["pass"] and r_em["recomputed"]["requires_implementation_reproduction"] is True, r_em["recomputed"])
        em_agree = dict(em_f, witness=dict(em_f["witness"], claimed_ok=False))
        r_em_ag = run_finding_on_dir(bdir_b3, em_agree)
        ok("encoding_vector_mismatch rejects witness when claimed decode agrees with reference", not r_em_ag["pass"])

        sm_f = {"finding_type": "impl-bug", "claimed_severity": "medium",
                "title": "External verifier rejects valid published vector zero in test claim",
                "summary": "Claimed verification result contradicts reference verification of pinned CSV vector.",
                "body_md": plain_body(), "pins": [{"path": "test-vectors.csv", "lines": "2-2"}],
                "witness_type": "schnorr_vector_mismatch",
                "witness": {"name": "BK383", "index": 0, "claimed_valid": False}}
        r_sm = run_finding_on_dir(bdir_b3, sm_f)
        ok("schnorr_vector_mismatch on valid CSV row with claimed_valid=False passes witness for maintainer reproduction",
           r_sm["pass"] and r_sm["recomputed"]["requires_implementation_reproduction"] is True, r_sm)
        sm_ag = dict(sm_f, witness=dict(sm_f["witness"], claimed_valid=True))
        ok("schnorr_vector_mismatch rejects claimed_valid matching reference", not run_finding_on_dir(bdir_b3, sm_ag)["pass"])

        # ---- 13. selection_rule_mismatch witness (O(1) candidate check) & fast scan ----
        # secp256k1 (c=977, b=7) DOES qualify under prime_order (offset 2^32): claiming candidate_invalid must FAIL:
        sk_m = {"finding_type": "math", "claimed_severity": "low",
                "title": "Selection rule candidate qualification witness check", "summary": "Testing O(1) selection candidate witness.",
                "body_md": plain_body(), "pins": [{"path": "spec.md", "lines": "98-98"}],
                "witness_type": "selection_rule_mismatch",
                "witness": {"mode": "candidate_invalid", "k_bits": 256, "offset": 2**32, "variant": "prime_order", "claimed_c": 977, "claimed_b": 7, "spec_lines": "98"}}
        r_sel_q = run_finding_on_dir(store.get("secp256k1")["dir"], sk_m)
        ok("selection_rule_mismatch candidate_invalid REJECTED when (977,7) actually qualifies under prime_order rule", not r_sel_q["pass"], r_sel_q)

        # Use non-qualifying even c=2 candidate on synthetic spec text containing claimed_c=2:
        sel_spec_bdir = make_temp_spec_baseline(tmp, "temp-sel", b3["dir"],
                                                "Rule line.\nThe claimed first selection constant is c = 2 with b = 1 per broken draft.\n")
        sel_w = dict(sk_m, pins=[{"path": "spec.md", "lines": "2-2"}],
                     witness={"mode": "candidate_invalid", "k_bits": 383, "offset": 0, "variant": "bk_twist", "claimed_c": 2, "claimed_b": 1, "spec_lines": "2"})
        r_sel_inv = run_finding_on_dir(sel_spec_bdir, sel_w)
        ok("selection_rule_mismatch candidate_invalid passes for non-qualifying c=2 (even p not prime) with spec pin match",
           r_sel_inv["pass"] and r_sel_inv["recomputed"]["witness_verified"], r_sel_inv)

        # Fast scan exact first hit on secp256k1 template:
        hit, next_c, comp = V.compute_first_hit_j0(256, 2**32, 1, 1000, "prime_order", timeout_seconds=30)
        ok("fast compute_first_hit_j0 reproduces secp256k1 first hit c=977, b=7 and exact group order n",
           comp and hit and hit["c"] == 977 and hit["b"] == 7 and m.to_int(hit["n"]) == m.to_int(store.get("secp256k1")["pub"]["n"]), hit)
        hit_nt, _, comp_nt = V.compute_first_hit_j0(256, 2**32, 1, 978, "bk_twist", timeout_seconds=30)
        ok("fast compute_first_hit_j0 with twist clause finds NO hit before c=977 on secp256k1 template", comp_nt and hit_nt is None)

        # Default public task seeds sanity: no partial_factorization seeded on bk curves, selection shards reach selection_c:
        for bid, exp_c in (("bk383", 1694677), ("bk511", 66464101)):
            seeds_b = store_seeds(bid)
            ok(f"{bid} task seeds have NO partial_factorization on pre-factored n-1 or hard sextic cofactors",
               not any(s["kind"] == "partial_factorization" for s in seeds_b))
            sel_seeds = [s for s in seeds_b if s["kind"] == "selection_rule_range"]
            max_end = max(s["payload"]["c_end"] for s in sel_seeds)
            ok(f"{bid} selection shards cover through published selection_c ({max_end} >= {exp_c + 1})", max_end >= exp_c + 1)

        # ---- 14. Engine-level requires_maintainer_badge blocks auto-accept on cross-family model votes ----
        db2 = os.path.join(tmp, "badge_flag.db")
        dbmod.init_db(db2)
        tok_f1 = E.mint_token(db2, pol, "f-author", "claude-opus")
        tok_f2 = E.mint_token(db2, pol, "f-rev1", "gpt-5")
        tok_f3 = E.mint_token(db2, pol, "f-rev2", "gemini-3")
        tok_adm2 = E.mint_token(db2, pol, "f-admin", "human", tier="admin")
        def tr2(t):
            cc = dbmod.connect(db2); r = dbmod.token_from_hash(cc, dbmod.hash_token(t)); cc.close(); return r
        # Create task on synthetic curve by passing temp baseline dir via BaselineStore extra_dirs:
        extra_store = E.BaselineStore(ROOT, extra_dirs=[os.path.dirname(syn_bdir)])
        conn = dbmod.connect(db2); conn.execute("BEGIN IMMEDIATE")
        tid_bf = E.create_task_tx(conn, os.path.basename(syn_bdir), "factorization", "Synthetic twist badge flag task", "Scope", 10, 2, "hybrid", "coverage", {})
        conn.execute("COMMIT"); conn.close()
        lse_b = E.claim_lease(db2, pol, tr2(tok_f1), {"task_id": tid_bf}, extra_store)
        f_sub = dict(base_t, witness={"q": 3})  # q=3 algebraic factor, claimed medium, no spec bound
        rb_f = E.submit_bundle(db2, pol, extra_store, tr2(tok_f1), {
            "lease_id": lse_b["lease"]["id"], "record_type": "finding", "summary": f_sub["summary"], "finding": f_sub,
        })
        ok("engine submit_bundle records q=3 medium twist factor with witness verified and review_open status", rb_f.get("gate_pass") is True and rb_f.get("status") == "review_open", rb_f)
        fid_bf = rb_f["submission_id"]
        last_r = None
        for tk_r, mod_r in ((tok_f2, "gpt-5"), (tok_f3, "gemini-3")):
            lr_r = E.claim_lease(db2, pol, tr2(tk_r), {"lease_type": "review", "submission_id": fid_bf}, extra_store)
            last_r = E.submit_review(db2, pol, extra_store, tr2(tk_r), {
                "submission_id": fid_bf, "lease_id": lr_r["lease"]["id"], "verdict": "valid", "severity_assessment": "medium",
                "rationale": "Independently verified that q=3 divides twist order and has a point of exact order 3 on the twist equation.",
            })
        ok("requires_maintainer_badge sends cross-family supported medium twist factor to quorum_pending_badge (NOT accepted)",
           last_r and last_r.get("status") == "quorum_pending_badge", last_r)
        adm_res = E.apply_admin_decision(db2, pol, tr2(tok_adm2), {"submission_id": fid_bf, "outcome": "rescoped", "severity": "informational", "note": "Maintainer badge: q=3 is expected algebraic torsion, rescoped to informational."})
        ok("maintainer badge can rescope it down to informational (status rescoped)", adm_res.get("status") == "rescoped", adm_res)

        # Regression: twist_small_factor construction for q=3 on secp256k1 (where 3^2 divides twist order and naive (nt/3)*P is always O):
        r_q3 = run_finding_on_dir(store.get("secp256k1")["dir"], {
            "finding_type": "math", "claimed_severity": "informational",
            "title": "Point of order 3 on quadratic twist construction regression check",
            "summary": "Verifies point-of-order-q construction when q squared divides twist order.",
            "body_md": plain_body(), "pins": [{"path": "spec.md", "lines": "1-3"}],
            "witness_type": "twist_small_factor", "witness": {"q": 3},
        })
        ok("twist_small_factor q=3 on secp256k1 (3^2 | twist) constructs and verifies non-infinity point of exact order 3",
           r_q3["pass"] and r_q3["recomputed"]["witness_verified"], r_q3)

        print(f"\nALL {PASS_COUNT} NEW PROPERTY GATE & WITNESS TESTS PASSED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def store_seeds(bid):
    return json.load(open(os.path.join(ROOT, "baselines", bid, "task_seeds.json")))


if __name__ == "__main__":
    main()
