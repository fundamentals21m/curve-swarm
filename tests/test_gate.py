"""Unit tests for mathlib, all gate verifiers, witness checks, plain-writing and pin gates, and injection safety.

Uses only the public baseline packs plus synthetic test curve fixtures created inside a tempfile directory.
Run: python3 tests/test_gate.py
"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from gate import mathlib as m
from gate import verifiers as V
from server import engine as E
from tests._testpacks import CANARY_LIKE_FIXTURE, SYNTH_P, SYNTH_A, write_curve_pack

pol = E.load_policy(ROOT)
store = E.BaselineStore(ROOT)
PASS_COUNT = 0


def ok(name, cond, detail=""):
    global PASS_COUNT
    if not cond:
        raise AssertionError(f"FAIL: {name} -> {detail}")
    PASS_COUNT += 1
    print(f"PASS {name}")


def plain_body(prefix="plain test explanation"):
    sec = (
        f"This {prefix} describes the arithmetic that was checked directly on the published elliptic curve parameters. "
        "Every number mentioned here can be recomputed with exact integer operations by a reader with no special access. "
        "We compare the computed result against the values stated in the specification and note any difference clearly. "
        "The reader should focus on what was measured and how that measurement relates to the published design claim."
    )
    return (
        "## What the specification says\n" + sec + "\n\n"
        "## The issue\n" + sec + "\n\n"
        "## Does it matter\n" + sec + "\n\n"
        "## What would fix it\n" + sec + "\n\n"
        "## Words I introduce\nNone.\n"
    )


def main():
    tmp = tempfile.mkdtemp(prefix="cs_gate_units_")
    try:
        # Synthetic test curve pack on disk ONLY in temp dir:
        bdir_t1 = write_curve_pack(tmp, "unit-synth-curve", CANARY_LIKE_FIXTURE, public_announce=True, is_canary=False)
        pub_t1 = json.load(open(os.path.join(bdir_t1, "public.json")))
        manifest_t1 = json.load(open(os.path.join(bdir_t1, "manifest.json")))
        ground_t1 = json.load(open(os.path.join(bdir_t1, "ground_truth.json")))

        bdir_sk, pub_sk, manifest_sk = store.get("secp256k1")["dir"], store.get("secp256k1")["pub"], store.get("secp256k1")["manifest"]
        ground_empty = {}  # verify gate works purely from public.json when ground_truth.json is absent

        def cov_sub_generic(bid, kind, result, bdir, pub, manifest, ground, payload=None, task_id="TASK-000999", known=None):
            task = {"id": task_id, "kind": kind, "target_id": bid, "payload": payload or {}}
            sub = {
                "baseline_id": bid, "baseline_hash": manifest["baseline_hash"], "task_id": task_id,
                "record_type": "coverage", "kind": kind, "summary": f"Unit test coverage for {kind} on {bid}",
                "result": result,
            }
            return V.verify_submission(sub, task, bdir, pub, manifest, ground, known or [], pol, instance_secret=b"unit-secret", submission_id="test-sub")

        def cov_sub(bid, kind, result, payload=None, task_id="TASK-000999", known=None):
            return cov_sub_generic(bid, kind, result, bdir_sk, pub_sk, manifest_sk, ground_empty, payload, task_id, known)

        # ---- mathlib input validation & injection safety ----
        for bad in [True, False, 1.5, "1e5", "12; system('id')", "0xZZ", [1]]:
            try:
                m.to_int(bad)
                raise AssertionError(f"to_int accepted invalid value {bad!r}")
            except ValueError:
                pass
        ok("to_int rejects bool/float/expr/garbage strings", True)
        try:
            m.to_gp_literal(["system('id')"])
            raise AssertionError("to_gp_literal accepted string")
        except ValueError:
            pass
        ok("to_gp_literal rejects strings (only ints/lists allowed)", True)
        ok("to_gp_literal formats negative ints parenthesized", m.to_gp_literal([-5, 12]) == "[(-5), 12]")

        # ---- params_check on secp256k1 without ground_truth.json ----
        good_params = {k: pub_sk[k] for k in ("p", "a", "b", "Gx", "Gy")}
        r = cov_sub("secp256k1", "params_check", good_params)
        ok("params_check good passes with machine witness and no ground_truth.json", r["pass"] and r["witness_verified"], r)
        bad_p = dict(good_params, b=str(m.to_int(pub_sk["b"]) + 1))
        r = cov_sub("secp256k1", "params_check", bad_p)
        ok("params_check altered coefficient b rejected", not r["pass"])

        bdir, pub, manifest, ground = bdir_sk, pub_sk, manifest_sk, ground_empty
        t = {"id": "TASK-X", "kind": "params_check", "target_id": "secp256k1", "payload": {}}
        s_bad = {"baseline_id": "secp256k1", "baseline_hash": "0" * 64, "task_id": "TASK-X", "record_type": "coverage", "summary": "pin tamper test", "result": good_params}
        r = V.verify_submission(s_bad, t, bdir, pub, manifest, ground, [], pol)
        ok("tampered baseline_hash rejected by gate", not r["pass"] and any("baseline_hash" in e for e in r["errors"]))

        # ---- group_order on synthetic curve (and without ground_truth.json fallback from public.json) ----
        n_t1 = m.to_int(pub_t1["n"])
        t_go = {"id": "TASK-GO", "kind": "group_order", "target_id": pub_t1["id"], "payload": {}}
        s_go = {"baseline_id": pub_t1["id"], "baseline_hash": manifest_t1["baseline_hash"], "task_id": "TASK-GO", "record_type": "coverage", "summary": "group order check on test curve", "result": {"order": str(n_t1)}}
        r = V.verify_submission(s_go, t_go, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("group_order true prime order passes", r["pass"] and r["witness_verified"], r)
        r = V.verify_submission(s_go, t_go, bdir_t1, pub_t1, manifest_t1, {}, [], pol)
        ok("group_order passes with ground_truth.json omitted (falls back to public n)", r["pass"], r)
        r = V.verify_submission(dict(s_go, result={"order": str(n_t1 - 1)}), t_go, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("group_order wrong order rejected", not r["pass"])

        # ---- rho ----
        p_t1 = m.to_int(pub_t1["p"])
        aut = m.automorphism_count(m.to_int(pub_t1["a"]), m.to_int(pub_t1["b"]), p_t1)
        exp_rho = m.log2_rho(n_t1, aut, "aut")
        r = cov_sub("secp256k1", "rho", {"formula": "aut", "aut": 6, "rho_log2": m.log2_rho(m.to_int(pub_sk["n"]), 6, "aut")})
        ok("rho exact computed value on secp256k1 passes", r["pass"], r)
        r = cov_sub("secp256k1", "rho", {"formula": "aut", "aut": 6, "rho_log2": m.log2_rho(m.to_int(pub_sk["n"]), 6, "aut") + 10})
        ok("rho overestimated claim rejected", not r["pass"])

        # ---- factorization (full twist order of synthetic curve, known verified factors) ----
        twist_facs = CANARY_LIKE_FIXTURE.get("all_twist_factors") or [3, 3, 127, 4793, 420897238519]
        assert 3 * 3 * 127 * 4793 * 420897238519 == m.to_int(CANARY_LIKE_FIXTURE["twist_order"])
        t_f = {"id": "TASK-FAC", "kind": "factorization", "target_id": pub_t1["id"], "payload": {"target": "twist_order"}}
        s_f = {"baseline_id": pub_t1["id"], "baseline_hash": manifest_t1["baseline_hash"], "task_id": "TASK-FAC", "record_type": "coverage", "summary": "Full twist order factorization verified", "result": {"target": "twist_order", "factors": [str(x) for x in twist_facs]}}
        r = V.verify_submission(s_f, t_f, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("factorization complete prime factor list passes", r["pass"], r)
        bad_facs = list(twist_facs)
        bad_facs[-1] += 1
        r = V.verify_submission(dict(s_f, result={"target": "twist_order", "factors": [str(x) for x in bad_facs]}), t_f, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("factorization wrong product rejected", not r["pass"])

        # ---- partial_factorization novelty ----
        q_pl = 4793
        nt_t1 = m.to_int(CANARY_LIKE_FIXTURE["twist_order"])
        t_pf = {"id": "TASK-PF", "kind": "partial_factorization", "target_id": pub_t1["id"], "payload": {"target_n": str(nt_t1)}}
        s_pf = {"baseline_id": pub_t1["id"], "baseline_hash": manifest_t1["baseline_hash"], "task_id": "TASK-PF", "record_type": "coverage", "summary": "Partial twist factorization factor submission", "result": {"target_n": str(nt_t1), "prime_factors": [str(q_pl)]}}
        r = V.verify_submission(s_pf, t_pf, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("partial_factorization novel prime factor passes", r["pass"], r)
        r_dup = V.verify_submission(s_pf, t_pf, bdir_t1, pub_t1, manifest_t1, ground_t1, [q_pl], pol)
        ok("partial_factorization already-known factor rejected", not r_dup["pass"] and any("already recorded" in e for e in r_dup["errors"]))
        s_pf_np = dict(s_pf, result={"target_n": str(nt_t1), "prime_factors": [str(q_pl * (q_pl + 2))]})
        r = V.verify_submission(s_pf_np, t_pf, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("partial_factorization composite 'factor' rejected", not r["pass"])

        # ---- primality_cert + PARI injection attempt ----
        cert = m.pari_primecert(n_t1)
        t_pc = {"id": "TASK-PC", "kind": "primality_cert", "target_id": pub_t1["id"], "payload": {"target_prime": str(n_t1)}}
        s_pc = {"baseline_id": pub_t1["id"], "baseline_hash": manifest_t1["baseline_hash"], "task_id": "TASK-PC", "record_type": "coverage", "summary": "ECPP primality certificate check for n", "result": {"prime": str(n_t1), "cert": cert}}
        r = V.verify_submission(s_pc, t_pc, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("primality_cert genuine PARI ECPP cert passes", r["pass"], r)
        marker = os.path.join(tmp, f"pwn_marker_{os.getpid()}.txt")
        evil_cert = [["system('touch " + marker + "')"], "system('id')", -1]
        r = V.verify_submission(dict(s_pc, result={"prime": str(n_t1), "cert": evil_cert}), t_pc, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("primality_cert GP system() injection string rejected and NEVER executed", not r["pass"] and not os.path.exists(marker))

        # ---- embedding_degree ----
        t_ed = {"id": "TASK-ED", "kind": "embedding_degree", "target_id": pub_t1["id"], "payload": {"modulus_value": str(n_t1), "max_lower_bound_check": 200}}
        s_ed = {"baseline_id": pub_t1["id"], "baseline_hash": manifest_t1["baseline_hash"], "task_id": "TASK-ED", "record_type": "coverage", "summary": "Embedding degree lower bound check via modular powers", "result": {"mode": "lower_bound", "k": 200}}
        r = V.verify_submission(s_ed, t_ed, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("embedding_degree true lower_bound k=200 passes", r["pass"], r)
        t_ed7 = {"id": "TASK-ED7", "kind": "embedding_degree", "target_id": pub_t1["id"], "payload": {"modulus_value": "7", "max_lower_bound_check": 200}}
        s_ed7 = dict(s_ed, task_id="TASK-ED7", result={"mode": "lower_bound", "k": 100})
        r = V.verify_submission(s_ed7, t_ed7, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("embedding_degree false lower_bound rejected when p ≡ 1 mod modulus", not r["pass"])

        # ---- point_vectors ----
        a_t, b_t = m.to_int(pub_t1["a"]), m.to_int(pub_t1["b"])
        ks = [0, 1, 2, 3, n_t1 - 1, n_t1] + [11 + i for i in range(10)]
        vecs = []
        for k in ks:
            R = m.ec_mul_projective(k, (m.to_int(pub_t1["Gx"]), m.to_int(pub_t1["Gy"])), a_t, p_t1)
            vecs.append({"k": str(k), "infinity": R is None, **({} if R is None else {"x": str(R[0]), "y": str(R[1])})})
        t_pv = {"id": "TASK-PV", "kind": "point_vectors", "target_id": pub_t1["id"], "payload": {"min_vectors": 10, "include_edge_cases": True}}
        s_pv = {"baseline_id": pub_t1["id"], "baseline_hash": manifest_t1["baseline_hash"], "task_id": "TASK-PV", "record_type": "coverage", "summary": "Scalar multiplication vectors cross-checked against projective math", "result": {"vectors": vecs}}
        r = V.verify_submission(s_pv, t_pv, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("point_vectors valid vectors with edge cases pass", r["pass"], r)
        vecs_bad = json.loads(json.dumps(vecs))
        for vb in vecs_bad:
            if not vb.get("infinity"):
                vb["x"] = str((int(vb["x"]) + 1) % p_t1)
                break
        r = V.verify_submission(dict(s_pv, result={"vectors": vecs_bad}), t_pv, bdir_t1, pub_t1, manifest_t1, ground_t1, [], pol)
        ok("point_vectors single wrong coordinate rejected", not r["pass"])

        # ---- selection_rule_range on secp256k1 ----
        hit, next_c, complete = V.compute_first_hit_j0(256, 0, 1, 80, "bk_twist")
        t_sr = {"id": "TASK-SR", "kind": "selection_rule_range", "target_id": "secp256k1", "payload": {"k_bits": 256, "offset": 0, "c_start": 1, "c_end": 80, "variant": "bk_twist"}}
        s_sr = {"baseline_id": "secp256k1", "baseline_hash": manifest_sk["baseline_hash"], "task_id": "TASK-SR", "record_type": "coverage", "summary": "Selection rule exhaustive chunk scan verified", "result": {"first_hit": hit, "scanned_range": [1, 80]}}
        r = V.verify_submission(s_sr, t_sr, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("selection_rule_range matching gate re-scan passes", complete and r["pass"], r)
        fake_hit = {"c": 3, "b": 999} if hit is None or hit.get("c") != 3 else {"c": 4, "b": 999}
        r = V.verify_submission(dict(s_sr, result={"first_hit": fake_hit, "scanned_range": [1, 80]}), t_sr, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("selection_rule_range wrong worker first_hit rejected", not r["pass"])

        # ---- ecm_range ----
        rc, out, _ = m.run_gp("p1=nextprime(10^12+1234567); p2=nextprime(10^12+7654321); print(p1*p2);")
        N_comp = int(out.strip())
        found, cnt = m.run_ecm_range(N_comp, 0, 35, 8000)
        t_ec = {"id": "TASK-ECM", "kind": "ecm_range", "target_id": "secp256k1", "payload": {"target_n": str(N_comp), "seed_start": 0, "seed_end": 35, "b1": 8000, "spot_check_curves": 35}}
        s_ec = {"baseline_id": "secp256k1", "baseline_hash": manifest_sk["baseline_hash"], "task_id": "TASK-ECM", "record_type": "coverage", "summary": "Pure Python seeded ECM range sweep report", "result": {"target_n": str(N_comp), "b1": 8000, "seed_start": 0, "seed_end": 35, "curves_run": cnt, "found_factors": [str(f) for f in found], "tool": "pure_python_ecm"}}
        r = V.verify_submission(s_ec, t_ec, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok(f"ecm_range honest run ({len(found)} factors found) passes gate spot-check", r["pass"] and len(found) >= 1, r)
        r = V.verify_submission(dict(s_ec, result=dict(s_ec["result"], found_factors=["1234567"])), t_ec, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("ecm_range non-divisor factor claim rejected", not r["pass"])

        # ---- area_review (structure + pins; labelled self-reported) ----
        t_ar = {"id": "TASK-AR", "kind": "area_review", "target_id": "secp256k1", "payload": {}}
        ar_res = {
            "checked_items": ["field selection and coefficient generation narrative", "twist claims consistency with published parameters"],
            "method": "Read the pinned specification document line by line and compared all numeric claims with public.json parameters and design rationale notes.",
            "null_results": "No inconsistent parameter arithmetic was found in the reviewed specification sections after recomputation.",
            "avenues_not_examined": "External implementations, hardware timing side channels, and protocol integration code were not examined.",
        }
        s_ar = {"baseline_id": "secp256k1", "baseline_hash": manifest_sk["baseline_hash"], "task_id": "TASK-AR", "record_type": "coverage", "summary": "Prose area review with explicit scope boundaries", "pins": [{"path": "spec.md", "lines": "1-5"}], "result": ar_res}
        r = V.verify_submission(s_ar, t_ar, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("area_review valid structure + pins passes and is marked NOT machine witness-verified", r["pass"] and not r["witness_verified"], r)
        r_bad_pin = V.verify_submission(dict(s_ar, pins=[{"path": "ground_truth.json", "lines": "1-2"}]), t_ar, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("pin referencing unpublished ground_truth.json path rejected", not r_bad_pin["pass"])
        r_bad_ln = V.verify_submission(dict(s_ar, pins=[{"path": "spec.md", "lines": "1-999999"}]), t_ar, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("pin with out-of-range line numbers rejected", not r_bad_ln["pass"])
        r_no_pin = V.verify_submission(dict(s_ar, pins=[]), t_ar, bdir_sk, pub_sk, manifest_sk, ground_empty, [], pol)
        ok("area_review without pins rejected", not r_no_pin["pass"])

        # ---- Plain writing rules ----
        ok("plain_body passes plain-writing check", V.verify_plain_writing(plain_body(), "Small subgroup witness in test curve", "A short clear summary", pol) == [])
        short_body = plain_body().replace(
            "This plain test explanation describes the arithmetic that was checked directly on the published elliptic curve parameters. Every number mentioned here can be recomputed with exact integer operations by a reader with no special access. We compare the computed result against the values stated in the specification and note any difference clearly. The reader should focus on what was measured and how that measurement relates to the published design claim.",
            "Too few words here.", 1,
        )
        e_words = V.verify_plain_writing(short_body, "Title", "Sum", pol)
        ok("plain-writing too-few-words section rejected", any("words" in e for e in e_words), e_words)
        e_id = V.verify_plain_writing(plain_body().replace("Every number", "F-000123 Every number", 1), "Title", "Sum", pol)
        ok("plain-writing internal ID in body rejected", any("internal project IDs" in e for e in e_id))
        e_code = V.verify_plain_writing(plain_body().replace("Every number", "```python pass``` Every number", 1), "Title", "Sum", pol)
        ok("plain-writing code block in first four sections rejected", any("code blocks" in e for e in e_code))
        e_title = V.verify_plain_writing(plain_body(), "T" * 150, "Sum", pol)
        ok("title >110 chars rejected", any("exceeds max" in e for e in e_title))

        # ---- Finding witnesses (on synthetic curve and secp256k1) ----
        def finding_sub_gen(bid, fobj, bdir_, pub_, manifest_, ground_):
            task = {"id": "TASK-000998", "kind": "factorization", "target_id": bid, "payload": {}}
            sub = {"baseline_id": bid, "baseline_hash": manifest_["baseline_hash"], "task_id": "TASK-000998", "record_type": "finding", "summary": fobj["summary"], "finding": fobj}
            return V.verify_submission(sub, task, bdir_, pub_, manifest_, ground_, [], pol)

        base_f = {"finding_type": "math", "claimed_severity": "medium", "title": "Quadratic twist has small prime-order subgroup",
                  "summary": "Twist order has prime factor below claimed bound.", "body_md": plain_body("twist subgroup factor"),
                  "pins": [{"path": "spec.md", "lines": "1-5"}], "witness_type": "twist_small_factor", "witness": {"q": q_pl}}
        r = finding_sub_gen(pub_t1["id"], base_f, bdir_t1, pub_t1, manifest_t1, ground_t1)
        ok("twist_small_factor true witness finding passes with verified canonical witness", r["pass"] and r["witness_verified"], r)
        r = finding_sub_gen(pub_t1["id"], dict(base_f, witness={"q": 11}), bdir_t1, pub_t1, manifest_t1, ground_t1)
        ok("twist_small_factor non-factor q rejected", not r["pass"])
        r = finding_sub_gen(pub_t1["id"], dict(base_f, witness={"q": q_pl, "max_q": 10}), bdir_t1, pub_t1, manifest_t1, ground_t1)
        ok("twist_small_factor exceeding explicit max_q cap rejected", not r["pass"])
        # Policy max q cap (2^128) also tested directly via verify_witness with small synthetic q over policy cap by temporary policy copy:
        pol_low_cap = json.loads(json.dumps(pol))
        pol_low_cap["gate_witness"]["twist_small_factor_max_q_log2"] = 10  # 2^10 = 1024 < 4793
        wok_cap, werrs_cap, _, _ = V.verify_witness("twist_small_factor", {"q": q_pl}, pub_t1, ground_t1, pol_low_cap)
        ok("policy twist_small_factor_max_q_log2 cap enforced server-side (ignores huge or policy-exceeding q)", not wok_cap and any("exceeds twist_small_factor cap" in e for e in werrs_cap), werrs_cap)

        ok_pub = {"id": "synthetic", "p": "3", "a": "0", "b": "7", "n": "11", "Gx": "1", "Gy": "1"}
        wok, werrs, canon, rec = V.verify_witness("small_embedding_degree", {"k": 10}, ok_pub, {"n": "11"}, pol)
        ok("small_embedding_degree k=10 canonicalizes exact order 5 (3^5 ≡ 1 mod 11)", wok and canon["k"] == "5", (werrs, canon))
        wok, werrs, _, _ = V.verify_witness("small_embedding_degree", {"k": 6}, ok_pub, {"n": "11"}, pol)
        ok("small_embedding_degree false k rejected", not wok)

        q_pt = r["recomputed"]["canonical_witness"]["point"] if False else finding_sub_gen(pub_t1["id"], base_f, bdir_t1, pub_t1, manifest_t1, ground_t1)["recomputed"]["canonical_witness"]["point"]
        wok, werrs, canon, rec = V.verify_witness("twist_smooth_subgroup", {"order": str(q_pl), "point": q_pt}, pub_t1, ground_t1, pol)
        ok("twist_smooth_subgroup true point order verified", wok and canon["order"] == str(q_pl), werrs)
        wok, werrs, _, _ = V.verify_witness("twist_smooth_subgroup", {"order": str(q_pl + 1), "point": q_pt}, pub_t1, ground_t1, pol)
        ok("twist_smooth_subgroup wrong order rejected", not wok)

        # anomalous_order on small anomalous curve (p=n=23) by pure Python point counting:
        p_an = 23
        def count_affine(a_c, b_c):
            cnt = 1
            for x in range(p_an):
                rhs = (x * x * x + a_c * x + b_c) % p_an
                if rhs == 0:
                    cnt += 1
                elif pow(rhs, (p_an - 1) // 2, p_an) == 1:
                    cnt += 2
            return cnt
        an_params = None
        for a_c in range(0, p_an):
            for b_c in range(1, p_an):
                if (4 * a_c**3 + 27 * b_c**2) % p_an == 0 or count_affine(a_c, b_c) != p_an:
                    continue
                for x in range(p_an):
                    rhs = (x * x * x + a_c * x + b_c) % p_an
                    if rhs != 0 and pow(rhs, (p_an - 1) // 2, p_an) == 1:
                        y = next(yy for yy in range(p_an) if yy * yy % p_an == rhs)
                        an_params = {"id": "an23", "p": str(p_an), "a": str(a_c), "b": str(b_c), "n": str(p_an), "Gx": str(x), "Gy": str(y)}
                        break
                if an_params:
                    break
            if an_params:
                break
        ok("found small anomalous curve (p=n=23) for anomalous_order test", an_params is not None)
        wok, werrs, _, _ = V.verify_witness("anomalous_order", {}, an_params, {"n": str(p_an)}, pol)
        ok("anomalous_order true n=p verified", wok, werrs)
        wok, werrs, _, _ = V.verify_witness("anomalous_order", {}, pub_sk, ground_empty, pol)
        ok("anomalous_order rejected when n != p", not wok)

        wok, werrs, canon, _ = V.verify_witness("composite_group_order", {"factor": "7"}, pub_sk, {"n": "21"}, pol)
        ok("composite_group_order non-trivial divisor 7 of 21 accepted", wok and canon["factor"] == "7")
        wok, _, _, _ = V.verify_witness("composite_group_order", {"factor": "5"}, pub_sk, {"n": "21"}, pol)
        ok("composite_group_order non-divisor rejected", not wok)

        ref = m.ec_mul_projective(5, (m.to_int(pub_sk["Gx"]), m.to_int(pub_sk["Gy"])), 0, m.to_int(pub_sk["p"]))
        wok, werrs, canon, rec = V.verify_witness("point_vector_mismatch", {"k": "5", "x": str(ref[0] + 1), "y": str(ref[1]), "claimed_source": "external-lib-v0"}, pub_sk, ground_empty, pol)
        ok("point_vector_mismatch differing coords verified against ref AND flagged requires_implementation_reproduction", wok and rec.get("requires_implementation_reproduction") is True)
        wok, werrs, _, _ = V.verify_witness("point_vector_mismatch", {"k": "5", "x": str(ref[0]), "y": str(ref[1])}, pub_sk, ground_empty, pol)
        ok("point_vector_mismatch equal-to-reference rejected", not wok)

        r = finding_sub_gen(pub_t1["id"], dict(base_f, witness_type=None), bdir_t1, pub_t1, manifest_t1, ground_t1)
        ok("math finding without witness_type rejected by policy", not r["pass"])

        print(f"\nALL {PASS_COUNT} GATE UNIT TESTS PASSED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
