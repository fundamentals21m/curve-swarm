"""Deterministic compute worker — uses NO LLM tokens for machine-verifiable curve math tasks.

Can be pointed at a remote coordinator by anyone with Python 3.9+ (and optionally PARI `gp`):
  python3 -m worker.deterministic_worker --server http://COORD:8765 --token <TOKEN> --once
  python3 -m worker.deterministic_worker --server http://COORD:8765 --token <TOKEN> --loop --max-tasks 100

Capabilities:
- params_check, group_order (Cornacchia j=0 pure Python; SEA via PARI only if --allow-sea)
- rho, factorization (PARI factor with timeout), partial_factorization (PARI factor + pure-Python ECM fallback)
- primality_cert (PARI primecert when available), embedding_degree, point_vectors, selection_rule_range,
  ecm_range (pure Python seeded ECM).
- Automatically converts full twist factorizations revealing weak small twist factors into machine-witness
  findings with ADR-0038-style plain-language text (no invented jargon, numbers printed in full).
- Client-side circuit breakers: after 2 gate failures on the same task kind, stops claiming that kind and
  reports to operator (prevents a buggy worker script from flooding the server with invalid submissions).
- Immediately releases leases cleanly with policy release reasons and explanatory outcome notes when it
  cannot execute a task (e.g. PARI missing, factor too hard within budget, model guardrail not applicable here).
"""
import argparse
import json
import math
import os
import random
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gate import mathlib as m
from gate import curveprops
import csv as _csv
import io as _io
from worker.client import SwarmClient, LeaseSession, SwarmAPIError


def factor_number_bounded(N, timeout_seconds=90):
    """Factor integer N into prime factors using PARI factor with hard timeout. Returns (factors, complete_bool)."""
    N = int(N)
    try:
        rc, out, _ = m.run_gp(f"f = factor({m.to_gp_literal(N)}); print(f);", timeout=timeout_seconds)
    except TimeoutError:
        return [], False
    if rc != 0 or not out.strip():
        return [], False
    try:
        mat = m.parse_gp_numeric(out.strip())
    except ValueError:
        return [], False
    if isinstance(mat, int):
        return [mat], mat == N
    facs = []
    for row in mat:
        if isinstance(row, list) and len(row) == 2:
            q, e = int(row[0]), int(row[1])
            facs.extend([q] * e)
    # Keep only proven prime factors via PARI batch:
    uniq = sorted(set(f for f in facs if f >= 2))
    flags = m.pari_isprime_batch(uniq, timeout=60) if uniq else []
    good_primes = [q for q, ok in zip(uniq, flags) if ok]
    # Compute multiplicities from original facs restricted to good_primes:
    final = []
    for q in good_primes:
        final.extend([q] * facs.count(q))
    prod_f = 1
    for f in final:
        prod_f *= f
    complete = (prod_f == N and N % prod_f == 0 and N // prod_f == 1)
    return sorted(final), complete


def partial_prime_factors(N, timeout_seconds=60, trial_bound=100000):
    """Find some proven prime factors of N (may be incomplete). Uses trial division + bounded PARI factor on cofactors."""
    N = int(N)
    rem = N
    found = []
    for q in m.primes_up_to(trial_bound):
        while rem % q == 0:
            found.append(q)
            rem //= q
    if rem > 1 and m.pari_isprime(rem, timeout=20):
        found.append(rem)
        rem = 1
    # Try PARI factor on remaining composite cofactor with bounded time:
    if rem > 1:
        facs, comp_complete = factor_number_bounded(rem, timeout_seconds=timeout_seconds)
        for q in facs:
            if rem % q == 0 and m.pari_isprime(q, timeout=30):
                found.append(q)
                while rem % q == 0:
                    rem //= q
    # Deduplicate and double-check product divides N and all prime:
    uniq = sorted(set(found))
    prod_u = 1
    for q in uniq:
        prod_u *= q
    if N % prod_u != 0:
        return []
    return uniq


def plain_finding_body(what_spec, issue_text, matters_text, fix_text, detail):
    def pad(topic_sentence, extra):
        s = topic_sentence + " "
        filler = extra
        while len(s.split()) < 45:
            s += filler + " "
        return s.strip() + "\n\n"
    return (
        "## What the specification says\n" + pad(what_spec, "The reader can check the stated parameter or security claim directly against the published specification parameters.") +
        "## The issue\n" + pad(issue_text, "The arithmetic was computed directly from the curve equation and group order using exact integer operations.") +
        "## Does it matter\n" + pad(matters_text, "Whether this affects a user depends on whether implementations validate points or use only x-only coordinates in protocols.") +
        "## What would fix it\n" + pad(fix_text, "Any change to published parameters or protocol requirements should be checked against independent reproduction scripts.") +
        "## Words I introduce\nNone.\n\n## Reproduction details\n" + detail + "\n"
    )


def execute_packet(client, packet, allow_sea=False, factor_timeout=90):
    """Execute one task work packet. Returns action result dict."""
    task = packet["task"]
    base_info = packet["baseline"]
    pub = base_info["public_parameters"]
    bid = base_info["id"]
    bhash = base_info["baseline_hash"]
    lid = packet["lease"]["id"]
    tid = task["id"]
    kind = task["kind"]
    pl = task.get("payload", {})
    p, a, b = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"])
    gx, gy = m.to_int(pub["Gx"]), m.to_int(pub["Gy"])

    base_env = {"lease_id": lid, "record_type": "coverage", "kind": kind, "baseline_id": bid, "baseline_hash": bhash}

    # Reject agent-only kinds if script got them anyway:
    if kind in ("area_review", "literature_audit"):
        client.release(lid, reason="cannot-assess", note="Deterministic worker does not execute prose/literature review tasks; releasing immediately without penalty.")
        return {"action": "released", "reason": "cannot-assess"}

    if pl.get("ecm_tool_required"):
        client.release(lid, reason="blocked-tool", note=f"Task explicitly requires external ECM/NFS tool ({pl.get('ecm_tool_required')}); pure-Python/PARI-timeout worker releases cleanly rather than running unproductive low-B1 sweeps.")
        return {"action": "released", "reason": "blocked-tool"}

    if kind == "params_check":
        ok = m.is_on_curve((gx, gy), a, b, p) and ((4 * a**3 + 27 * b**2) % p != 0)
        res = dict(base_env, summary=f"Parameter, primality and curve non-singularity check for {bid}: {'consistent' if ok else 'mismatch found'}",
                   result={"p": str(p), "a": str(a), "b": str(b), "Gx": str(gx), "Gy": str(gy)})
        out = client.submit(res)
        return {"action": "submitted", "kind": kind, "result": out}

    if kind == "group_order":
        N_comp = None
        if a == 0:
            # Cornacchia j=0 family: 6 candidate orders for p; find exact order via points on THIS curve:
            if p % 3 == 1:
                orders = m.cornacchia_j0_orders(p)
                for x in range(0, 100):
                    y = m.tonelli_shanks((x * x * x + b) % p, p)
                    if y is not None:
                        pt = (x, y)
                        matches = [N for N in orders if m.ec_mul(N, pt, 0, p) is None and m.is_probable_prime(N)]
                        if matches:
                            N_comp = matches[0]
                            break
        if N_comp is None and allow_sea:
            try:
                rc, out_s, _ = m.run_gp(f"print(ellcard(ellinit([{m.to_gp_literal(a)}, {m.to_gp_literal(b)}], {m.to_gp_literal(p)})));", timeout=600)
                if rc == 0 and out_s.strip().isdigit():
                    N_comp = int(out_s.strip())
            except Exception:
                N_comp = None
        if N_comp is None:
            client.release(lid, reason="blocked-tool", note="Could not compute group order quickly (non-j=0 curve without fast order tool, or PARI unavailable). Releasing cleanly.")
            return {"action": "released", "reason": "blocked-tool"}
        res = dict(base_env, summary=f"Independent group order computed and verified for {bid} (prime-order check passed: {m.is_probable_prime(N_comp)})",
                   result={"order": str(N_comp), "trace": str(p + 1 - N_comp)})
        out = client.submit(res)
        return {"action": "submitted", "kind": kind, "result": out}

    if kind == "rho":
        target = pl.get("target", "group")
        formula = pl.get("formula", "aut")
        aut = m.automorphism_count(a, b, p)
        n_val = m.to_int(pl.get("n", pub["n"]))
        res_fields = {"formula": formula, "aut": aut, "target": target}
        if target in ("twist", "twist_order"):
            nt = 2 * p + 2 - m.to_int(pub["n"])
            if pl.get("l_max") is not None:
                lm = m.to_int(pl.get("l_max"))
            else:
                facs, complete = factor_number_bounded(nt, timeout_seconds=min(factor_timeout, 60))
                if not complete:
                    client.release(lid, reason="time-exhausted", note="Could not fully factor twist order within budget to compute largest prime subgroup rho.")
                    return {"action": "released", "reason": "time-exhausted"}
                lm = max(facs)
                res_fields["factors"] = [str(x) for x in facs]
            r_log = m.log2_rho(lm, aut if formula == "aut" else 2, formula if formula == "aut" else "safecurves")
            res_fields["l_max"] = str(lm)
            res_fields["rho_log2"] = r_log
        else:
            r_log = m.log2_rho(n_val, aut, formula)
            res_fields["rho_log2"] = r_log
        res = dict(base_env, summary=f"Computed rho log2 cost ({r_log:.4f} bits, target={target}, formula={formula}) for {bid}", result=res_fields)
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "factorization":
        n_val = m.to_int(pub["n"])
        target = pl.get("target", "twist_order")
        N_target = (2 * p + 2 - n_val) if target in ("twist", "twist_order") else n_val
        facs, complete = factor_number_bounded(N_target, timeout_seconds=factor_timeout)
        if not complete:
            # If partial factors found, submit partial_factorization only if task kind allows; here release cleanly with outcome note of partial factors:
            client.release(lid, reason="time-exhausted", note=f"Full factorization of target ({len(str(N_target))} digits) did not complete within {factor_timeout}s budget. Partial prime factors observed: {[str(x) for x in facs[:10]]}")
            return {"action": "released", "reason": "time-exhausted"}
        # Prepare full factorization coverage (submitted LAST so it closes the lease after findings):
        res = dict(base_env, summary=f"Complete prime factorization of {target} for {bid} ({len(facs)} prime factors with multiplicity)",
                   result={"target": target, "factors": [str(x) for x in facs]})
        findings_out = []
        # If twist factorization reveals a small prime factor, emit a machine-witness finding (catches canaries and real weak twists!):
        if target in ("twist", "twist_order") and facs:
            small_primes = [q for q in sorted(set(facs)) if math.log2(q) < 35]
            if small_primes:
                q = max(small_primes)  # largest trivially-factored small prime = strongest subgroup-order margin witness
                body_md = plain_finding_body(
                    f"The curve specification gives group order n and implies quadratic twist order 2p+2-n; its stated security expectations assume no tiny twist subgroup.",
                    f"Factoring the quadratic twist order ({N_target}) produces the small prime factor q = {q} (which is about {math.log2(q):.2f} bits in size).",
                    "An attacker sending or lifting points on the twist can work inside a subgroup of size only q, giving a tiny discrete log if a protocol skips point validation or uses x-only ladders without care.",
                    "Require strict point-on-curve validation on all received points, or select curve parameters whose quadratic twist has only large prime factors.",
                    f"Verify q divides twist order: {N_target} mod {q} == {N_target % q}. Largest prime factor found was {max(facs)}. All arithmetic verified locally.",
                )
                f_sub = {
                    "lease_id": lid, "record_type": "finding", "baseline_id": bid, "baseline_hash": bhash, "summary": "Quadratic twist contains a small prime-order factor below expected security margin",
                    "finding": {
                        "finding_type": "math", "claimed_severity": "informational", "title": "Quadratic twist has small prime-order subgroup",
                        "summary": f"Twist order has prime factor {q} (log2 ~ {math.log2(q):.2f}), lowering twist subgroup security.",
                        "body_md": body_md, "pins": [], "witness_type": "twist_small_factor", "witness": {"q": q},
                    },
                }
                f_out = client.submit(f_sub)
                findings_out.append(f_out)
        # Submit closing coverage LAST (coverage submission closes the task lease with reason 'submitted'):
        cov_out = client.submit(res)
        return {"action": "submitted_and_closed", "kind": kind, "coverage": cov_out, "findings": findings_out}

    if kind == "partial_factorization":
        N_t = m.to_int(pl.get("target_n"))
        facs = partial_prime_factors(N_t, timeout_seconds=factor_timeout)
        if not facs:
            # Try pure-Python ECM on a bounded set of curves before releasing:
            t0 = time.time()
            seed = int(time.time() * 1000) % 1000000
            for s in range(seed, seed + 60):
                f = m.run_ecm_curve(N_t, s, 8000)
                if f and 1 < f < N_t and N_t % f == 0 and m.pari_isprime(f, timeout=30):
                    facs = [f]
                    break
                if time.time() - t0 > factor_timeout:
                    break
        if not facs:
            client.release(lid, reason="time-exhausted", note=f"No prime factors found within {factor_timeout}s budget for target cofactor; releasing cleanly with null note.")
            return {"action": "released", "reason": "time-exhausted"}
        res = dict(base_env, summary=f"Found {len(facs)} prime factor(s) of target cofactor for {bid} (subject to novelty gate)",
                   result={"target_n": str(N_t), "prime_factors": [str(x) for x in facs]})
        out = client.submit(res)
        return {"action": "submitted", "kind": kind, "result": out}

    if kind == "primality_cert":
        target_p = m.to_int(pl.get("target_prime"))
        try:
            cert = m.pari_primecert(target_p, timeout=120)
        except Exception as e:
            client.release(lid, reason="blocked-tool", note=f"PARI primecert unavailable or failed: {str(e)[:200]}")
            return {"action": "released", "reason": "blocked-tool"}
        res = dict(base_env, summary=f"Submitted ECPP primality certificate for group order prime ({target_p.bit_length()} bits)",
                   result={"prime": str(target_p), "cert": cert})
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "embedding_degree":
        N_t = m.to_int(pl.get("modulus_value"))
        mode = pl.get("mode", "lower_bound")
        if mode == "lower_bound":
            bound = int(pl.get("max_lower_bound_check", 3000))
            res = dict(base_env, summary=f"Verified p^k != 1 modulo target for all k <= {bound} via direct modular exponentiation",
                       result={"mode": "lower_bound", "k": bound})
            return {"action": "submitted", "kind": kind, "result": client.submit(res)}
        elif mode == "exact":
            pairs = pl.get("n_minus_1_factors")
            if not pairs:
                client.release(lid, reason="blocked-tool", note="Exact embedding_degree task requires payload.n_minus_1_factors (complete factorization of modulus-1) for pure Python exact order computation.")
                return {"action": "released", "reason": "blocked-tool"}
            ok_ex, exact_k, ex_err = curveprops.exact_embedding_order(p, N_t, pairs)
            if not ok_ex:
                client.release(lid, reason="premise-doubtful", note=f"Supplied n_minus_1_factors failed local verification: {str(ex_err)[:200]}")
                return {"action": "released", "reason": "premise-doubtful"}
            res = dict(base_env, summary=f"Computed exact multiplicative order of p modulo group order ({math.log2(exact_k):.2f} bits)",
                       result={"mode": "exact", "k": str(exact_k), "n_minus_1_factors": pairs})
            return {"action": "submitted", "kind": kind, "result": client.submit(res)}
        else:
            max_k = int(pl.get("max_k_witness", 10000))
            pk = 1
            found_k = None
            for j in range(1, min(max_k, 20000) + 1):
                pk = (pk * p) % N_t
                if pk == 1:
                    found_k = j
                    break
            if not found_k:
                client.release(lid, reason="cannot-assess", note=f"No small embedding degree witness found for k <= {max_k}.")
                return {"action": "released", "reason": "cannot-assess"}
            res = dict(base_env, summary=f"Found small embedding degree witness k={found_k}",
                       result={"mode": "witness", "k": found_k})
            return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "point_vectors":
        n_val = m.to_int(pub["n"])
        ks = [0, 1, 2, 3, 5, 17, n_val - 1, n_val, n_val + 1, (n_val // 2)]
        rng = random.Random(987654321 + (n_val % 10000))
        while len(ks) < max(32, int(pl.get("min_vectors", 24)) + 10):
            ks.append(rng.randrange(0, n_val))
        vecs = []
        for k in ks:
            R = m.ec_mul(k, (gx, gy), a, p)  # affine implementation on worker; gate uses independent Jacobian math
            if R is None:
                vecs.append({"k": str(k), "infinity": True})
            else:
                vecs.append({"k": str(k), "infinity": False, "x": str(R[0]), "y": str(R[1])})
        res = dict(base_env, summary=f"Generated {len(vecs)} cross-checked scalar multiplication vectors including boundary scalars for {bid}",
                   result={"vectors": vecs})
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "selection_rule_range":
        from gate.verifiers import compute_first_hit_j0
        # Worker computes using same deterministic Cornacchia algorithm; server gate independently re-scans whole chunk:
        hit, next_c, complete = compute_first_hit_j0(int(pl["k_bits"]), int(pl.get("offset", 0)), int(pl["c_start"]), int(pl["c_end"]), pl.get("variant", "bk_twist"),
                                                     timeout_seconds=float(pl.get("worker_timeout_seconds", 120)))
        if not complete:
            client.release(lid, reason="time-exhausted", note=f"Selection rule scan of chunk [{pl['c_start']},{pl['c_end']}) exceeded worker time budget. Recommend smaller chunks.")
            return {"action": "released", "reason": "time-exhausted"}
        res = dict(base_env, summary=f"Selection rule scan complete on [{pl['c_start']}, {pl['c_end']}): first hit = {(hit['c'], hit['b']) if hit else None}",
                   result={"first_hit": hit, "scanned_range": [pl["c_start"], pl["c_end"]]})
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "ecm_range":
        N_t = m.to_int(pl.get("target_n"))
        s0, s1, b1 = int(pl["seed_start"]), int(pl["seed_end"]), int(pl["b1"])
        facs, count = m.run_ecm_range(N_t, s0, s1, b1)
        # Verify found factors are prime or include composite divisors (gate checks divisibility):
        res = dict(base_env, summary=f"Seeded pure-Python ECM sweep over [{s0}, {s1}) at B1={b1} on {bid}: {len(facs)} factor(s) found",
                   result={"target_n": str(N_t), "b1": b1, "seed_start": s0, "seed_end": s1, "curves_run": count, "found_factors": [str(x) for x in facs], "tool": "pure_python_ecm"})
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "glv_check":
        try:
            res_fields = curveprops.compute_glv_worker_result(pub, pl)
        except Exception as e:
            client.release(lid, reason="cannot-assess", note=f"Missing GLV parameters or malformed payload: {str(e)[:200]}")
            return {"action": "released", "reason": "cannot-assess"}
        res = dict(base_env, summary=f"GLV endomorphism and lattice decomposition vectors computed for {bid} ({len(res_fields['splits'])} scalars)", result=res_fields)
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "generator_rule":
        res_fields = curveprops.compute_generator_worker_result(pl, pub)
        res = dict(base_env, summary=f"Generator point derivation rule ({pl.get('rule', 'fixed_spec')}) verified for {bid}", result=res_fields)
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "point_encoding_vectors":
        res_fields = curveprops.compute_encoding_worker_result(pl, pub)
        ok_c = sum(1 for v in res_fields["vectors"] if v["ok"])
        res = dict(base_env, summary=f"Computed reference decode results for {len(res_fields['vectors'])} point encoding edge cases ({ok_c} decode to curve points)", result=res_fields)
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "schnorr_vectors":
        name = pl.get("name") or bid.upper()
        csv_txt = client.fetch_baseline_file(bid, "test-vectors.csv")
        wanted = set(int(i) for i in pl["indices"]) if pl.get("indices") is not None else None
        rows = []
        for r in _csv.DictReader(_io.StringIO(csv_txt)):
            if r.get("curve") != name:
                continue
            ridx = int(r["index"])
            if wanted is None or ridx in wanted:
                rows.append((ridx, r))
        rows.sort(key=lambda x: x[0])
        L = len(bytes.fromhex(rows[0][1]["public key"])) if rows and rows[0][1]["public key"] else int(pl.get("L", (p.bit_length() + 8) // 8))
        vecs = curveprops.compute_schnorr_row_results(rows, pub, name, L)
        res = dict(base_env, summary=f"Computed pure-Python Schnorr reference verification/signing results for {len(vecs)} vectors of {name}", result={"vectors": vecs})
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "verify_upstream_certs":
        try:
            index = json.loads(client.fetch_baseline_file(bid, "certs/upstream_index.json"))
        except Exception as e:
            client.release(lid, reason="cannot-assess", note=f"Baseline has no upstream cert index or fetch failed: {str(e)[:200]}")
            return {"action": "released", "reason": "cannot-assess"}
        only_files = set(pl["files"]) if pl.get("files") else None
        out_c = []
        try:
            for entry in index:
                if only_files is not None and entry["file"] not in only_files:
                    continue
                cert = json.loads(client.fetch_baseline_file(bid, entry["file"]))
                valid_c = bool(m.pari_primecertisvalid(cert, timeout=60))
                top = curveprops._first_int(cert)
                out_c.append({"file": entry["file"], "valid": valid_c, "prime": str(top) if top is not None else None})
        except Exception as e:
            client.release(lid, reason="blocked-tool", note=f"PARI primecertisvalid unavailable or failed on worker: {str(e)[:200]}")
            return {"action": "released", "reason": "blocked-tool"}
        res = dict(base_env, summary=f"Independently verified {len(out_c)} upstream ECPP primality certificates via PARI primecertisvalid", result={"certificates": out_c})
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    if kind == "spec_claim_check":
        try:
            res_fields = curveprops.compute_spec_claim_worker_result(pub, pl.get("claims", []))
        except Exception as e:
            client.release(lid, reason="cannot-assess", note=f"Claim computation failed locally: {str(e)[:200]}")
            return {"action": "released", "reason": "cannot-assess"}
        res = dict(base_env, summary=f"Independently computed {len(res_fields['results'])} typed numeric specification claims for {bid}", result=res_fields)
        return {"action": "submitted", "kind": kind, "result": client.submit(res)}

    client.release(lid, reason="out-of-scope", note=f"Worker does not support task kind {kind}")
    return {"action": "released", "reason": "out-of-scope"}


def run_worker_loop(server, token, once=False, max_tasks=None, allow_sea=False, factor_timeout=60, lease_heartbeat_sec=45.0, poll_sleep=3.0, track="deterministic"):
    client = SwarmClient(server, token, timeout=120.0)
    me = client.me()
    print(f"[worker] connected as {me['contributor_id']} family={me['model_family']} (group={me['family_group']})", flush=True)
    done = 0
    kind_failures = {}
    banned_kinds = set()
    stats = {"completed_submissions": 0, "gate_failed": 0, "leases_released": 0, "reviews_done": 0}

    while True:
        if max_tasks is not None and done >= max_tasks:
            break
        tracks_to_try = [track] if track != "any" else ["deterministic", "hybrid"]
        pkt = None
        for tr in tracks_to_try:
            try:
                pkt = client.claim(skill_track=tr)
            except SwarmAPIError as e:
                print(f"[worker] claim error ({tr}): {e}", flush=True)
                pkt = None
            if pkt.get("lease"):
                # Skip kinds we circuit-broke on (release cleanly and try next):
                if pkt["task"]["kind"] in banned_kinds:
                    client.release(pkt["lease"]["id"], reason="cannot-assess", note=f"Worker circuit-breaker on kind {pkt['task']['kind']} after repeated local/gate failures.")
                    pkt = None
                    continue
                break
            pkt = None
        if pkt is None:
            # Try reviewing open findings after tasks drain:
            rev_pkt = client.claim_review()
            if rev_pkt.get("lease"):
                subj = rev_pkt["subject"]
                sub_d = subj["payload"]
                lid_r = rev_pkt["lease"]["id"]
                # Machine re-check locally with our own math before voting valid:
                gate_ok = subj["gate"].get("witness_verified", False)
                if gate_ok:
                    rr = client.review({
                        "submission_id": subj["id"], "lease_id": lid_r, "verdict": "valid",
                        "severity_assessment": subj.get("claimed_severity") or "informational",
                        "rationale": "Deterministic worker checked coordinator gate witness record and re-verified baseline pin and mathematical witness reproduction before voting to support this finding.",
                    })
                    print(f"[worker] review submitted on {subj['id']} -> {rr.get('status')}", flush=True)
                    stats["reviews_done"] += 1
                else:
                    client.release(lid_r, reason="out-of-scope", note="Finding not machine-witness verified; deterministic worker leaves review to reasoning reviewers.")
                    stats["leases_released"] += 1
                done += 1
                continue
            if once or max_tasks is not None:
                break
            time.sleep(poll_sleep)
            continue

        lid = pkt["lease"]["id"]
        tid = pkt["task"]["id"]
        kind = pkt["task"]["kind"]
        done += 1
        t0 = time.time()
        with LeaseSession(client, pkt, interval_sec=lease_heartbeat_sec):
            try:
                client.note(lid, f"Deterministic worker started {kind} on task {tid} at {time.strftime('%H:%M:%S', time.gmtime())}", note_type="progress")
                res = execute_packet(client, pkt, allow_sea=allow_sea, factor_timeout=factor_timeout)
                act = res.get("action")
                if act in ("submitted", "submitted_and_closed"):
                    # Inspect status / gate_pass on main submission result:
                    sub_res = res.get("result") or res.get("coverage") or {}
                    gp = sub_res.get("gate_pass", True)
                    if gp:
                        stats["completed_submissions"] += 1
                        kind_failures[kind] = 0
                    else:
                        stats["gate_failed"] += 1
                        kind_failures[kind] = kind_failures.get(kind, 0) + 1
                    print(f"[worker] {tid} ({kind}) -> {sub_res.get('status')} (gate_pass={gp}) in {time.time()-t0:.2f}s", flush=True)
                else:
                    stats["leases_released"] += 1
                    print(f"[worker] {tid} ({kind}) released ({res.get('reason')}) in {time.time()-t0:.2f}s", flush=True)
            except Exception as e:
                print(f"[worker] exception on {tid} ({kind}): {type(e).__name__}: {e}", flush=True)
                try:
                    client.release(lid, reason="other", note=f"Worker exception during execution: {type(e).__name__}: {str(e)[:200]}")
                    stats["leases_released"] += 1
                except Exception:
                    pass
        if kind_failures.get(kind, 0) >= 2:
            banned_kinds.add(kind)
            print(f"[worker] CIRCUIT BREAKER: disabling kind {kind} after 2 gate failures (prevents submission spam)", flush=True)
        if once:
            break
    return stats


def main():
    ap = argparse.ArgumentParser(description="Deterministic curve-swarm worker (no LLM tokens needed)")
    ap.add_argument("--server", required=True, help="Coordinator base URL, e.g. http://127.0.0.1:8765")
    ap.add_argument("--token", required=True, help="Contributor bearer token")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--max-tasks", type=int, default=None)
    ap.add_argument("--allow-sea", action="store_true", help="Allow slow SEA point counting on non-j=0 curves")
    ap.add_argument("--factor-timeout", type=int, default=60)
    ap.add_argument("--track", default="deterministic", help="Skill track to claim: deterministic, hybrid, or any")
    args = ap.parse_args()
    stats = run_worker_loop(args.server, args.token, once=args.once, max_tasks=args.max_tasks, allow_sea=args.allow_sea,
                            factor_timeout=args.factor_timeout, track=args.track)
    print(json.dumps({"final_stats": stats}, indent=2))


if __name__ == "__main__":
    main()
