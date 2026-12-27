"""Additional curve-specific property verifiers and pure compute helpers for the curve review swarm.

Covers properties meaningful for seedless/proposal curves and standards cross-checks:
- Fast exact selection-rule scans (single PARI C primality filter + Cornacchia candidates + batch proven isprime
  + ellcard exact order verification, smallest-x even-y generator check).
- GLV endomorphism constants and lattice decomposition checks.
- Generator point rule checks (smallest positive x lift with even y, or fixed spec G).
- BIP point encoding/decoding vectors (top parity bit, canonical x<p, non-residue rejection).
- Pure-Python BIP-bk-schnorr vector verification (never executes reference scripts; cross-checks CSV columns).
- Verification of upstream PARI ECPP certificates pinned as JSON integer arrays.
- Typed numeric specification claims (`spec_claim_check` coverage and `spec_numeric_claim_mismatch` witness).

Worker helpers (`compute_*_result`) compute submissions; gate functions (`verify_new_coverage`) recompute and
verify them independently. All PARI inputs are serialized with mathlib.to_gp_literal (ints/lists only).
"""
import csv
import io
import json
import math
import os
import re
import time

from . import mathlib as m

NEW_COVERAGE_KINDS = (
    "glv_check", "generator_rule", "point_encoding_vectors", "schnorr_vectors",
    "verify_upstream_certs", "spec_claim_check",
)
NEW_WITNESS_TYPES = (
    "spec_numeric_claim_mismatch", "encoding_vector_mismatch", "schnorr_vector_mismatch", "selection_rule_mismatch",
)


# ----------------------------- Fast selection rule scan -----------------------------

def compute_first_hit_j0_fast(k_bits, offset, c_start, c_end, variant, timeout_seconds=45):
    """Exact j=0 selection scan on c in [c_start, c_end) using one PARI C primality filter + batch isprime.

    variant 'bk_twist': p = 2^k - offset - c prime, p ≡ 7 mod 12, group order n prime with n < p,
                        quadratic twist = 3*q with q prime; smallest such b >= 1.
    variant 'prime_order': same without the 3*q twist condition (secp256k1 regeneration rule).
    Returns (first_hit_or_None, next_c_checked, complete_bool).
    Hit dict: {"c","b","p","n","Gx","Gy"} where G is smallest x>=1 liftable with even y.
    """
    deadline = time.time() + float(timeout_seconds)
    c0, c1, kb, of = int(c_start), int(c_end), int(k_bits), int(offset)
    if variant not in ("bk_twist", "prime_order"):
        return None, c0, False
    if c1 <= c0:
        return None, c0, True

    gp_filter = (
        f"c0={m.to_gp_literal(c0)}; c1={m.to_gp_literal(c1)}; kb={m.to_gp_literal(kb)}; of={m.to_gp_literal(of)}; "
        "for(c=c0, c1-1, p=(1<<kb)-of-c; if(p>1 && p%12==7 && ispseudoprime(p), print(c, \"|\", p)));"
    )
    try:
        rc, out, _ = m.run_gp(gp_filter, timeout=max(3, int(deadline - time.time())))
    except Exception:
        return None, c0, False
    if rc != 0 or time.time() > deadline:
        return None, c0, False

    pairs = []
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln or "|" not in ln:
            continue
        a_s, b_s = ln.split("|", 1)
        a_s, b_s = a_s.strip(), b_s.strip()
        if a_s.lstrip("-").isdigit() and b_s.isdigit():
            pairs.append((int(a_s), int(b_s)))

    cand_ints = set()
    info = []
    for c, p in pairs:
        if time.time() > deadline:
            return None, c, False
        try:
            orders = m.cornacchia_j0_orders(p)
        except Exception:
            continue
        good_n_cands = [N for N in orders if 1 < N < p]
        q_map = {}
        for N in good_n_cands:
            cand_ints.add(N)
            if variant == "bk_twist":
                tw = 2 * p + 2 - N
                if tw % 3 == 0 and tw // 3 > 1:
                    q = tw // 3
                    cand_ints.add(q)
                    q_map[N] = q
        info.append((c, p, good_n_cands, q_map))

    all_ints = sorted(cand_ints)
    try:
        flags = m.pari_isprime_batch(all_ints, timeout=max(3, int(deadline - time.time()))) if all_ints else []
    except Exception:
        return None, c0, False
    prime_set = set(i for i, ok in zip(all_ints, flags) if ok)

    pairs_to_ell = []
    meta = []
    for (c, p, good_n_cands, q_map) in info:
        if time.time() > deadline:
            return None, c, False
        good_Ns = [N for N in good_n_cands if N in prime_set and (variant != "bk_twist" or (q_map.get(N) in prime_set))]
        if not good_Ns:
            continue
        found_for_b = None
        for b in range(1, 400):
            if (27 * b * b) % p == 0:
                continue
            pt = None
            for x in range(0, 60):
                y = m.tonelli_shanks((x * x * x + b) % p, p)
                if y is not None:
                    pt = (x, y)
                    break
            if pt is None:
                continue
            matched = [N for N in good_Ns if m.ec_mul_projective(N, pt, 0, p) is None]
            if matched:
                found_for_b = (b, matched[0])
                break
        if found_for_b is not None:
            b, N = found_for_b
            pairs_to_ell.append((p, b))
            meta.append((c, p, b, N))

    if not pairs_to_ell:
        return None, c1, True
    try:
        orders_exact = m.batch_j0_orders(pairs_to_ell)
    except Exception:
        return None, c0, False

    best = None
    for (c, p, b, N), N_exact in zip(meta, orders_exact):
        if N_exact != N:
            continue
        if best is None or (c, b) < (best["c"], best["b"]):
            gx, gy = None, None
            for x in range(1, 2000):
                y = m.tonelli_shanks((x * x * x + b) % p, p)
                if y is not None:
                    gx, gy = x, (y if y % 2 == 0 else p - y)
                    break
            best = {"c": c, "b": b, "p": str(p), "n": str(N_exact), "Gx": str(gx), "Gy": str(gy)}
    return best, c1, True


def check_rule_pair_qualifies(k_bits, offset, c, b, variant):
    """O(1) check whether a single (c, b) pair meets the j=0 selection conditions. Returns (qualifies_bool, detail_dict)."""
    k_int = int(k_bits)
    p = (1 << k_int) - int(offset) - int(c)
    b = int(b)
    detail = {"p_bits": p.bit_length() if p > 0 else 0}
    if p <= 1 or p % 12 != 7 or b < 1 or (27 * b * b) % p == 0:
        return False, detail
    if not m.pari_isprime(p, timeout=30):
        detail["p_prime"] = False
        return False, detail
    detail["p_prime"] = True
    N = m.batch_j0_orders([(p, b)])[0]
    detail["n"] = str(N)
    nt = 2 * p + 2 - N
    nums = [N]
    if variant == "bk_twist":
        nums.append(nt // 3 if nt % 3 == 0 else -1)
    flags = m.pari_isprime_batch([x for x in nums if x > 1], timeout=60)
    n_prime = flags[0] if len(flags) >= 1 else False
    detail["n_prime"] = bool(n_prime)
    ok = bool(n_prime and N < p)
    if variant == "bk_twist":
        q_prime = (nt % 3 == 0 and flags[-1] and nt // 3 > 1)
        detail["twist_3q_prime"] = bool(q_prime)
        ok = ok and bool(q_prime)
    return ok, detail


# ----------------------------- Exact embedding order from proven factors -----------------------------

def exact_embedding_order(p, n, raw_pairs):
    """Compute exact multiplicative order of p modulo prime n given complete factorization [[q, e], ...] of n-1.

    Returns (ok_bool, exact_k_or_None, error_str_or_None). Verifies product == n-1 and PARI isprime on all factors.
    """
    if not isinstance(raw_pairs, list) or not raw_pairs:
        return False, None, "n_minus_1_factors must be a non-empty list of [q, e] pairs"
    pairs = []
    for i, item in enumerate(raw_pairs[:500]):
        try:
            if isinstance(item, dict):
                q = m.to_int(item["p"], "factor.q")
                e = m.to_int(item.get("e", 1), "factor.e")
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                q = m.to_int(item[0], "factor.q")
                e = m.to_int(item[1], "factor.e")
            else:
                return False, None, f"factor entry {i} invalid (expected [q, e])"
        except (ValueError, KeyError) as ex:
            return False, None, str(ex)
        if q < 2 or e < 1:
            return False, None, f"factor entry {i} must have q >= 2 and e >= 1"
        pairs.append((q, e))
    prod = 1
    for q, e in pairs:
        prod *= q ** e
    n = int(n)
    if prod != n - 1:
        return False, None, f"product of n-1 factors != modulus n - 1 (diff bits {abs(prod-(n-1)).bit_length()})"
    uniq_q = sorted(set(q for q, _ in pairs))
    try:
        flags = m.pari_isprime_batch(uniq_q, timeout=90)
    except Exception as ex:
        return False, None, f"factor primality check failed: {ex}"
    if not all(flags):
        bad = [q for q, ok in zip(uniq_q, flags) if not ok]
        return False, None, f"claimed factor(s) of n-1 are NOT prime: {[str(x) for x in bad[:3]]}"
    if not m.pari_isprime(n, timeout=60):
        return False, None, "modulus n is not prime — multiplicative group order factorization requires prime modulus"
    k = n - 1
    for q in uniq_q:
        while k % q == 0 and pow(int(p), k // q, n) == 1:
            k //= q
    if pow(int(p), k, n) != 1:
        return False, None, "computed k fails p^k == 1 mod n"
    return True, k, None


# ----------------------------- GLV & generator helpers -----------------------------

def glv_round_div(num, shift):
    """Nearest integer to num / 2^shift with ties rounding up (works for negative num via Python floor shift)."""
    return (num + (1 << (shift - 1))) >> shift


def compute_glv_split(k, a1, b1, a2, b2, g1, g2, shift):
    k = int(k)
    c1 = glv_round_div(k * int(g1), int(shift))
    c2 = glv_round_div(int(k) * int(g2), int(shift))
    k1 = int(k) - c1 * int(a1) - c2 * int(a2)
    k2 = -c1 * int(b1) - c2 * int(b2)
    return k1, k2


def compute_glv_worker_result(pub, payload):
    p, a, b, n = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["n"])
    beta = m.to_int(pub["beta"]) if "beta" in pub else m.to_int(payload.get("beta"))
    lam = m.to_int(pub["lambda"]) if "lambda" in pub else m.to_int(payload.get("lambda"))
    splits = []
    g = payload.get("glv")
    for k_s in payload.get("ks", []):
        k = m.to_int(k_s)
        if g:
            k1, k2 = compute_glv_split(k, m.to_int(g["a1"]), m.to_int(g["b1"]), m.to_int(g["a2"]), m.to_int(g["b2"]), m.to_int(g["g1"]), m.to_int(g["g2"]), int(g["shift"]))
        else:
            # Fallback trivial split without lattice basis: k1 = k % n reduced, k2 = 0 only valid if lambda=0 (not GLV) — require glv:
            raise ValueError("glv_check task payload must include glv lattice constants for deterministic split computation")
        splits.append({"k": str(k), "k1": str(k1), "k2": str(k2)})
    return {"beta": str(beta), "lambda": str(lam), "splits": splits}


def verify_glv_result(res, payload, pub):
    errors = []
    try:
        p, a, b, n = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["n"])
        beta = m.to_int(res.get("beta"), "beta")
        lam = m.to_int(res.get("lambda"), "lambda")
    except ValueError as e:
        return [str(e)], {}
    if not (pow(beta, 3, p) == 1 and beta != 1 and (beta * beta + beta + 1) % p == 0):
        errors.append("beta is not a primitive cube root of unity mod p")
    if not (pow(lam, 3, n) == 1 and lam != 1 and (lam * lam + lam + 1) % n == 0):
        errors.append("lambda is not a primitive cube root of unity mod n")

    G = (m.to_int(pub["Gx"]), m.to_int(pub["Gy"]))
    # Second curve point for independent endomorphism check:
    P2 = None
    for x in range(1, 200):
        if x == G[0]:
            continue
        y = m.tonelli_shanks((x * x * x + a * x + b) % p, p)
        if y is not None:
            P2 = (x, y)
            break
    endo_ok = True
    for Pt in [G, P2]:
        if Pt is not None:
            lP = m.ec_mul_projective(lam, Pt, a, p)
            phiP = ((beta * Pt[0]) % p, Pt[1])
            if lP != phiP:
                endo_ok = False
    if not endo_ok:
        errors.append("endomorphism identity (beta*x, y) != lambda*P failed on curve points")

    max_k1_bits = max_k2_bits = 0
    g = payload.get("glv")
    if g:
        try:
            a1, b1, a2, b2, g1, g2, sh = (m.to_int(g[k]) for k in ("a1", "b1", "a2", "b2", "g1", "g2", "shift"))
        except ValueError as e:
            errors.append(f"bad glv payload ints: {e}")
            a1 = None
        if a1 is not None:
            if abs(a1 * b2 - a2 * b1) != n:
                errors.append(f"GLV basis determinant abs({abs(a1*b2-a2*b1)}) != n")
            if (a1 + b1 * lam) % n != 0 or (a2 + b2 * lam) % n != 0:
                errors.append("GLV basis vector does not satisfy a + b*lambda ≡ 0 (mod n)")
            # Verify basis consistency (lattice relation) and splits:
    ks_expected = [m.to_int(k) for k in payload.get("ks", [])]
    raw_splits = res.get("splits")
    if not isinstance(raw_splits, list):
        errors.append("splits must be a list")
        raw_splits = []
    by_k = {}
    for s in raw_splits:
        if not isinstance(s, dict) or "k" not in s:
            continue
        try:
            k_val = m.to_int(s["k"])
            by_k[k_val] = (m.to_int(s["k1"]), m.to_int(s["k2"]))
        except ValueError:
            errors.append("split entry has non-integer k/k1/k2")
    half_bits_bound = (n.bit_length() // 2) + 1
    for k in ks_expected:
        if k not in by_k:
            errors.append(f"missing split for k={k}")
            continue
        k1, k2 = by_k[k]
        if (k1 + k2 * lam - k) % n != 0:
            errors.append(f"GLV decomposition congruence k1 + k2*lambda ≡ k (mod n) fails for k={k}")
        max_k1_bits = max(max_k1_bits, abs(k1).bit_length())
        max_k2_bits = max(max_k2_bits, abs(k2).bit_length())
        if abs(k1).bit_length() > half_bits_bound or abs(k2).bit_length() > half_bits_bound:
            errors.append(f"split size exceeds {half_bits_bound}-bit bound for k={k} (|k1|={abs(k1).bit_length()}b, |k2|={abs(k2).bit_length()}b)")
    return errors, {
        "endomorphism_verified_on_points": endo_ok,
        "max_abs_k1_bits": max_k1_bits, "max_abs_k2_bits": max_k2_bits,
        "splits_checked": len(ks_expected) if not errors else 0,
    }


def smallest_even_lift_G(a, b, p):
    for x in range(1, 100000):
        y = m.tonelli_shanks((x * x * x + a * x + b) % p, p)
        if y is not None:
            return x, (y if y % 2 == 0 else p - y)
    raise RuntimeError("no liftable x found within 100000")


def compute_generator_worker_result(payload, pub):
    rule = payload.get("rule", "fixed_spec")
    if rule == "smallest_positive_x_even_y":
        gx, gy = smallest_even_lift_G(m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["p"]))
        return {"Gx": str(gx), "Gy": str(gy)}
    return {"Gx": str(pub["Gx"]), "Gy": str(pub["Gy"])}


# ----------------------------- Encoding & Schnorr vector helpers -----------------------------

def compute_encoding_worker_result(payload, pub):
    L = int(payload["L"])
    p, a, b = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"])
    out = []
    for hx in payload.get("inputs", []):
        raw = bytes.fromhex(hx)
        pt = m.bip_decode_point(raw, L, a, b, p)
        entry = {"input_hex": hx.lower(), "ok": pt is not None}
        if pt is not None:
            entry["x"], entry["y"] = str(pt[0]), str(pt[1])
        out.append(entry)
    return {"vectors": out}


def load_schnorr_rows(baseline_dir, name, indices=None):
    csv_path = os.path.join(baseline_dir, "test-vectors.csv")
    rows = []
    with open(csv_path, "r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r.get("curve") != name:
                continue
            try:
                ridx = int(r.get("index", "-1"))
            except ValueError:
                continue
            if indices is not None and ridx not in indices:
                continue
            rows.append((ridx, r))
    rows.sort(key=lambda x: x[0])
    return rows


def compute_schnorr_row_results(rows, pub, name, L):
    p, a, b, n = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["n"])
    G = (m.to_int(pub["Gx"]), m.to_int(pub["Gy"]))
    out = []
    for ridx, r in rows:
        msg = bytes.fromhex(r["message"])
        pk_b = bytes.fromhex(r["public key"])
        sig_b = bytes.fromhex(r["signature"])
        ref_valid = m.bip_schnorr_verify(pk_b, msg, sig_b, p, a, b, n, G, L, name)
        entry = {"index": ridx, "valid": bool(ref_valid)}
        if r.get("secret key"):
            sk_b = bytes.fromhex(r["secret key"])
            aux_b = bytes.fromhex(r["aux_rand"])
            pk_ref, sig_ref = m.bip_schnorr_sign(sk_b, msg, aux_b, p, a, b, n, G, L, name)
            entry["pk_hex"] = pk_ref.hex() if pk_ref is not None else None
            entry["sig_hex"] = sig_ref.hex() if sig_ref is not None else None
        else:
            entry["pk_hex"] = None
            entry["sig_hex"] = None
        out.append(entry)
    return out


def verify_schnorr_worker_results(worker_vecs, expected_vecs):
    errors = []
    exp_map = {e["index"]: e for e in expected_vecs}
    got_map = {}
    for v in (worker_vecs or []):
        if not isinstance(v, dict) or "index" not in v:
            errors.append("vector entry missing index")
            continue
        try:
            got_map[int(v["index"])] = v
        except (ValueError, TypeError):
            errors.append("vector index not an integer")
    for idx, e in exp_map.items():
        v = got_map.get(idx)
        if v is None:
            errors.append(f"missing schnorr vector index {idx}")
            continue
        if not isinstance(v.get("valid"), bool) or v["valid"] != e["valid"]:
            errors.append(f"schnorr vector {idx}: worker valid={v.get('valid')} != reference {e['valid']}")
        for key in ("pk_hex", "sig_hex"):
            ev = e[key]
            gv = v.get(key)
            if ev is None:
                continue
            if not isinstance(gv, str) or gv.lower() != ev.lower():
                errors.append(f"schnorr vector {idx}: {key} does not match reference signing output")
    return errors


# ----------------------------- Upstream certificates -----------------------------

def _first_int(o):
    if isinstance(o, int):
        return o
    if isinstance(o, list):
        for it in o:
            r = _first_int(it)
            if r is not None:
                return r
    return None


def evaluate_upstream_cert(bdir, pub, entry, cache=None):
    """Evaluate one upstream cert index entry independently; returns (ok_bool, expected_prime_int, computed_valid_bool)."""
    p, n = m.to_int(pub["p"]), m.to_int(pub["n"])
    nt = 2 * p + 2 - n
    rel = str(entry["file"])
    real_b = os.path.realpath(bdir)
    real_f = os.path.realpath(os.path.join(bdir, rel))
    if not real_f.startswith(real_b + os.sep) or not os.path.isfile(real_f):
        return False, None, False
    cert = json.load(open(real_f, "r", encoding="utf-8"))
    # Enforce JSON structure contains only ints/lists (rejects strings/floats before PARI serialization):
    m.to_gp_literal(cert, max_nodes=50000)
    valid_cert = bool(m.pari_primecertisvalid(cert, timeout=60))
    top = _first_int(cert)
    tk = entry.get("target_kind")
    if tk == "p":
        expected = p
    elif tk == "n":
        expected = n
    elif tk == "twist_q":
        expected = nt // 3 if nt % 3 == 0 else -1
    elif tk == "n_minus_1_factor":
        expected = m.to_int(entry.get("expected_prime"), "expected_prime")
        if expected <= 1 or (n - 1) % expected != 0 or not m.pari_isprime(expected, timeout=60):
            return False, expected, valid_cert
    else:
        return False, None, valid_cert
    ok = valid_cert and top == expected and expected > 1
    return ok, expected, valid_cert


def compute_upstream_certs_worker_result(bdir, pub, payload):
    idx_path = os.path.join(bdir, "certs", "upstream_index.json")
    index = json.load(open(idx_path, "r", encoding="utf-8"))
    only_files = set(payload["files"]) if payload.get("files") else None
    out = []
    for entry in index:
        if only_files is not None and entry["file"] not in only_files:
            continue
        cert = json.load(open(os.path.join(bdir, entry["file"]), "r", encoding="utf-8"))
        ok_v = bool(m.pari_primecertisvalid(cert, timeout=60))
        top = _first_int(cert)
        out.append({"file": entry["file"], "valid": ok_v, "prime": str(top) if top is not None else None})
    return {"certificates": out}


# ----------------------------- Typed spec numeric claims -----------------------------

def _cp(cparams, key, default=None, required=False):
    if key not in cparams or cparams[key] is None:
        if required:
            raise ValueError(f"claim param {key} required")
        return default
    return m.to_int(cparams[key], key)


_COMP_FACTS_CACHE = {}


def _competitor_facts(k_bits, offset, c, b):
    key = (int(k_bits), int(offset), int(c), int(b))
    if key in _COMP_FACTS_CACHE:
        return _COMP_FACTS_CACHE[key]
    p = (1 << key[0]) - key[1] - key[2]
    facts = {"p": p, "b": b}
    p_prime = m.pari_isprime(p, timeout=60)
    facts["p_prime"] = bool(p_prime)
    n = m.batch_j0_orders([(p, b)])[0] if p > 3 else 0
    facts["n"] = n
    n_prime = m.pari_isprime(n, timeout=60) if n > 2 else False
    facts["n_prime"] = bool(n_prime)
    nt = 2 * p + 2 - n
    facts["nt"] = nt
    facts["twist_is_3_times_prime"] = bool(nt % 3 == 0 and nt // 3 > 1 and m.pari_isprime(nt // 3, timeout=60))
    aut = m.automorphism_count(0, b, p)
    facts["aut"] = aut
    facts["rho_log2_aut"] = m.log2_rho(n, aut, "aut")
    if facts["twist_is_3_times_prime"]:
        facts["twist_q"] = nt // 3
        facts["twist_rho_log2"] = m.log2_rho(nt // 3, aut, "aut")
    else:
        facts["twist_q"] = None
        facts["twist_rho_log2"] = None
    if len(_COMP_FACTS_CACHE) > 200:
        _COMP_FACTS_CACHE.clear()
    _COMP_FACTS_CACHE[key] = facts
    return facts


def evaluate_spec_claim(kind, cparams, pub):
    """Compute a typed numeric/bool spec claim value. Returns (value, tolerance) — raises ValueError on bad params."""
    p, a, b, n = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["n"])
    aut = m.automorphism_count(a, b, p)

    if kind == "rho_log2_aut":
        return m.log2_rho(n, aut, "aut"), 0.05
    if kind == "rho_log2_safecurves":
        return m.log2_rho(n, 2, "safecurves"), 0.05
    if kind == "twist_rho_log2":
        nt = 2 * p + 2 - n
        exact_largest = False
        if "factors" in cparams and cparams["factors"]:
            facs = [m.to_int(x, "factor") for x in cparams["factors"]]
            prod = 1
            for f in facs:
                prod *= f
            if prod != nt or any(f < 2 for f in facs):
                raise ValueError("supplied twist factors do not multiply to twist order")
            flags = m.pari_isprime_batch(sorted(set(facs)), timeout=90)
            if not all(flags):
                raise ValueError("supplied twist factors include non-prime integers")
            l_max = max(facs)
            exact_largest = True
        else:
            l_max = _cp(cparams, "l_max", required=True)
            if l_max <= 1 or nt % l_max != 0 or not m.pari_isprime(l_max, timeout=60):
                raise ValueError("supplied l_max is not a proven prime factor of twist order")
        formula = cparams.get("formula", "aut")
        if formula == "safecurves":
            return m.log2_rho(l_max, 2, "safecurves"), 0.05
        return m.log2_rho(l_max, aut, "aut"), 0.05
    if kind == "fold_bits":
        L_b = _cp(cparams, "L_bytes", default=None)
        if L_b is None:
            k_b = _cp(cparams, "k_bits", required=True)
            L_b = (k_b + 1 + 7) // 8
        fold_val = (1 << (8 * int(L_b))) % p
        return fold_val.bit_length(), 0.0
    if kind == "param_value":
        field = cparams.get("field")
        if field == "p":
            return p, 0.0
        if field == "b":
            return b, 0.0
        if field == "n":
            return n, 0.0
        if field == "Gx":
            return m.to_int(pub["Gx"]), 0.0
        if field == "Gy":
            return m.to_int(pub["Gy"]), 0.0
        if field == "c":
            kb = _cp(cparams, "k_bits", required=True)
            off = _cp(cparams, "offset", default=0)
            return (1 << kb) - off - p, 0.0
        raise ValueError(f"unknown param_value field {field!r}")
    if kind == "curve_property":
        prop = cparams.get("prop")
        if prop == "n_lt_p":
            return bool(n < p), 0.0
        if prop == "n_eq_p":
            return bool(n == p), 0.0
        if prop == "cofactor":
            return (p + 1 - n) // n if (p + 1 - n) % n == 0 else -1, 0.0
        if prop == "gy_even":
            return bool(m.to_int(pub["Gy"]) % 2 == 0), 0.0
        if prop == "b_non_residue":
            return bool(pow(b, (p - 1) // 2, p) == p - 1), 0.0
        if prop == "p_mod_12":
            return p % 12, 0.0
        raise ValueError(f"unknown curve_property {prop!r}")
    if kind == "twist_structure_3q":
        nt = 2 * p + 2 - n
        return bool(nt % 3 == 0 and nt // 3 > 1 and m.pari_isprime(nt // 3, timeout=60)), 0.0
    if kind == "embedding_exact_ratio":
        ok, exact_k, err = exact_embedding_order(p, n, cparams.get("n_minus_1_factors"))
        if not ok:
            raise ValueError(err or "exact embedding order verification failed")
        if (n - 1) % exact_k != 0:
            return "non_integer_ratio", 0.0
        return (n - 1) // exact_k, 0.0
    if kind == "competitor_metric":
        kb = _cp(cparams, "k_bits", required=True)
        off = _cp(cparams, "offset", default=0)
        cc = _cp(cparams, "c", required=True)
        bb = _cp(cparams, "b", required=True)
        metric = cparams.get("metric")
        facts = _competitor_facts(kb, off, cc, bb)
        if metric == "p_prime":
            return facts["p_prime"], 0.0
        if metric == "n_prime":
            return facts["n_prime"], 0.0
        if metric == "n_lt_p":
            return bool(facts["n"] < facts["p"]), 0.0
        if metric == "cofactor_one":
            return facts["n_prime"], 0.0
        if metric == "twist_is_3_times_prime":
            return facts["twist_is_3_times_prime"], 0.0
        if metric == "rho_log2_aut":
            return facts["rho_log2_aut"], 0.05
        if metric == "twist_rho_log2":
            if facts["twist_rho_log2"] is None:
                raise ValueError("competitor quadratic twist is not 3*q with prime q; cannot compute single prime subgroup rho")
            return facts["twist_rho_log2"], 0.15  # BIP prints '≈' for competitor twist rho
        if metric == "fold_bits":
            L_b = _cp(cparams, "L_bytes", default=None)
            if L_b is None:
                L_b = (kb + 1 + 7) // 8
            fold_val = (1 << (8 * int(L_b))) % facts["p"]
            return fold_val.bit_length(), 0.0
        raise ValueError(f"unknown competitor metric {metric!r}")
    raise ValueError(f"unsupported spec claim kind {kind!r}")


def values_agree(a, b, tol=0.0):
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if tol > 0:
            return abs(float(a) - float(b)) <= tol
        return float(a) == float(b)
    return str(a) == str(b)


def compute_spec_claim_worker_result(pub, claims):
    out = []
    for c in claims:
        kind = c.get("kind")
        cparams = {k: v for k, v in c.items() if k not in ("id", "kind", "claimed", "spec_lines", "note")}
        val, tol = evaluate_spec_claim(kind, cparams, pub)
        # For float values round cleanly for transport (gate applies tolerance check):
        v_out = round(val, 6) if isinstance(val, float) else val
        out.append({"id": c.get("id"), "value": v_out})
    return {"results": out}


# ----------------------------- Master hooks for verifiers.py -----------------------------

def verify_new_coverage(kind, sub, task, baseline_dir, baseline_pub, ground_truth, policy):
    """Returns (handled, ok_bool, errors_list, recomputed_dict) for new coverage kinds."""
    if kind not in NEW_COVERAGE_KINDS:
        return False, False, [], {}
    pl = task.get("payload", {}) or {}
    res = sub.get("result")
    if not isinstance(res, dict):
        return True, False, ["coverage result must be an object"], {}
    p, a, b, n = m.to_int(baseline_pub["p"]), m.to_int(baseline_pub["a"]), m.to_int(baseline_pub["b"]), m.to_int(baseline_pub["n"])
    errors = []
    recomputed = {}

    if kind == "glv_check":
        errs, rec = verify_glv_result(res, pl, baseline_pub)
        errors.extend(errs)
        recomputed.update(rec)
        recomputed["glv_verified"] = not errors
        return True, not errors, errors, recomputed

    if kind == "generator_rule":
        rule = pl.get("rule", "fixed_spec")
        try:
            gx, gy = m.to_int(res.get("Gx"), "Gx"), m.to_int(res.get("Gy"), "Gy")
        except ValueError as e:
            return True, False, [str(e)], {}
        if rule == "smallest_positive_x_even_y":
            ex, ey = smallest_even_lift_G(a, b, p)
            if gx != ex or gy != ey:
                errors.append(f"Gx, Gy ({gx}, {gy}) != smallest positive x lift with even y ({ex}, {ey})")
        elif rule == "fixed_spec":
            if gx != m.to_int(baseline_pub["Gx"]) or gy != m.to_int(baseline_pub["Gy"]):
                errors.append("submitted G differs from pinned public.json generator")
        else:
            errors.append(f"unknown generator rule {rule!r}")
        recomputed = {"rule": rule, "generator_rule_verified": not errors}
        return True, not errors, errors, recomputed

    if kind == "point_encoding_vectors":
        try:
            L = int(pl["L"])
            inputs = list(pl.get("inputs", []))
        except Exception as e:
            return True, False, [f"bad point_encoding_vectors payload: {e}"], {}
        exp_map = {}
        ok_cnt = 0
        for hx in inputs[:500]:
            try:
                raw = bytes.fromhex(str(hx))
            except ValueError:
                errors.append(f"task payload contains non-hex input {hx!r}")
                continue
            pt = m.bip_decode_point(raw, L, a, b, p)
            exp_map[str(hx).lower()] = (pt is not None, pt)
            if pt is not None:
                ok_cnt += 1
        got_vecs = res.get("vectors")
        if not isinstance(got_vecs, list):
            errors.append("result.vectors must be a list")
            got_vecs = []
        got_map = {str(v.get("input_hex", "")).lower(): v for v in got_vecs if isinstance(v, dict)}
        for key, (exp_ok, pt) in exp_map.items():
            v = got_map.get(key)
            if v is None:
                errors.append(f"missing vector result for input {key[:24]}...")
                continue
            if not isinstance(v.get("ok"), bool) or v["ok"] != exp_ok:
                errors.append(f"encoding input {key[:20]}...: worker ok={v.get('ok')} != reference {exp_ok}")
                continue
            if exp_ok:
                try:
                    if m.to_int(v.get("x")) != pt[0] or m.to_int(v.get("y")) != pt[1]:
                        errors.append(f"encoding input {key[:20]}...: decoded (x,y) mismatch")
                except ValueError as e:
                    errors.append(f"vector x/y parse: {e}")
        recomputed = {"encoding_vectors_checked": len(exp_map), "valid_point_decodes_in_set": ok_cnt, "b_non_residue": bool(pow(b, (p - 1) // 2, p) == p - 1)}
        return True, not errors, errors, recomputed

    if kind == "schnorr_vectors":
        name = pl.get("name") or str(baseline_pub["id"]).upper()
        # Validate name comes from CSV curve set (prevent path/format abuse):
        all_names = set()
        csv_path = os.path.join(baseline_dir, "test-vectors.csv")
        with open(csv_path, "r", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r.get("curve"):
                    all_names.add(r["curve"])
        if name not in all_names:
            return True, False, [f"curve tag {name!r} not present in pinned test-vectors.csv"], {}
        indices = [int(i) for i in pl.get("indices", [])] if pl.get("indices") is not None else None
        if indices is None:
            # all indices of that curve:
            rows_all = load_schnorr_rows(baseline_dir, name, None)
            indices = [ridx for ridx, _ in rows_all]
        rows = load_schnorr_rows(baseline_dir, name, indices)
        if not rows:
            errors.append("no matching rows found in pinned test-vectors.csv for task indices")
            return True, False, errors, {}
        # Determine L from public encoding rule (or pk byte length — check they match):
        L = len(bytes.fromhex(rows[0][1]["public key"])) if rows[0][1]["public key"] else int(pl.get("L", 0))
        expected_vecs = compute_schnorr_row_results(rows, baseline_pub, name, L)
        # Cross-check against published CSV expected result and signature:
        csv_mismatches = []
        row_by_idx = {ridx: r for ridx, r in rows}
        p, a_, b_, n_ = m.to_int(baseline_pub["p"]), m.to_int(baseline_pub["a"]), m.to_int(baseline_pub["b"]), m.to_int(baseline_pub["n"])
        G = (m.to_int(baseline_pub["Gx"]), m.to_int(baseline_pub["Gy"]))
        for ev in expected_vecs:
            r = row_by_idx[ev["index"]]
            csv_valid = r["verification result"].strip().upper() == "TRUE"
            if ev["valid"] != csv_valid:
                csv_mismatches.append({"index": ev["index"], "kind": "verification_result", "csv": csv_valid, "reference": ev["valid"]})
            if r.get("secret key"):
                if (ev["pk_hex"] or "").lower() != r["public key"].strip().lower():
                    csv_mismatches.append({"index": ev["index"], "kind": "public_key_hex_mismatch"})
                if (ev["sig_hex"] or "").lower() != r["signature"].strip().lower():
                    csv_mismatches.append({"index": ev["index"], "kind": "signature_hex_mismatch"})
        werrs = verify_schnorr_worker_results(res.get("vectors"), expected_vecs)
        errors.extend(werrs)
        recomputed = {
            "vectors_verified": len(expected_vecs) if not werrs else 0,
            "reference_vs_csv_disagreements": csv_mismatches,
            "spec_csv_discrepancy_detected": bool(csv_mismatches),
        }
        return True, not errors, errors, recomputed

    if kind == "verify_upstream_certs":
        idx_path = os.path.join(baseline_dir, "certs", "upstream_index.json")
        if not os.path.isfile(idx_path):
            return True, False, ["baseline pack has no certs/upstream_index.json"], {}
        index = json.load(open(idx_path, "r", encoding="utf-8"))
        only_files = set(pl["files"]) if pl.get("files") else None
        entries = [e for e in index if only_files is None or e["file"] in only_files]
        if not entries:
            return True, False, ["no matching upstream certificate entries selected by task"], {}
        exp_results = {}
        bad_certs = []
        for e in entries:
            try:
                ok_all, expected_prime, valid_cert = evaluate_upstream_cert(baseline_dir, baseline_pub, e)
            except Exception as ex:
                ok_all, expected_prime, valid_cert = False, None, False
            exp_results[e["file"]] = (ok_all, expected_prime, valid_cert)
            if not ok_all:
                bad_certs.append(e["file"])
        worker_certs = res.get("certificates")
        if not isinstance(worker_certs, list):
            errors.append("result.certificates must be a list")
            worker_certs = []
        wmap = {str(c.get("file")): c for c in worker_certs if isinstance(c, dict)}
        for rel, (ok_all, expected_prime, valid_cert) in exp_results.items():
            c = wmap.get(rel)
            if c is None:
                errors.append(f"missing certificate report for {rel}")
                continue
            # Gate checks worker reported its own honest local run result:
            if c.get("valid") is not valid_cert:
                errors.append(f"{rel}: worker reported valid={c.get('valid')} but gate computed primecertisvalid={valid_cert}")
            if expected_prime is not None and str(c.get("prime")) != str(expected_prime):
                errors.append(f"{rel}: worker reported prime {str(c.get('prime'))[:30]}... != expected {str(expected_prime)[:30]}...")
        recomputed = {
            "upstream_certificates_checked": len(entries),
            "all_upstream_certificates_valid_and_bound_to_targets": not bad_certs,
            "failing_cert_files": bad_certs,
        }
        if bad_certs:
            # Upstream certs failing verification IS a critical finding signal — fail coverage verification and record:
            errors.append(f"{len(bad_certs)} upstream certificate(s) failed verification or target binding")
        return True, not errors, errors, recomputed

    if kind == "spec_claim_check":
        claims = pl.get("claims")
        if not isinstance(claims, list) or not claims or len(claims) > 40:
            return True, False, ["payload.claims must be a non-empty list of <=40 typed claim objects"], {}
        w_results = res.get("results")
        if not isinstance(w_results, list):
            return True, False, ["result.results must be a list of {id, value} objects"], {}
        wmap = {str(r.get("id")): r.get("value") for r in w_results if isinstance(r, dict) and "id" in r}
        mismatches = []
        checked = 0
        for c in claims:
            cid = str(c.get("id", ""))
            kind_c = c.get("kind")
            cparams = {k: v for k, v in c.items() if k not in ("id", "kind", "claimed", "spec_lines", "note")}
            try:
                comp_val, tol = evaluate_spec_claim(kind_c, cparams, baseline_pub)
            except Exception as ex:
                errors.append(f"claim {cid} could not be evaluated by gate: {str(ex)[:160]}")
                continue
            checked += 1
            if cid not in wmap:
                errors.append(f"missing worker computed value for claim {cid}")
                continue
            wval = wmap[cid]
            if not values_agree(wval, comp_val, tol if isinstance(comp_val, float) else 0.0):
                errors.append(f"worker value {wval} for claim {cid} differs from gate computed {comp_val}")
            spec_claimed = c.get("claimed")
            if spec_claimed is not None:
                if not values_agree(spec_claimed, comp_val, tol):
                    mismatches.append({"id": cid, "spec_claimed": spec_claimed, "gate_computed": (round(comp_val, 4) if isinstance(comp_val, float) else comp_val)})
        recomputed = {
            "claims_verified_against_gate": checked if not errors else 0,
            "mismatch_count": len(mismatches),
            "spec_claim_mismatches": mismatches,
            "spec_discrepancy_detected": bool(mismatches),
        }
        return True, not errors, errors, recomputed

    return True, False, [f"unimplemented new coverage kind {kind}"], {}


def parse_pinned_spec_bounds(baseline_dir, manifest, pins):
    """Extract power-of-two exponents k from literal '2^k' / '2^{k}' / '2<sup>k</sup>' in pinned line ranges."""
    bounds_k = set()
    if not isinstance(pins, list):
        return bounds_k
    for pin in pins[:20]:
        if not isinstance(pin, dict):
            continue
        path = str(pin.get("path", ""))
        fmeta = (manifest.get("files") or {}).get(path)
        if not fmeta or not fmeta.get("worker_visible", True):
            continue
        fp = os.path.join(baseline_dir, path)
        if not os.path.isfile(fp):
            continue
        lines_txt = open(fp, "r", encoding="utf-8", errors="replace").read().splitlines()
        rng = str(pin.get("lines", "")).strip()
        mlines = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", rng)
        if mlines:
            a_ln = int(mlines.group(1))
            b_ln = int(mlines.group(2)) if mlines.group(2) else a_ln
            subset = lines_txt[max(0, a_ln - 1):min(len(lines_txt), b_ln)]
        else:
            subset = lines_txt
        blob = "\n".join(subset)
        for pat in (r"2\s*\^\s*\{?(\d+)\}?", r"2<sup>(\d+)</sup>", r"2\*\*(\d+)"):
            for mm in re.finditer(pat, blob):
                k = int(mm.group(1))
                if 1 <= k <= 4096:
                    bounds_k.add(k)
    return bounds_k


def check_pin_overlap_contains(baseline_dir, manifest, pins, spec_lines_range, required_substr):
    """Verify some pin overlaps spec_lines_range in the same file and pinned text contains required_substr string."""
    if not isinstance(pins, list) or not pins:
        return False, "finding must pin the spec lines containing the claimed value"
    m_spec = re.fullmatch(r"\s*(\d+)(?:\s*-\s*(\d+))?\s*", str(spec_lines_range or ""))
    if not m_spec:
        return False, "witness.spec_lines must have format 'A' or 'A-B'"
    sa = int(m_spec.group(1))
    sb = int(m_spec.group(2)) if m_spec.group(2) else sa
    for pin in pins[:20]:
        if not isinstance(pin, dict):
            continue
        path = str(pin.get("path", "spec.md"))
        fmeta = (manifest.get("files") or {}).get(path)
        if not fmeta or not fmeta.get("worker_visible", True):
            continue
        pm = re.fullmatch(r"\s*(\d+)(?:\s*-\s*(\d+))?\s*", str(pin.get("lines", "")).strip())
        if not pm:
            continue
        pa = int(pm.group(1))
        pb = int(pm.group(2)) if pm.group(2) else pa
        lo, hi = max(sa, pa), min(sb, pb)
        if lo > hi:
            continue
        fp = os.path.join(baseline_dir, path)
        if not os.path.isfile(fp):
            continue
        lines_txt = open(fp, "r", encoding="utf-8", errors="replace").read().splitlines()
        seg = "\n".join(lines_txt[max(0, lo - 1):min(len(lines_txt), hi)])
        if str(required_substr) in seg:
            return True, ""
    return False, f"pinned spec line range {spec_lines_range} does not contain claimed value {str(required_substr)[:60]!r}"


def witness_identity(wtype, canon_w):
    if wtype == "spec_numeric_claim_mismatch":
        return {"type": wtype, "claim_kind": canon_w.get("claim_kind"), "params_key": canon_w.get("params_key"), "spec_value": canon_w.get("spec_value")}
    if wtype == "encoding_vector_mismatch":
        return {"type": wtype, "L": canon_w.get("L"), "input_hex": canon_w.get("input_hex")}
    if wtype == "schnorr_vector_mismatch":
        return {"type": wtype, "name": canon_w.get("name"), "index": canon_w.get("index")}
    if wtype == "selection_rule_mismatch":
        return {"type": wtype, "mode": canon_w.get("mode"), "k_bits": canon_w.get("k_bits"), "c": canon_w.get("c"), "b": canon_w.get("b")}
    return None


def verify_new_witness(wtype, w, pub, ground, policy, baseline_dir=None, manifest=None):
    """Returns (handled, ok, errors, canon, rec)."""
    if wtype not in NEW_WITNESS_TYPES:
        return False, False, [], {}, {}
    p, a, b, n = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["n"])

    if wtype == "spec_numeric_claim_mismatch":
        kind_c = w.get("claim_kind")
        cparams = w.get("params") or {}
        if not isinstance(cparams, dict):
            return True, False, ["witness.params must be an object"], {}, {}
        try:
            comp_val, tol = evaluate_spec_claim(kind_c, cparams, pub)
        except Exception as ex:
            return True, False, [f"claim computation failed: {str(ex)[:160]}"], {}, {}
        w_comp = w.get("computed_value")
        # Normalize worker computed_value types for numeric compare:
        w_comp_typed = w_comp
        if isinstance(comp_val, float):
            try:
                w_comp_typed = float(w_comp)
            except (TypeError, ValueError):
                return True, False, ["computed_value must be numeric"], {}, {}
        elif isinstance(comp_val, int) and not isinstance(comp_val, bool):
            try:
                w_comp_typed = m.to_int(w_comp, "computed_value")
            except ValueError:
                return True, False, ["computed_value must be integer"], {}, {}
        elif isinstance(comp_val, bool):
            if not isinstance(w_comp, bool):
                return True, False, ["computed_value must be boolean"], {}, {}
        else:
            w_comp_typed = str(w_comp)
        if not values_agree(w_comp_typed, comp_val, tol if isinstance(comp_val, float) else 0.0):
            return True, False, [f"witness computed_value {w_comp_typed} does not match gate computation {comp_val}"], {}, {}
        spec_val = w.get("spec_value")
        spec_val_typed = spec_val
        if isinstance(comp_val, float):
            try:
                spec_val_typed = float(spec_val)
            except (TypeError, ValueError):
                return True, False, ["spec_value must be numeric for float claim"], {}, {}
        elif isinstance(comp_val, int) and not isinstance(comp_val, bool):
            try:
                spec_val_typed = m.to_int(spec_val, "spec_value")
            except ValueError:
                return True, False, ["spec_value must be integer"], {}, {}
        elif isinstance(comp_val, bool) and not isinstance(spec_val, bool):
            return True, False, ["spec_value must be boolean for bool claim"], {}, {}
        if values_agree(spec_val_typed, comp_val, tol if isinstance(comp_val, float) else 0.0):
            return True, False, [f"spec_value {spec_val_typed} agrees with computed {comp_val} — no mismatch"], {}, {}
        if baseline_dir and manifest is not None:
            pins = w.get("_pins") or []
            pin_ok, pin_err = check_pin_overlap_contains(baseline_dir, manifest, pins, w.get("spec_lines"), w.get("spec_str_for_pin") or str(w.get("spec_value")))
            if not pin_ok:
                return True, False, [pin_err], {}, {}
        params_key = canonical_simple_key(cparams)
        canon = {"type": wtype, "claim_kind": str(kind_c), "params_key": params_key, "spec_value": str(spec_val), "computed_value": str(round(comp_val, 6) if isinstance(comp_val, float) else comp_val)}
        rec = {"gate_computed_value": round(comp_val, 6) if isinstance(comp_val, float) else comp_val, "tolerance": tol, "mismatch_verified": True}
        return True, True, [], canon, rec

    if wtype == "encoding_vector_mismatch":
        L = None
        try:
            L = int(w.get("L"))
            hx = str(w.get("input_hex", ""))
            raw = bytes.fromhex(hx)
        except Exception:
            return True, False, ["L and hex input_hex required"], {}, {}
        if not (8 <= L <= 128) or len(raw) > 256:
            return True, False, ["L must be between 8 and 128 and input bytes <= 256"], {}, {}
        ref_pt = m.bip_decode_point(raw, L, a, b, p)
        ref_ok = ref_pt is not None
        claimed_ok = w.get("claimed_ok")
        if not isinstance(claimed_ok, bool):
            return True, False, ["claimed_ok must be boolean"], {}, {}
        mismatch = (claimed_ok != ref_ok)
        if claimed_ok and ref_ok:
            try:
                cx, cy = m.to_int(w.get("claimed_x"), "claimed_x"), m.to_int(w.get("claimed_y"), "claimed_y")
                mismatch = (cx != ref_pt[0] or cy != ref_pt[1])
            except ValueError:
                return True, False, ["claimed_x/claimed_y invalid integers"], {}, {}
        if not mismatch:
            return True, False, ["claimed decode result agrees with reference decode — no mismatch"], {}, {}
        canon = {"type": wtype, "L": L, "input_hex": hx.lower()[:256]}
        rec = {"reference_ok": ref_ok, "reference_point": [str(ref_pt[0]), str(ref_pt[1])] if ref_ok else None,
               "claimed_ok": claimed_ok, "requires_implementation_reproduction": True,
               "note": "Gate computed reference decode from curve parameters; reviewers/maintainer reproduce claimed implementation before final acceptance."}
        return True, True, [], canon, rec

    if wtype == "schnorr_vector_mismatch":
        if not baseline_dir:
            return True, False, ["baseline_dir required for CSV-bound schnorr witness"], {}, {}
        name = str(w.get("name") or pub["id"].upper())
        try:
            idx = int(w.get("index"))
        except (TypeError, ValueError):
            return True, False, ["index must be an integer"], {}, {}
        claimed_valid = w.get("claimed_valid")
        if not isinstance(claimed_valid, bool):
            return True, False, ["claimed_valid must be boolean"], {}, {}
        rows = load_schnorr_rows(baseline_dir, name, [idx])
        if len(rows) != 1:
            return True, False, [f"no single CSV row for curve {name} index {idx}"], {}, {}
        r = rows[0][1]
        L = len(bytes.fromhex(r["public key"])) if r["public key"] else int(pl_L_fallback(pub))
        ref_valid = m.bip_schnorr_verify(bytes.fromhex(r["public key"]), bytes.fromhex(r["message"]), bytes.fromhex(r["signature"]), p, a, b, n,
                                        (m.to_int(pub["Gx"]), m.to_int(pub["Gy"])), L, name)
        if claimed_valid == ref_valid:
            return True, False, [f"claimed_valid {claimed_valid} equals reference verify result {ref_valid} — no mismatch"], {}, {}
        canon = {"type": wtype, "name": name, "index": idx}
        rec = {"reference_valid": ref_valid, "csv_expected_valid": r["verification result"].strip().upper() == "TRUE",
               "claimed_valid": claimed_valid, "requires_implementation_reproduction": True}
        return True, True, [], canon, rec

    if wtype == "selection_rule_mismatch":
        mode = w.get("mode")
        try:
            kb = m.to_int(w.get("k_bits"), "k_bits")
            off = m.to_int(w.get("offset", 0), "offset")
        except ValueError as e:
            return True, False, [str(e)], {}, {}
        variant = w.get("variant", "bk_twist")
        if variant not in ("bk_twist", "prime_order"):
            return True, False, ["variant must be bk_twist or prime_order"], {}, {}
        if not (8 <= kb <= 1024):
            return True, False, ["k_bits out of supported range 8..1024"], {}, {}
        if mode == "candidate_invalid":
            try:
                cc, bb = m.to_int(w.get("claimed_c")), m.to_int(w.get("claimed_b"))
            except ValueError as e:
                return True, False, [str(e)], {}, {}
            qual, detail = check_rule_pair_qualifies(kb, off, cc, bb, variant)
            if qual:
                return True, False, [f"candidate (c={cc}, b={bb}) DOES qualify under rule — cannot claim invalid candidate"], {}, {}
            if baseline_dir and manifest is not None:
                pins = w.get("_pins") or []
                pin_ok, pin_err = check_pin_overlap_contains(baseline_dir, manifest, pins, w.get("spec_lines"), str(cc))
                if not pin_ok:
                    return True, False, [pin_err], {}, {}
            canon = {"type": wtype, "mode": mode, "k_bits": kb, "c": cc, "b": bb}
            rec = {"candidate_qualifies": False, "detail": detail, "mismatch_verified": True}
            return True, True, [], canon, rec
        if mode == "earlier_pair_exists":
            try:
                cc = m.to_int(w.get("claimed_c"))
                ce = m.to_int(w.get("c_earlier"))
                be = m.to_int(w.get("b_earlier"))
            except ValueError as e:
                return True, False, [str(e)], {}, {}
            if ce >= cc or ce < 1:
                return True, False, ["require 1 <= c_earlier < claimed_c"], {}, {}
            qual, detail = check_rule_pair_qualifies(kb, off, ce, be, variant)
            if not qual:
                return True, False, [f"supplied earlier pair (c={ce}, b={be}) does NOT itself qualify under rule"], {}, {}
            if baseline_dir and manifest is not None:
                pins = w.get("_pins") or []
                pin_ok, pin_err = check_pin_overlap_contains(baseline_dir, manifest, pins, w.get("spec_lines"), str(cc))
                if not pin_ok:
                    return True, False, [pin_err], {}, {}
            canon = {"type": wtype, "mode": mode, "k_bits": kb, "c": cc, "b": be}
            rec = {"claimed_c": cc, "verified_earlier_qualifying_pair": [ce, be], "detail": detail, "mismatch_verified": True}
            return True, True, [], canon, rec
        return True, False, [f"unknown selection_rule_mismatch mode {mode!r}"], {}, {}

    return True, False, ["unhandled"], {}, {}


def canonical_simple_key(d):
    import hashlib
    def norm(o):
        if isinstance(o, dict):
            return {str(k): norm(v) for k, v in sorted(o.items(), key=lambda kv: str(kv[0]))}
        if isinstance(o, list):
            return [norm(x) for x in o]
        return str(o) if not isinstance(o, (int, float, bool, str)) else o
    return hashlib.sha256(json.dumps(norm(d), sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def pl_L_fallback(pub):
    return (int(m.to_int(pub["p"]).bit_length()) + 1 + 7) // 8
