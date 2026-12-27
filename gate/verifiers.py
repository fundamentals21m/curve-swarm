"""Deterministic machine gates for curve review submissions.

Every verifier returns a dict:
  {
    "pass": bool,
    "errors": [str, ...],
    "recomputed": {...},
    "witness_verified": bool,
    "is_coverage": bool,
    "claim_key": str | None,
  }
The gate NEVER executes contributor code and never passes contributor strings to PARI.
Mathematical claims are re-computed from pinned baseline integers using `mathlib`.
"""
import hashlib
import json
import math
import os
import re

from . import mathlib as m
from . import curveprops

COVERAGE_KINDS = [
    "params_check", "group_order", "rho", "factorization", "partial_factorization",
    "primality_cert", "embedding_degree", "selection_rule_range", "point_vectors", "ecm_range",
    "area_review", "literature_audit",
] + list(curveprops.NEW_COVERAGE_KINDS)


def canonical_hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _result(ok, errors, recomputed=None, witness=False, is_cov=False, claim_key=None):
    return {
        "pass": bool(ok and not errors),
        "errors": list(errors),
        "recomputed": recomputed or {},
        "witness_verified": bool(witness),
        "is_coverage": bool(is_cov),
        "claim_key": claim_key,
    }


def _load_int(d, key, errors, required=True, default=None):
    if key not in d or d[key] is None:
        if required:
            errors.append(f"missing field {key}")
        return default
    try:
        return m.to_int(d[key], key)
    except ValueError as e:
        errors.append(str(e))
        return None


def _check_baseline_pin(sub, baseline_pub, manifest_hash, errors):
    if sub.get("baseline_id") != baseline_pub["id"]:
        errors.append(f"baseline_id mismatch: got {sub.get('baseline_id')!r}, expected {baseline_pub['id']!r}")
    if sub.get("baseline_hash") != manifest_hash:
        errors.append("baseline_hash does not match pinned manifest hash (stale or tampered baseline)")


def _secp1_params(p, a, b):
    return p, a % p, b % p


def twist_curve_coeffs(a, b, p):
    """Return (a_t, b_t, d) of non-trivial quadratic twist y^2 = x^3 + a*d^2*x + b*d^3 with d non-square mod p.
    Formula verified directly against PARI ellcard (#E + #E_t = 2p+2) on 13 test curves."""
    d = 2
    while pow(d, (p - 1) // 2, p) != p - 1:
        d += 1
    a_t = (a * d * d) % p
    b_t = (b * pow(d, 3, p)) % p
    return a_t, b_t, d


def compute_group_order_from_baseline(p, a, b, gx, gy, n_hint=None, timeout_ellcard=600):
    """Verify group order from equation + base point. Returns (N, proof_method, trace)."""
    # If hint provided, verify via Hasse + point order proof (fast and rigorous for prime order):
    if n_hint is not None:
        N = int(n_hint)
        G = (gx, gy)
        if m.is_on_curve(G, a, b, p) and G is not None and m.pari_isprime(N, timeout=60):
            if m.ec_mul(N, G, a, p) is None:
                B2 = math.isqrt(4 * p)
                low, high = p + 1 - B2, p + 1 + B2
                if (high // N - (low - 1) // N) == 1:
                    return N, "hasse+order", p + 1 - N
    # Otherwise compute from equation with SEA:
    rc, out, _ = m.run_gp(f"E=ellinit([{m.to_gp_literal(a)}, {m.to_gp_literal(b)}], {m.to_gp_literal(p)}); print(ellcard(E));", timeout=timeout_ellcard)
    lines = [l.strip() for l in out.splitlines() if l.strip().isdigit()]
    if rc != 0 or not lines:
        raise TimeoutError("ellcard SEA failed or timed out")
    N = int(lines[-1])
    return N, "SEA", p + 1 - N


def factor_small_or_pari(N, trial_bound=1000000, timeout=30):
    """Deterministic bounded trial division (never runs open-ended ECM). Returns (small prime factors, remaining cofactor)."""
    N = int(N)
    rem = N
    final_factors = []
    for q in m.primes_up_to(min(int(trial_bound), 2000000)):
        if q * q > rem and rem > 1:
            break
        while rem % q == 0:
            final_factors.append(q)
            rem //= q
    if rem > 1 and m.pari_isprime(rem, timeout=20):
        # If remaining cofactor is itself prime, include it and mark fully factored (rem = 1):
        # Caller checks `if rem == 1` for full factorization, so do that here:
        final_factors.append(rem)
        rem = 1
    return sorted(final_factors), rem


def verify_point_on_twist_with_prime_order(q, p, a_t, b_t, nt, Q=None):
    """Verify point Q (or construct canonical one) has exact prime order q dividing twist order nt."""
    if q < 2 or nt % q != 0 or not m.pari_isprime(q, timeout=30):
        return None, "q is not a prime factor of twist order"
    if Q is None:
        # Multiply curve point P by nt / q^k for smallest k where result is non-infinity; then q*Q divides nt*P = O
        # and Q != O so Q has exact prime order q (handles q^2 | nt algebraic cofactor cases like q=3 on secp256k1).
        powers = []
        pk = 1
        while pk * q <= nt and len(powers) < 12:
            pk *= q
            if nt % pk != 0:
                break
            powers.append(pk)
        found = False
        for x in range(0, 500):
            rhs = (x * x * x + a_t * x + b_t) % p
            y = m.tonelli_shanks(rhs, p)
            if y is None:
                continue
            P0 = (x, y)
            for pk in powers:
                scalar = nt // pk
                cand = m.ec_mul_projective(scalar, P0, a_t, p)
                if cand is not None and m.ec_mul_projective(q, cand, a_t, p) is None:
                    Q = list(cand)
                    found = True
                    break
            if found:
                break
        if Q is None:
            return None, "could not construct non-trivial point of order q"
    Q = [int(Q[0]), int(Q[1])]
    if not m.is_on_curve(Q, a_t, b_t, p):
        return None, "witness point not on quadratic twist curve"
    if m.ec_mul(q, Q, a_t, p) is not None:
        return None, "q * Q != O on twist"
    # order of Q is q since q prime and Q != O
    return Q, None


def verify_witness(wtype, w, pub, ground, policy, baseline_dir=None, manifest=None):
    """Machine-verifiable witnesses for math/sec findings. Returns (ok, errors, canonical_witness, recomputed)."""
    errors = []
    p = m.to_int(pub["p"], "p")
    a = m.to_int(pub["a"], "a")
    b = m.to_int(pub["b"], "b")
    gx = m.to_int(pub["Gx"], "Gx")
    gy = m.to_int(pub["Gy"], "Gy")
    n_base = m.to_int(ground.get("n", pub.get("n")), "n")
    canon = {}

    if wtype == "twist_small_factor":
        q = _load_int(w, "q", errors)
        if q is None:
            return False, errors, canon, {}
        nt = 2 * p + 2 - n_base
        a_t, b_t, u = twist_curve_coeffs(a, b, p)
        max_q_log2 = int((policy.get("gate_witness") or {}).get("twist_small_factor_max_q_log2", 128))
        policy_max_q = 1 << max_q_log2
        effective_max_q = policy_max_q
        if "max_q" in w and w["max_q"] is not None:
            try:
                effective_max_q = min(m.to_int(w["max_q"], "max_q"), policy_max_q)
            except ValueError as e:
                return False, [str(e)], canon, {}
        if q > effective_max_q:
            return False, [f"q={q} exceeds twist_small_factor cap (<= 2^{max_q_log2} policy limit; a huge normal prime factor of twist order is not a small-factor witness)"], canon, {}
        Q = None
        if "point" in w and w["point"] is not None:
            pt = w["point"]
            if not isinstance(pt, list) or len(pt) != 2:
                return False, ["point must be [x, y]"], canon, {}
            Q = [m.to_int(pt[0], "point.x"), m.to_int(pt[1], "point.y")]
        Q, err = verify_point_on_twist_with_prime_order(q, p, a_t, b_t, nt, Q)
        if err:
            return False, [err], canon, {}
        # Also verify full twist order order_q is q (prime => point order q confirmed)
        canon = {"type": wtype, "q": str(q), "point": [str(Q[0]), str(Q[1])], "twist_coeffs": [str(a_t), str(b_t)], "u": str(u)}
        rho_bits = math.log2(math.sqrt(math.pi * q / 4))
        return True, [], canon, {"q": str(q), "q_log2": round(math.log2(q), 4), "twist_rho_on_subgroup_log2": round(rho_bits, 4), "divides_twist_order": True,
                                  "review_caution": "Small twist factors are common on prime-order curves; severity depends on specification twist claims and point-validation assumptions."}

    if wtype == "twist_smooth_subgroup":
        # w has point Q on twist and claimed order m (possibly composite smooth order) -> verify m*Q == O and m | nt
        m_ord = _load_int(w, "order", errors)
        pt = w.get("point")
        if m_ord is None or not isinstance(pt, list) or len(pt) != 2:
            return False, errors or ["point [x,y] required"], canon, {}
        Q = [m.to_int(pt[0], "point.x"), m.to_int(pt[1], "point.y")]
        nt = 2 * p + 2 - n_base
        if nt % m_ord != 0:
            return False, ["order does not divide twist order"], canon, {}
        if not m.is_on_curve(Q, a_t := twist_curve_coeffs(a, b, p)[0], twist_curve_coeffs(a, b, p)[1], p):
            return False, ["point not on quadratic twist curve"], canon, {}
        if m_ord <= 1 or m.ec_mul(m_ord, Q, a_t, p) is not None:
            return False, ["order*Q != O (or order <= 1)"], canon, {}
        # exact order check via small factor division:
        fac = m.pari_isprime_batch if False else None
        # compute exact order by removing prime factors via PARI factor of m_ord if small enough:
        factors, rem = factor_small_or_pari(m_ord, trial_bound=1000000, timeout=30)
        exact_ord = m_ord
        if rem == 1:
            for q in set(factors):
                while exact_ord % q == 0 and m.ec_mul(exact_ord // q, Q, a_t, p) is None:
                    exact_ord //= q
        canon = {"type": wtype, "order": str(exact_ord), "point": [str(Q[0]), str(Q[1])], "m": str(m_ord)}
        return True, [], canon, {"order_claimed": str(m_ord), "order_exact_if_fully_factored": str(exact_ord)}

    if wtype == "small_embedding_degree":
        k = _load_int(w, "k", errors)
        if k is None or k < 1:
            return False, errors or ["k must be >= 1"], canon, {}
        max_k = 10000
        if k > max_k:
            return False, [f"witness k {k} exceeds machine gate cap {max_k} (use larger threshold in task)"], canon, {}
        if pow(p, k, n_base) != 1:
            return False, ["p^k != 1 (mod n) — false embedding-degree witness"], canon, {}
        # verify k is exact order (factor small k):
        kk = k
        d = 2
        facs = []
        while d * d <= kk and d <= 100000:
            if kk % d == 0:
                facs.append(d)
                while kk % d == 0:
                    kk //= d
            d += 1
        if kk > 1:
            facs.append(kk)
        exact_k = k
        for q in facs:
            while exact_k % q == 0 and pow(p, exact_k // q, n_base) == 1:
                exact_k //= q
        canon = {"type": wtype, "k": str(exact_k)}
        return True, [], canon, {"exact_embedding_degree": str(exact_k), "log2_k": round(math.log2(exact_k), 4)}

    if wtype == "anomalous_order":
        # group order == p
        if n_base != p:
            return False, [f"group order n != p (n={n_base}, p={p})"], canon, {}
        if m.ec_mul(n_base, (gx, gy), a, p) is not None:
            return False, ["n*G != O"], canon, {}
        canon = {"type": wtype}
        return True, [], canon, {"order": str(n_base), "anomalous": True}

    if wtype == "composite_group_order":
        f = _load_int(w, "factor", errors)
        if f is None or not (1 < f < n_base) or n_base % f != 0:
            return False, [f"{f} is not a non-trivial factor of n"], canon, {}
        canon = {"type": wtype, "factor": str(f)}
        return True, [], canon, {"factor": str(f), "cofactor": str(n_base // f)}

    if wtype == "point_vector_mismatch":
        k = _load_int(w, "k", errors)
        if "x" not in w or "y" not in w:
            errors.append("x and y required")
        if errors:
            return False, errors, canon, {}
        x, y = m.to_int(w["x"], "x"), m.to_int(w["y"], "y")
        ref = m.ec_mul_projective(k, (gx, gy), a, p)
        ref_pair = [str(ref[0]), str(ref[1])] if ref is not None else None
        got_pair = [str(x), str(y)]
        if ref_pair == got_pair:
            return False, ["submitted (x,y) EQUALS reference k*G — no mismatch"], canon, {}
        canon = {"type": wtype, "k": str(k), "claimed_point": got_pair, "reference_point": ref_pair, "claimed_source": str(w.get("claimed_source", ""))[:200]}
        return True, [], canon, {
            "reference_kG": ref_pair,
            "claimed_point": got_pair,
            "requires_implementation_reproduction": True,
            "note": "Gate verified reference k*G; reviewers must reproduce claimed implementation output in an isolated environment before final acceptance.",
        }

    handled_nw, ok_nw, errs_nw, canon_nw, rec_nw = curveprops.verify_new_witness(
        wtype, w, pub, ground, policy, baseline_dir=baseline_dir, manifest=manifest
    )
    if handled_nw:
        return ok_nw, errs_nw, canon_nw, rec_nw
    return False, [f"unknown or unwitnessable witness_type {wtype!r} (prose findings must use ambiguity/docs type with pins)"], {}, {}


def verify_plain_writing(body_md, title, summary, policy, pw=None):
    cfg = (pw or policy.get("plain_writing", {}))
    errors = []
    if not isinstance(title, str) or not title.strip():
        errors.append("title required")
    elif len(title) > cfg.get("max_title_chars", 110):
        errors.append(f"title length {len(title)} exceeds max {cfg.get('max_title_chars', 110)}")
    if not isinstance(summary, str) or not summary.strip():
        errors.append("summary required")
    elif len(summary) > cfg.get("max_summary_chars", 300):
        errors.append(f"summary length {len(summary)} exceeds max {cfg.get('max_summary_chars', 300)}")
    headings = cfg["headings"]
    positions = []
    for h in headings:
        idx = body_md.find("\n" + h + "\n")
        if body_md.startswith(h + "\n"):
            idx = 0
        elif body_md.startswith(h + "\r\n"):
            idx = 0
        if idx == -1:
            # line-based exact search:
            lines = body_md.splitlines()
            line_matches = [i for i, l in enumerate(lines) if l.strip() == h]
            if line_matches:
                # find char offset of that line
                offset = sum(len(l) + 1 for l in lines[:line_matches[0]])
                idx = offset
            else:
                positions.append(None)
                errors.append(f"missing exact heading {h!r}")
                continue
        positions.append(idx)
    valid_pos = [p for p in positions if p is not None]
    if len(valid_pos) == len(headings) and positions == sorted(positions):
        # extract sections
        secs = []
        for i, start in enumerate(positions):
            end = positions[i + 1] if i + 1 < len(positions) else len(body_md)
            chunk = body_md[start:end]
            lines_c = chunk.splitlines()
            content = "\n".join(lines_c[1:]).strip()
            secs.append(content)
        for i in range(4):
            words = len(secs[i].split())
            lo, hi = cfg.get("min_words_first_sections", 40), cfg.get("max_words_first_sections", 250)
            if not (lo <= words <= hi):
                errors.append(f"section '{headings[i]}' has {words} words (required {lo}..{hi})")
            if "```" in secs[i]:
                errors.append(f"section '{headings[i]}' must not contain code blocks")
            if re.search(cfg.get("forbidden_id_regex", r"$^"), secs[i]):
                errors.append(f"section '{headings[i]}' contains internal project IDs (write plain words for an outside reader)")
        if not secs[4]:
            errors.append(f"section '{headings[4]}' is empty (write 'None' if none)")
    elif positions != sorted(positions):
        errors.append("plain-writing headings appear out of order")
    return errors


def verify_pins(pins, baseline_dir, manifest, policy):
    errors = []
    if not isinstance(pins, list):
        return ["pins must be a list"]
    if len(pins) > 20:
        errors.append("too many pins (max 20)")
    files_meta = manifest.get("files", {})
    for pin in pins[:20]:
        if not isinstance(pin, dict) or "path" not in pin:
            errors.append("pin requires path")
            continue
        path = str(pin["path"])
        if path not in files_meta or not files_meta[path].get("worker_visible", True):
            errors.append(f"pin path {path!r} is not a published pin path in baseline manifest")
            continue
        fp = os.path.join(baseline_dir, path)
        if not os.path.isfile(fp):
            errors.append(f"baseline file missing on coordinator: {path}")
            continue
        raw = open(fp, "rb").read()
        sha = hashlib.sha256(raw).hexdigest()
        if "sha256" in pin and pin["sha256"] != sha:
            errors.append(f"pin sha256 mismatch for {path}")
        if "lines" in pin and pin["lines"]:
            mlines = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", str(pin["lines"]).strip())
            if not mlines:
                errors.append(f"pin lines malformed: {pin['lines']!r} (expected 'A' or 'A-B')")
            else:
                a_ln = int(mlines.group(1))
                b_ln = int(mlines.group(2)) if mlines.group(2) else a_ln
                total = len(raw.decode("utf-8", errors="replace").splitlines())
                if not (1 <= a_ln <= b_ln <= total):
                    errors.append(f"pin lines {a_ln}-{b_ln} outside {path} line count {total}")
    return errors


def _qualifying_orders_for_p(p, variant):
    """Return list of qualifying group orders N (prime, N < p, proven) for j=0 family over F_p."""
    orders = m.cornacchia_j0_orders(p)
    cands = [N for N in orders if 1 < N < p and m.is_probable_prime(N, bases=(2, 3, 5, 7, 11, 13, 17, 19))]
    good = []
    for N in cands:
        if variant == "bk_twist":
            tw = 2 * p + 2 - N
            if tw % 3 != 0:
                continue
            q = tw // 3
            if not (q > 1 and m.is_probable_prime(q, bases=(2, 3, 5, 7, 11, 13, 17, 19))):
                continue
            if not m.pari_isprime(q, timeout=20):
                continue
        if m.pari_isprime(N, timeout=20):
            good.append(N)
    return sorted(set(good))


def compute_first_hit_j0(k_bits, offset, c_start, c_end, variant, timeout_seconds=45):
    """Exact j=0 selection rule scan on [c_start, c_end) using fast PARI C primality filter (see curveprops).

    Returns (first_hit_dict_or_None, next_c_checked, complete_bool). Hit dict includes c, b, p, n, Gx, Gy.
    """
    return curveprops.compute_first_hit_j0_fast(k_bits, offset, c_start, c_end, variant, timeout_seconds)


def _load_float(d, key, errors):
    if key not in d or not isinstance(d[key], (int, float)) or isinstance(d[key], bool):
        errors.append(f"{key} must be a number")
        return None
    v = float(d[key])
    if not math.isfinite(v):
        errors.append(f"{key} must be finite")
        return None
    return v


def _check_coverage_structure(result, policy):
    errors = []
    if not isinstance(result, dict):
        return ["result must be an object"]
    req = [("checked_items", list, 1), ("method", str, 80), ("null_results", str, 40), ("avenues_not_examined", str, 40)]
    for key, typ, minlen in req:
        val = result.get(key)
        if not isinstance(val, typ):
            errors.append(f"result.{key} missing or wrong type")
        else:
            lval = len(val)
            if lval < minlen:
                errors.append(f"result.{key} too short/empty ({lval} < {minlen})")
    return errors


def verify_submission(sub, task, baseline_dir, baseline_pub, manifest, ground_truth, known_factors, policy, instance_secret=b"", submission_id=""):
    """Master gate entry point. Pure computation on validated integers; never runs contributor code."""
    errors = []
    recomputed = {}
    claim_key = None
    manifest_hash = manifest["baseline_hash"]
    pub = baseline_pub
    policy = policy or {}
    pw_cfg = policy.get("plain_writing", {})

    if not isinstance(sub, dict):
        return _result(False, ["submission must be a JSON object"])

    _check_baseline_pin(sub, pub, manifest_hash, errors)

    rtype = sub.get("record_type")
    if rtype not in ("coverage", "finding"):
        errors.append("record_type must be 'coverage' or 'finding'")

    summary = sub.get("summary", "")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > pw_cfg.get("max_summary_chars", 300):
        errors.append(f"summary must be non-empty and <= {pw_cfg.get('max_summary_chars', 300)} characters")

    if sub.get("task_id") != task.get("id"):
        errors.append("task_id does not match leased task")

    if errors:
        return _result(False, errors)

    p = m.to_int(pub["p"], "p")
    a = m.to_int(pub["a"], "a")
    b = m.to_int(pub["b"], "b")
    gx = m.to_int(pub["Gx"], "Gx")
    gy = m.to_int(pub["Gy"], "Gy")
    n_ground = m.to_int(ground_truth.get("n", pub.get("n")), "n") if (ground_truth.get("n") or pub.get("n")) else None

    # ================= COVERAGE DELIVERABLES =================
    if rtype == "coverage":
        kind = task.get("kind")
        if sub.get("kind") not in (None, kind):
            errors.append("submission kind does not match task kind")
        res = sub.get("result")
        if not isinstance(res, dict):
            return _result(False, ["coverage result must be an object"], is_cov=True)

        try:
            if kind == "params_check":
                vals = {}
                for k in ("p", "a", "b", "Gx", "Gy"):
                    vals[k] = _load_int(res, k, errors)
                for k, base_v in (("p", p), ("a", a), ("b", b), ("Gx", gx), ("Gy", gy)):
                    if vals[k] is not None and vals[k] != base_v:
                        errors.append(f"{k} mismatch against pinned baseline")
                if not errors:
                    if not m.pari_isprime(p, timeout=60):
                        errors.append("p is not prime")
                    if not m.is_on_curve((gx, gy), a, b, p):
                        errors.append("G not on curve")
                    if (4 * a * a * a + 27 * b * b) % p == 0:
                        errors.append("curve discriminant is zero")
                recomputed = {"verified_fields": ["p", "a", "b", "Gx", "Gy"], "p_prime": not errors}

            elif kind == "group_order":
                N_claim = _load_int(res, "order", errors)
                if N_claim is not None:
                    if not m.pari_isprime(N_claim, timeout=60):
                        errors.append("claimed order is not prime")
                    elif m.ec_mul(N_claim, (gx, gy), a, p) is not None:
                        errors.append("claimed order fails N*G = O on curve base point")
                    else:
                        B2 = math.isqrt(4 * p)
                        low, high = p + 1 - B2, p + 1 + B2
                        if high // N_claim - (low - 1) // N_claim != 1:
                            errors.append("Hasse interval contains more than one multiple of claimed N")
                    if n_ground is not None and N_claim != n_ground:
                        errors.append("claimed group order differs from independently computed baseline order")
                    t = p + 1 - N_claim
                    aut = m.automorphism_count(a, b, p)
                    recomputed = {
                        "order": str(N_claim), "trace": str(t), "cofactor": 1,
                        "automorphisms": aut,
                        "rho_log2_aut": round(m.log2_rho(N_claim, aut, "aut"), 4),
                        "rho_log2_safecurves": round(m.log2_rho(N_claim, 2, "safecurves"), 4),
                    }
                    claim_key = canonical_hash({"kind": kind, "baseline": pub["id"], "order": str(N_claim)})

            elif kind == "rho":
                target = res.get("target", "group")
                formula = res.get("formula", "aut")
                default_aut = m.automorphism_count(a, b, p)
                aut = _load_int(res, "aut", errors, required=False, default=default_aut)
                rho_val = _load_float(res, "rho_log2", errors)
                if formula not in ("aut", "safecurves"):
                    errors.append("formula must be 'aut' or 'safecurves'")
                order_val = n_ground
                rho_basis = "group_order"
                if target in ("twist", "twist_order"):
                    nt = 2 * p + 2 - n_ground
                    # Twist rho is defined on the largest prime-order subgroup l_max, NOT full composite twist order nt.
                    # Accept full proven twist factors list (exact l_max) OR a proven prime factor l_max (labelled subgroup divisor).
                    if isinstance(res.get("factors"), list) and res.get("factors"):
                        try:
                            facs = [m.to_int(x, "factor") for x in res["factors"]]
                            prod = 1
                            for f in facs:
                                prod *= f
                            if prod != nt:
                                errors.append("supplied twist factors product != twist order")
                            else:
                                fl = m.pari_isprime_batch(sorted(set(facs)), timeout=90) if facs else []
                                if not all(fl):
                                    errors.append("supplied twist factors include non-prime integers")
                                else:
                                    order_val = max(facs)
                                    rho_basis = "twist_largest_prime_factor_from_full_factorization"
                        except ValueError as e:
                            errors.append(str(e))
                    else:
                        lm = _load_int(res, "l_max", errors, required=False)
                        if lm is None:
                            errors.append("twist rho requires l_max (proven prime subgroup divisor of twist order) or full factors list")
                        else:
                            order_val = lm
                            rho_basis = "twist_prime_subgroup_divisor"
                    if order_val is not None and target in ("twist", "twist_order"):
                        if order_val <= 1 or nt % order_val != 0:
                            errors.append("l_max does not divide quadratic twist order")
                        elif not m.pari_isprime(order_val, timeout=60):
                            errors.append("l_max is not proven prime")
                if rho_val is not None and order_val is not None and not errors:
                    eff_aut = aut if formula == "aut" else 2
                    expected = m.log2_rho(order_val, eff_aut, formula)
                    if abs(rho_val - expected) > 0.02:
                        errors.append(f"claimed rho_log2 {rho_val} differs from computed {expected:.4f}")
                    recomputed = {"order": str(order_val), "expected_rho_log2": round(expected, 6), "formula": formula,
                                  "aut": eff_aut, "rho_basis": rho_basis, "target": target}
                    claim_key = canonical_hash({"kind": kind, "baseline": pub["id"], "target": target, "rho_basis": rho_basis, "order": str(order_val), "expected": round(expected, 3)})

            elif kind == "factorization":
                target_key = res.get("target", "twist_order")
                if target_key in ("twist", "twist_order"):
                    N_target = 2 * p + 2 - n_ground
                elif target_key in ("group", "group_order"):
                    N_target = n_ground
                else:
                    N_target = _load_int({"N": target_key}, "N", errors)
                raw_facs = res.get("factors")
                if not isinstance(raw_facs, list) or not raw_facs:
                    errors.append("factors must be a non-empty list")
                    raw_facs = []
                facs = []
                for i, fv in enumerate(raw_facs[:200]):
                    try:
                        fi = m.to_int(fv, f"factors[{i}]")
                        if fi < 2:
                            errors.append(f"factors[{i}] < 2")
                        facs.append(fi)
                    except ValueError as e:
                        errors.append(str(e))
                prod_f = 1
                for f in facs:
                    prod_f *= f
                if prod_f != N_target:
                    errors.append(f"product of factors != target N ({len(str(N_target))} digits)")
                elif facs:
                    try:
                        flags = m.pari_isprime_batch(facs, timeout=120)
                        bad_idx = [i for i, ok in enumerate(flags) if not ok]
                        if bad_idx:
                            errors.append(f"factors at positions {bad_idx} are NOT prime")
                    except Exception as e:
                        errors.append(f"primality check failed: {e}")
                sorted_f = sorted(facs)
                lmax = max(sorted_f) if sorted_f else 0
                recomputed = {
                    "target_n": str(N_target), "factors": [str(x) for x in sorted_f],
                    "l_max": str(lmax), "l_max_log2": round(math.log2(lmax), 4) if lmax > 1 else 0,
                }
                if target_key in ("twist", "twist_order") and lmax > 1:
                    smooth = N_target // lmax
                    recomputed["twist_cofactor"] = str(smooth)
                    recomputed["twist_cofactor_log2"] = round(math.log2(smooth), 4) if smooth > 1 else 0
                    recomputed["twist_rho_safecurves_log2"] = round(m.log2_rho(lmax, 2, "safecurves"), 4)
                    aut_t = 6 if (a == 0 and p % 3 == 1) else 2
                    recomputed["twist_rho_aut_log2"] = round(m.log2_rho(lmax, aut_t, "aut"), 4)
                claim_key = canonical_hash({"kind": kind, "target": str(N_target), "factors": [str(x) for x in sorted_f]})

            elif kind == "partial_factorization":
                N_target = m.to_int(task.get("payload", {}).get("target_n"), "target_n")
                if "target_n" in res and m.to_int(res["target_n"], "res.target_n") != N_target:
                    errors.append("res.target_n does not match task target_n")
                raw_facs = res.get("prime_factors")
                if not isinstance(raw_facs, list) or not raw_facs:
                    errors.append("prime_factors must be a non-empty list of prime integers")
                    raw_facs = []
                facs = []
                for fv in raw_facs[:200]:
                    try:
                        facs.append(m.to_int(fv, "prime_factor"))
                    except ValueError as e:
                        errors.append(str(e))
                prod_f = 1
                for f in facs:
                    prod_f *= f
                if prod_f > N_target or N_target % prod_f != 0:
                    errors.append("product of submitted prime factors does not divide target_n")
                elif facs:
                    flags = m.pari_isprime_batch(facs, timeout=120)
                    if not all(flags):
                        errors.append("one or more submitted factors is NOT prime")
                known = set(int(x) for x in (known_factors or []))
                # verify primality of novel candidates separately (avoid double PARI calls):
                novel = sorted(set(f for f in facs if f not in known))
                novel_flags = m.pari_isprime_batch(novel, timeout=60) if novel else []
                novel = [f for f, okf in zip(novel, novel_flags) if okf]
                recomputed = {
                    "target_n": str(N_target),
                    "submitted_prime_factors": [str(x) for x in sorted(set(facs))],
                    "novel_prime_factors": [str(x) for x in novel],
                    "novel_count": len(novel),
                }
                if not novel and not errors:
                    errors.append("all submitted factors are already recorded in known_factors (duplicate factor set)")
                claim_key = canonical_hash({"kind": kind, "target": str(N_target), "novel": [str(x) for x in novel]}) if not errors else None

            elif kind == "primality_cert":
                target_prime = m.to_int(task.get("payload", {}).get("target_prime"), "target_prime")
                prime_val = _load_int(res, "prime", errors)
                if prime_val is not None and prime_val != target_prime:
                    errors.append("certified prime does not match task target_prime")
                cert = res.get("cert")
                try:
                    ok_cert = m.pari_primecertisvalid(cert, timeout=60)
                    if not ok_cert:
                        errors.append("primecertisvalid returned false (certificate invalid)")
                    else:
                        def first_int(o):
                            if isinstance(o, int):
                                return o
                            for it in o:
                                r = first_int(it)
                                if r is not None:
                                    return r
                            return None
                        if first_int(cert) != target_prime:
                            errors.append("certificate top integer does not equal target_prime")
                except Exception as e:
                    errors.append(f"certificate verification error: {str(e)[:200]}")
                recomputed = {"prime": str(target_prime), "primecertisvalid": not errors}
                claim_key = canonical_hash({"kind": kind, "prime": str(target_prime)})

            elif kind == "embedding_degree":
                N_target = m.to_int(task.get("payload", {}).get("modulus_value"), "modulus_value")
                k = _load_int(res, "k", errors)
                mode = res.get("mode", "witness")
                if k is not None and k >= 1:
                    if mode == "witness":
                        if pow(p, k, N_target) != 1:
                            errors.append("p^k != 1 (mod modulus_value)")
                        if k > int(task.get("payload", {}).get("max_k_witness", 10**7)):
                            errors.append("witness k exceeds task max_k_witness")
                        recomputed = {"embedding_degree_witness_k": str(k), "k_log2": round(math.log2(k), 4), "p^k_mod_target_equals_1": not errors}
                    elif mode == "lower_bound":
                        max_check = min(k, int(task.get("payload", {}).get("max_lower_bound_check", 5000)))
                        pk = 1
                        found_small = 0
                        for j in range(1, max_check + 1):
                            pk = (pk * p) % N_target
                            if pk == 1:
                                found_small = j
                                break
                        if found_small:
                            errors.append(f"claimed lower bound k>={k} false: p^{found_small} ≡ 1 (mod modulus_value)")
                        else:
                            recomputed = {"proven_embedding_degree_lower_bound": max_check}
                    elif mode == "exact":
                        ok_ex, exact_k, ex_err = curveprops.exact_embedding_order(p, N_target, res.get("n_minus_1_factors"))
                        if not ok_ex:
                            errors.append(ex_err or "exact embedding order verification failed")
                        else:
                            if k != exact_k:
                                errors.append(f"claimed exact k={k} != gate exact multiplicative order ord_n(p)={exact_k}")
                            recomputed = {"exact_embedding_degree": str(exact_k), "k_log2": round(math.log2(exact_k), 4) if exact_k > 0 else 0, "exact_order_verified": not errors}
                    else:
                        errors.append("mode must be 'witness', 'lower_bound', or 'exact'")
                recomputed.setdefault("modulus_value", str(N_target))
                claim_key = canonical_hash({"kind": kind, "mod": str(N_target), "mode": mode, "k": str(k)}) if not errors else None

            elif kind == "point_vectors":
                vecs = res.get("vectors")
                min_v = int(task.get("payload", {}).get("min_vectors", 10))
                if not isinstance(vecs, list) or len(vecs) < min_v:
                    errors.append(f"too few vectors (minimum {min_v})")
                    vecs = vecs if isinstance(vecs, list) else []
                G = (gx, gy)
                checked = []
                for i, v in enumerate(vecs[:2000]):
                    if not isinstance(v, dict):
                        errors.append(f"vector {i} not object")
                        continue
                    try:
                        k = m.to_int(v["k"], f"vec[{i}].k")
                    except Exception as e:
                        errors.append(str(e))
                        continue
                    ref = m.ec_mul_projective(k, G, a, p)
                    inf = bool(v.get("infinity", ref is None))
                    if ref is None:
                        if not inf:
                            errors.append(f"vector {i}: expected point at infinity")
                    else:
                        if inf:
                            errors.append(f"vector {i}: marked infinity but k*G is not infinity")
                        else:
                            try:
                                x, y = m.to_int(v["x"], "x"), m.to_int(v["y"], "y")
                                if (x, y) != ref:
                                    errors.append(f"vector {i}: (x,y) != k*G reference")
                                elif not m.is_on_curve((x, y), a, b, p):
                                    errors.append(f"vector {i}: point not on curve")
                            except Exception as e:
                                errors.append(f"vector {i} coordinates: {e}")
                    checked.append(str(k))
                if task.get("payload", {}).get("include_edge_cases") and vecs:
                    ks = set(checked)
                    for ek in ("0", "1", str(n_ground - 1), str(n_ground)):
                        if ek not in ks:
                            errors.append(f"missing required edge-case scalar vector k={ek}")
                recomputed = {"vectors_verified": len(checked) if not errors else 0}
                claim_key = canonical_hash({"kind": kind, "baseline": pub["id"], "count": len(vecs)}) if not errors else None

            elif kind == "selection_rule_range":
                pl = task.get("payload", {})
                c0, c1 = int(pl["c_start"]), int(pl["c_end"])
                timeout_s = float(pl.get("gate_scan_timeout_seconds", 60))
                try:
                    hit, next_c, complete = compute_first_hit_j0(int(pl["k_bits"]), int(pl.get("offset", 0)), c0, c1, pl.get("variant", "bk_twist"), timeout_seconds=timeout_s)
                except Exception as e:
                    return _result(False, [f"gate selection-rule scan error: {str(e)[:200]}"], is_cov=True)
                if not complete:
                    errors.append("gate scan timed out before finishing chunk (task chunk too large for coordinator timeout; admin should split chunk)")
                    recomputed = {"gate_timeout": True}
                else:
                    got_hit = res.get("first_hit")
                    if hit is None:
                        if got_hit not in (None, {}):
                            errors.append("worker reported a hit but gate's full scan found NO qualifying pair in range")
                    else:
                        if not isinstance(got_hit, dict):
                            errors.append("worker reported no hit but gate found one")
                        else:
                            try:
                                if m.to_int(got_hit.get("c")) != hit["c"] or m.to_int(got_hit.get("b")) != hit["b"]:
                                    errors.append(f"worker first_hit c,b != gate first_hit ({hit['c']},{hit['b']})")
                            except Exception as e:
                                errors.append(f"bad hit fields: {e}")
                    recomputed = {"gate_first_hit": hit, "chunk": [c0, c1], "range_exhaustively_verified_by_gate": True}
                    claim_key = canonical_hash({"kind": kind, "range": [c0, c1]}) if not errors else None

            elif kind == "ecm_range":
                pl = task.get("payload", {})
                N_t = int(pl["target_n"])
                s0, s1 = int(pl["seed_start"]), int(pl["seed_end"])
                b1 = int(pl["b1"])
                f_list = res.get("found_factors", [])
                if not isinstance(f_list, list):
                    errors.append("found_factors must be a list")
                    f_list = []
                valid_found = []
                for fv in f_list:
                    try:
                        f = m.to_int(fv, "found_factor")
                    except ValueError as e:
                        errors.append(str(e))
                        continue
                    if 1 < f < N_t and N_t % f == 0:
                        valid_found.append(f)
                    else:
                        errors.append(f"reported factor {f} is not a non-trivial divisor of target_n")
                known_set = set(int(x) for x in (known_factors or []))
                novel = [f for f in set(valid_found) if f not in known_set]
                spot_n = int(pl.get("spot_check_curves", 8))
                seed_bytes = hashlib.sha256(instance_secret + f"{submission_id}:{s0}:{s1}".encode()).digest()
                rrng = __import__("random").Random(int.from_bytes(seed_bytes, "big"))
                sample_seeds = [rrng.randrange(s0, s1) for _ in range(min(spot_n, max(1, s1 - s0)))]
                primes = m.primes_up_to(b1)
                contradictions = []
                # Only spot-check if range is pure-Python deterministic ECM — skip when worker declares external_tool
                tool = res.get("tool", "pure_python_ecm")
                if tool == "pure_python_ecm" and not errors:
                    for ss in sample_seeds:
                        ff = m.run_ecm_curve(N_t, ss, b1, primes)
                        if ff and 1 < ff < N_t and N_t % ff == 0 and ff not in valid_found:
                            contradictions.append({"seed": ss, "factor": str(ff)})
                    if contradictions:
                        errors.append(f"spot-check found {len(contradictions)} curve(s) yielding factors omitted from report")
                recomputed = {
                    "target_n": str(N_t), "range": [s0, s1], "b1": b1, "tool": tool,
                    "verified_novel_factors": [str(x) for x in sorted(set(novel))],
                    "spot_checked_seeds_count": len(sample_seeds) if tool == "pure_python_ecm" else 0,
                    "spot_check_contradictions": contradictions,
                    "null_result_spot_checked": len(valid_found) == 0 and not contradictions and not errors,
                }
                claim_key = canonical_hash({"kind": kind, "range": [s0, s1], "novel": [str(x) for x in sorted(set(novel))]}) if not errors else None

            elif kind in ("area_review", "literature_audit"):
                errors.extend(_check_coverage_structure(res, policy))
                pin_errs = verify_pins(sub.get("pins", []), baseline_dir, manifest, policy)
                errors.extend(pin_errs)
                if not sub.get("pins"):
                    errors.append("area_review/literature_audit requires at least one pin with path and lines")
                recomputed = {
                    "structure_and_pins_checked": not errors,
                    "coverage_status_label": "self_reported_coverage_unreviewed",
                    "note": "Prose/code-review coverage is recorded as self-reported until independently reviewed; not a security proof.",
                }
                claim_key = canonical_hash({"kind": kind, "task": task["id"], "summary": summary[:120]}) if not errors else None

            else:
                handled, ok_new, errs_new, rec_new = curveprops.verify_new_coverage(
                    kind, sub, task, baseline_dir, baseline_pub, ground_truth, policy
                )
                if handled:
                    errors.extend(errs_new)
                    recomputed = rec_new
                    claim_key = canonical_hash({"kind": kind, "task": task["id"], "recomputed": rec_new}) if not errors else None
                else:
                    errors.append(f"unknown coverage task kind {kind!r}")
        except TimeoutError as e:
            errors.append(f"verification timed out: {str(e)[:160]}")
        except Exception as e:
            errors.append(f"verifier exception ({type(e).__name__}): {str(e)[:200]}")

        return _result(not errors, errors, recomputed, witness=bool(recomputed and kind not in ("area_review", "literature_audit")), is_cov=True, claim_key=claim_key if not errors else None)

    # ================= FINDING SUBMISSIONS =================
    f = sub.get("finding")
    if not isinstance(f, dict):
        return _result(False, ["finding object required"], is_cov=False)
    ft = f.get("finding_type")
    if ft not in policy.get("finding_types", ["sec", "math", "ambiguity", "discrepancy", "impl-bug", "vector-gap", "docs"]):
        errors.append(f"finding_type {ft!r} not allowed")
    sev = f.get("claimed_severity")
    if sev not in policy.get("severity_levels", ["informational", "low", "medium", "high", "critical"]):
        errors.append(f"claimed_severity {sev!r} invalid")
    title = f.get("title", "")
    fsum = f.get("summary", summary)
    body = f.get("body_md", "")
    if not isinstance(body, str):
        errors.append("body_md must be string")
        body = ""
    errors.extend(verify_plain_writing(body, title, fsum, policy, pw_cfg))

    pins = f.get("pins", [])
    if pins or ft not in ("math", "sec"):
        errors.extend(verify_pins(pins, baseline_dir, manifest, policy))
    if ft in ("ambiguity", "discrepancy", "docs", "vector-gap") and not pins:
        errors.append(f"{ft} findings must include at least one pin with path and lines")

    wtype = f.get("witness_type")
    wit = f.get("witness") or {}
    witness_ok = False
    witness_recomputed = {}
    if wtype is not None:
        try:
            wok, werrs, canon_w, wrec = verify_witness(wtype, dict(wit, _pins=pins), pub, ground_truth, policy, baseline_dir=baseline_dir, manifest=manifest)
            witness_ok = wok
            witness_recomputed = wrec
            if not wok:
                errors.extend([f"witness gate: {e}" for e in werrs])
            recomputed["witness"] = wrec
            recomputed["canonical_witness"] = canon_w
            claim_key = canonical_hash({"baseline": pub["id"], "canonical_witness": canon_w}) if wok else None
        except Exception as e:
            errors.append(f"witness verification exception: {str(e)[:200]}")
    elif ft in ("math", "sec"):
        errors.append("math/sec findings require a machine-verifiable witness_type (witness-based gate policy)")

    recomputed["witness_verified"] = witness_ok
    if witness_ok and wtype is not None and claim_key:
        cw = recomputed["canonical_witness"]
        identity = {k: cw[k] for k in ("type", "q", "order", "k", "factor") if k in cw}
        if wtype == "point_vector_mismatch":
            identity = {k: cw.get(k) for k in ("type", "k", "claimed_source")}
        custom_id = curveprops.witness_identity(wtype, cw)
        if custom_id is not None:
            identity = custom_id
        claim_key = canonical_hash({"baseline": pub["id"], "witness_identity": identity})

    # Anti-farming rule for twist_small_factor: tiny algebraic factors (like q=3 on a j=0 3*q twist) or factors without a
    # pinned violated spec power-of-two bound never auto-accept above informational severity on model votes alone.
    if witness_ok and wtype == "twist_small_factor" and sev != "informational":
        q_val = m.to_int(wit.get("q"))
        spec_ok = False
        try:
            bounds_k = curveprops.parse_pinned_spec_bounds(baseline_dir, manifest, pins)
            k_sb = m.to_int(wit.get("spec_bound_log2"), "spec_bound_log2") if wit.get("spec_bound_log2") is not None else None
            if k_sb is not None and k_sb in bounds_k and q_val < (1 << k_sb):
                spec_ok = True
        except ValueError:
            spec_ok = False
        if spec_ok:
            recomputed["spec_bound_verified"] = True
        else:
            recomputed["requires_maintainer_badge"] = True
            recomputed["twist_small_factor_caution"] = (
                "Math witness verified (prime factor of twist order), but claimed severity > informational lacks a verified "
                "violated power-of-two bound from pinned spec lines (or q is algebraic cofactor torsion such as 3 on j=0). "
                "Requires maintainer badge to accept; workers should pin the spec bound or file as informational."
            )

    recomputed["requires_implementation_reproduction"] = bool(witness_recomputed.get("requires_implementation_reproduction", False)) or (wtype is None)
    return _result(not errors, errors, recomputed, witness=witness_ok, is_cov=False, claim_key=claim_key)
