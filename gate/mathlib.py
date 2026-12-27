"""Pure-Python number theory and elliptic-curve helpers + injection-safe PARI/GP wrapper.

Security rule: contributor-supplied data is NEVER evaluated as Python or GP code.
Only Python int objects (after strict type/value validation) are converted to GP literals
by our own serializer `to_gp_literal`. Strings from users are never passed to subprocesses
with shell=True, and never concatenated into GP code except after strict integer conversion.
"""
import math
import re
import subprocess
from decimal import Decimal, getcontext

getcontext().prec = 60

INT_STR_RE = re.compile(r"^-?(0[xX][0-9a-fA-F]+|[0-9]+)$")


def to_int(v, name="value", allow_zero=True):
    """Strictly parse an int, decimal string or 0x-hex string (optional leading -) into a Python int. Reject floats/bools/exprs."""
    if isinstance(v, bool):
        raise ValueError(f"{name}: bool is not an integer")
    if isinstance(v, int):
        out = v
    elif isinstance(v, str) and len(v) <= 2000:
        s = v.strip()
        if not INT_STR_RE.match(s):
            raise ValueError(f"{name}: not a clean integer literal (len={len(s)})")
        body = s[1:] if s.startswith("-") else s
        out = int(s, 16) if body.lower().startswith("0x") else int(s, 10)
    else:
        raise ValueError(f"{name}: unsupported type {type(v).__name__}")
    if not allow_zero and out == 0:
        raise ValueError(f"{name}: zero not allowed")
    return out


def to_gp_literal(obj, max_nodes=10000):
    """Serialize ONLY Python ints and lists of them to PARI/GP literal syntax."""
    budget = [max_nodes]

    def enc(o):
        budget[0] -= 1
        if budget[0] < 0:
            raise ValueError("structure exceeds max_nodes")
        if isinstance(o, bool):
            raise ValueError("bool not allowed in GP literal")
        if isinstance(o, int):
            if o < 0:
                return f"({int(o)})"
            return str(int(o))
        if isinstance(o, (list, tuple)):
            return "[" + ", ".join(enc(x) for x in o) + "]"
        raise ValueError(f"disallowed type in GP literal: {type(o).__name__}")

    return enc(obj)


def run_gp(code_from_trusted_template, timeout=30, stack_mb=128):
    """Run a GP script constructed ONLY from trusted templates and to_gp_literal outputs."""
    try:
        r = subprocess.run(
            ["gp", "-q", "-f", "-s", str(stack_mb * 1024 * 1024)],
            input=code_from_trusted_template + "\nquit;\n",
            text=True, capture_output=True, timeout=timeout,
        )
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        raise RuntimeError("PARI/GP 'gp' executable not found on this host")
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"gp exceeded timeout of {timeout}s")


def gp_has_primecert():
    rc, out, _ = run_gp("print(type(primecert))", timeout=15)
    return rc == 0 and out.strip() != ""


def pari_primecert(n, timeout=120):
    """Generate PARI ECPP primality certificate as pure Python ints/lists and verify it."""
    rc, out, _ = run_gp(f"print(primecert({to_gp_literal(int(n))}))", timeout=timeout)
    if rc != 0:
        raise RuntimeError("primecert failed")
    cert = parse_gp_numeric(out)
    if not pari_primecertisvalid(cert, timeout=60):
        raise RuntimeError("self-generated primecert failed primecertisvalid")
    return cert


def pari_isprime(n, timeout=60):
    """Rigorous PARI primality proof (`isprime`)."""
    n = int(n)
    if n < 2:
        return False
    rc, out, _ = run_gp(f"print(isprime({to_gp_literal(n)}))", timeout=timeout)
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    if rc != 0 or not lines or lines[-1] not in ("0", "1"):
        raise RuntimeError(f"unexpected isprime output: {out[:120]}")
    return lines[-1] == "1"


def pari_isprime_batch(nums, timeout=120):
    nums = [int(n) for n in nums]
    if not nums:
        return []
    code = "\n".join(f"print(isprime({to_gp_literal(n)}))" for n in nums)
    rc, out, _ = run_gp(code, timeout=timeout)
    vals = [l.strip() for l in out.splitlines() if l.strip() in ("0", "1")]
    if rc != 0 or len(vals) != len(nums):
        raise RuntimeError(f"batch isprime failed (rc={rc}, got {len(vals)}/{len(nums)} lines)")
    return [v == "1" for v in vals]


def pari_primecertisvalid(cert_obj, timeout=60):
    """Verify an ECPP primality certificate supplied as JSON lists/ints (never raw GP text)."""
    lit = to_gp_literal(cert_obj, max_nodes=20000)
    rc, out, _ = run_gp(f"print(primecertisvalid({lit}))", timeout=timeout)
    vals = [l.strip() for l in out.splitlines() if l.strip() in ("0", "1")]
    if rc != 0 or len(vals) != 1:
        raise ValueError("PARI rejected certificate structure or failed to verify it")
    return vals[0] == "1"


def parse_gp_numeric(text):
    """Strictly parse numeric GP output (integers, vectors, matrices with ';', negatives) into Python ints/lists."""
    s = text.strip()
    if s.startswith("Mat(") and s.endswith(")"):
        s = s[4:-1].strip()
    if not re.fullmatch(r"[0-9,;\[\]\-\s]+", s):
        raise ValueError("GP output contains non-numeric characters (refusing to parse)")
    tokens = re.findall(r"[\[\],;]|-?\d+", s)
    pos = [0]

    def parse_item():
        if tokens[pos[0]] == "[":
            return parse_list()
        tok = tokens[pos[0]]
        pos[0] += 1
        return int(tok)

    def parse_list():
        if tokens[pos[0]] != "[":
            raise ValueError("expected '['")
        pos[0] += 1
        if tokens[pos[0]] == "]":
            pos[0] += 1
            return []
        items = [parse_item()]
        while tokens[pos[0]] == ",":
            pos[0] += 1
            items.append(parse_item())
        if tokens[pos[0]] == ";":
            rows = [items]
            while tokens[pos[0]] == ";":
                pos[0] += 1
                row = [parse_item()]
                while tokens[pos[0]] == ",":
                    pos[0] += 1
                    row.append(parse_item())
                rows.append(row)
            if tokens[pos[0]] != "]":
                raise ValueError("expected ']' after matrix rows")
            pos[0] += 1
            return rows
        if tokens[pos[0]] != "]":
            raise ValueError("expected ']' or ','")
        pos[0] += 1
        return items

    if tokens and tokens[0] != "[":
        if len(tokens) != 1:
            raise ValueError("unexpected non-list GP numeric tokens")
        return int(tokens[0])
    result = parse_list()
    if pos[0] != len(tokens):
        raise ValueError("trailing tokens in GP numeric output")
    return result


# ---------------------------------------------------------------------------
# Primality (pure Python) and square roots
# ---------------------------------------------------------------------------

def is_probable_prime(n, bases=(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)):
    n = int(n)
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for q in small:
        if n % q == 0:
            return n == q
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        if a >= n:
            continue
        y = pow(a, d, n)
        if y in (1, n - 1):
            continue
        for _ in range(s - 1):
            y = (y * y) % n
            if y == n - 1:
                break
        else:
            return False
    return True


def tonelli_shanks(n, p):
    """Return a square root r of n mod prime p with r*r ≡ n (mod p), or None if non-residue."""
    n %= p
    if n == 0:
        return 0
    if p == 2:
        return n
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    c = pow(z, q, p)
    r = pow(n, (q + 1) // 2, p)
    t = pow(n, q, p)
    m = s
    while t != 1:
        i = 1
        t2 = (t * t) % p
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
            if i >= m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        r = (r * b) % p
        t = (t * b * b) % p
        c = (b * b) % p
        m = i
    return r


# ---------------------------------------------------------------------------
# Short Weierstrass elliptic curves over F_p
# ---------------------------------------------------------------------------

def a_from_signed(a, p):
    return a % p


def is_on_curve(P, a, b, p):
    if P is None:
        return True
    if not isinstance(P, (list, tuple)) or len(P) != 2:
        return False
    x, y = int(P[0]), int(P[1])
    if not (0 <= x < p and 0 <= y < p):
        return False
    return (y * y - (x * x * x + a * x + b)) % p == 0


def ec_add(P, Q, a, p):
    """Affine addition. Returns (point_or_None, factor_or_None) where factor_or_None is non-None
    ONLY if a non-invertible denominator mod p exposed a non-trivial gcd (used by ECM)."""
    if P is None:
        return Q, None
    if Q is None:
        return P, None
    x1, y1 = P
    x2, y2 = Q
    if x1 % p == x2 % p and (y1 + y2) % p == 0:
        return None, None
    try:
        if x1 == x2 and y1 == y2:
            den = (2 * y1) % p
            num = (3 * x1 * x1 + a) % p
        else:
            den = (x2 - x1) % p
            num = (y2 - y1) % p
        lam = (num * pow(den, -1, p)) % p
    except ValueError:
        g = math.gcd(den, p)
        return None, g
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3), None


def ec_mul(k, P, a, p):
    if k < 0:
        k = -k
        P = None if P is None else (P[0], (-P[1]) % p)
    R = None
    Q = P
    while k:
        if k & 1:
            R, fac = ec_add(R, Q, a, p)
            if fac is not None:
                return ("FACTOR", fac)
        Q, fac = ec_add(Q, Q, a, p)
        if fac is not None:
            return ("FACTOR", fac)
        k >>= 1
    return R


def ec_mul_projective(k, P, a, p):
    """Independent Jacobian-coordinate scalar multiplication (cross-checks affine ec_mul)."""
    if P is None:
        return None
    X1, Y1, Z1 = int(P[0]), int(P[1]), 1
    a %= p

    def jdouble(X, Y, Z):
        if Z % p == 0 or Y % p == 0:
            return (0, 1, 0)
        A = (X * X) % p
        B = (Y * Y) % p
        C = (B * B) % p
        D = (2 * ((X + B) * (X + B) - A - C)) % p
        E = (3 * A + a * pow(Z, 4, p)) % p
        X3 = (E * E - 2 * D) % p
        Y3 = (E * (D - X3) - 8 * C) % p
        Z3 = (2 * Y * Z) % p
        return (X3, Y3, Z3)

    def jadd_mixed(X1, Y1, Z1, x2, y2):
        if Z1 % p == 0:
            return (x2 % p, y2 % p, 1)
        Z1Z1 = (Z1 * Z1) % p
        U2 = (x2 * Z1Z1) % p
        S2 = (y2 * Z1 * Z1Z1) % p
        H = (U2 - X1) % p
        if H == 0:
            return jdouble(X1, Y1, Z1) if (S2 - Y1) % p == 0 else (0, 1, 0)
        R = (S2 - Y1) % p
        H2 = (H * H) % p
        H3 = (H * H2) % p
        V = (X1 * H2) % p
        X3 = (R * R - H3 - 2 * V) % p
        Y3 = (R * (V - X3) - Y1 * H3) % p
        Z3 = (Z1 * H) % p
        return (X3, Y3, Z3)

    def to_affine(X, Y, Z):
        if Z % p == 0:
            return None
        zi = pow(Z, -1, p)
        zi2 = (zi * zi) % p
        return ((X * zi2) % p, (Y * zi2 * zi) % p)

    k = int(k)
    if k == 0:
        return None
    if k < 0:
        R_aff = to_affine(*[0, 1, 0])
        negP = (X1 % p, (-Y1) % p)
        return ec_mul(-k, negP, a, p)
    R = (0, 1, 0)
    for bit in bin(k)[2:]:
        R = jdouble(*R)
        if bit == "1":
            R = jadd_mixed(R[0], R[1], R[2], X1, Y1)
    return to_affine(*R)


def j_invariant_mod(a, b, p):
    den = (4 * a * a * a + 27 * b * b) % p
    if den == 0:
        return None
    return (1728 * 4 * pow(a, 3, p) * pow(den, -1, p)) % p


def automorphism_count(a, b, p):
    """Size of F_p-automorphism group of short Weierstrass curve (for ECDLP rho speedup conventions)."""
    j = j_invariant_mod(a, b, p)
    if j is None:
        raise ValueError("singular curve")
    if j == 0 and p % 3 == 1:
        return 6
    if j == 1728 % p and p % 4 == 1:
        return 4
    return 2


def log2_rho(n, aut=2, formula="aut"):
    """Return log2 of expected additions for rho.
    formula='aut': sqrt(pi*n/(2*aut)) (automorphism-adjusted)
    formula='safecurves': sqrt(pi*n/4) (SafeCurves negation-only convention, independent of j=0 GLV automorphisms)
    """
    d = Decimal(n)
    pi_d = Decimal("3.14159265358979323846264338327950288419716939937510582097494459")
    den = Decimal(2 * aut if formula == "aut" else 4)
    val = (pi_d * d / den).sqrt()
    return float(val.ln() / Decimal(2).ln())


def cornacchia_j0_orders(p):
    """Six candidate group orders of y^2 = x^3 + b (b != 0) over F_p for prime p ≡ 1 (mod 3).
    Returned set has 6 elements (or fewer if duplicates)."""
    if p % 3 != 1:
        raise ValueError("j0_orders requires p ≡ 1 mod 3")
    r = tonelli_shanks((-3) % p, p)
    if r is None:
        raise ValueError("-3 is non-residue; p not 1 mod 3?")
    a_, b_ = p, r
    lim = math.isqrt(p)
    while b_ > lim:
        a_, b_ = b_, a_ % b_
    rem = p - b_ * b_
    if rem % 3 != 0:
        raise ValueError("Cornacchia remainder not divisible by 3")
    y = math.isqrt(rem // 3)
    if b_ * b_ + 3 * y * y != p:
        raise ValueError("Cornacchia identity failed")
    orders = set()
    for tr in (2 * b_, b_ + 3 * y, b_ - 3 * y):
        orders.add(p + 1 - tr)
        orders.add(p + 1 + tr)
    return sorted(orders)


# ---------------------------------------------------------------------------
# Montgomery x-only ECM with Suyama curves (pure Python, no inversions per step)
# Pure-Python short-Weierstrass Jacobian ECM (zero dependencies fallback for PARI-less workers).
# Workers with PARI/GP (or GMP-ECM / CADO-NFS) should prefer partial_factorization tasks, where any
# genuine factor they find is verified by divisibility and primality at the gate.

import random as _random

_PRIME_CACHE = {}


def primes_up_to(bound):
    bound = int(bound)
    if bound in _PRIME_CACHE:
        return _PRIME_CACHE[bound]
    sieve = bytearray([1]) * (bound + 1)
    sieve[0] = sieve[1] = 0
    for i in range(2, math.isqrt(bound) + 1):
        if sieve[i]:
            sieve[i * i:bound + 1:i] = bytearray(len(range(i * i, bound + 1, i)))
    res = [i for i, v in enumerate(sieve) if v]
    _PRIME_CACHE.clear()
    _PRIME_CACHE[bound] = res
    return res


def _jdouble_ecm(X, Y, Z, a, N):
    if Y == 0 or Z == 0:
        return (0, 1, 0)
    B = (Y * Y) % N
    C = (B * B) % N
    A = (X * X) % N
    Z2 = (Z * Z) % N
    E = (3 * A + a * (Z2 * Z2 % N)) % N
    D = (2 * ((X + B) * (X + B) - A - C)) % N
    X3 = (E * E - 2 * D) % N
    Y3 = (E * (D - X3) - 8 * C) % N
    Z3 = (2 * Y * Z) % N
    return (X3, Y3, Z3)


def _jadd_ecm(X1, Y1, Z1, X2, Y2, Z2, a, N):
    if Z1 == 0:
        return (X2, Y2, Z2)
    if Z2 == 0:
        return (X1, Y1, Z1)
    Z1Z1 = (Z1 * Z1) % N
    Z2Z2 = (Z2 * Z2) % N
    U1 = (X1 * Z2Z2) % N
    U2 = (X2 * Z1Z1) % N
    S1 = (Y1 * Z2 * Z2Z2) % N
    S2 = (Y2 * Z1 * Z1Z1) % N
    H = (U2 - U1) % N
    R = (S2 - S1) % N
    if H == 0:
        return _jdouble_ecm(X1, Y1, Z1, a, N) if R == 0 else (0, 1, 0)
    H2 = (H * H) % N
    V = (U1 * H2) % N
    X3 = (R * R - H * H2 - 2 * V) % N
    Y3 = (R * (V - X3) - S1 * (H2 * H % N)) % N
    Z3 = (Z1 * Z2 * H) % N
    return (X3, Y3, Z3)


def _mul_ecm(k, P, a, N):
    R = (0, 1, 0)
    for bit in bin(int(k))[2:]:
        R = _jdouble_ecm(R[0], R[1], R[2], a, N)
        if bit == "1":
            R = _jadd_ecm(R[0], R[1], R[2], P[0], P[1], P[2], a, N)
    return R


def run_ecm_curve(N, sigma, b1, primes=None):
    """Deterministic seeded Jacobian ECM curve over Z/NZ. Returns non-trivial factor or None."""
    N = int(N)
    b1 = int(b1)
    if primes is None:
        primes = primes_up_to(b1)
    rng = _random.Random(int(sigma))
    x0 = rng.randrange(1, N)
    y0 = rng.randrange(1, N)
    a = rng.randrange(1, N)
    Q = (x0, y0, 1)  # lies on y^2 = x^3 + a x + b (mod N) by construction for b = y0^2 - x0^3 - a*x0
    for i, q in enumerate(primes):
        if q > b1:
            break
        qq = q
        while qq * q <= b1:
            qq *= q
        Q = _mul_ecm(qq, Q, a, N)
        if i % 16 == 15:
            g = math.gcd(Q[2], N)
            if 1 < g < N:
                return g
            if g == N:
                return None
    g = math.gcd(Q[2], N)
    return g if 1 < g < N else None


def run_ecm_range(N, seed_start, seed_end, b1, max_curves=None):
    found = []
    count = 0
    primes = primes_up_to(int(b1))
    for s in range(int(seed_start), int(seed_end)):
        if max_curves is not None and count >= max_curves:
            break
        f = run_ecm_curve(N, s, int(b1), primes)
        count += 1
        if f and 1 < f < N and N % f == 0:
            found.append(f)
    return sorted(set(found)), count


# ---------------- BIP-bk-curves point encoding & BIP-bk-schnorr reference (pure Python) ----------------

def bip_tagged_hash(tag_ascii, data_bytes):
    """BIP340 tagged hash with ASCII tag string: SHA256(SHA256(tag)||SHA256(tag)||data)."""
    import hashlib
    th = hashlib.sha256(tag_ascii.encode("ascii")).digest()
    return hashlib.sha256(th + th + bytes(data_bytes)).digest()


def bip_hash_to_scalar(name, tag, x_bytes, L, n):
    """bip-bk-schnorr line 51: (H0||H1)[0:L] big-endian reduced mod 2^bitlen(n) then mod n."""
    n_int = int(n)
    h0 = bip_tagged_hash(f"{name}/{tag}/0", x_bytes)
    h1 = bip_tagged_hash(f"{name}/{tag}/1", x_bytes)
    buf = (h0 + h1)[:int(L)]
    return int.from_bytes(buf, "big") % (1 << n_int.bit_length()) % n_int


def bip_encode_point(pt, L):
    """BIP-bk-curves encode_point: big-endian L bytes of x + (y mod 2)*2^{8L-1}."""
    L = int(L)
    x, y = int(pt[0]), int(pt[1])
    return (x + (y & 1) * (1 << (8 * L - 1))).to_bytes(L, "big")


def bip_decode_point(b_bytes, L, a, b, p):
    """BIP-bk-curves decode_point lines 109-114. Returns (x, y) or None on failure."""
    L = int(L)
    p, a, b = int(p), int(a), int(b)
    if not isinstance(b_bytes, (bytes, bytearray)) or len(b_bytes) != L:
        return None
    v = int.from_bytes(bytes(b_bytes), "big")
    t = v >> (8 * L - 1)
    x = v % (1 << (8 * L - 1))
    if x >= p:
        return None
    c = (pow(x, 3, p) + b) % p
    y = pow(c, (p + 1) // 4, p)  # p ≡ 3 mod 4 square root candidate
    if (y * y - c) % p != 0:
        return None
    if (y & 1) != t:
        y = p - y
    return (x, y)


def _ec_point_sub(P, Q, p):
    """Affine P - Q for prime field p (returns None for infinity)."""
    if Q is None:
        return P
    nq = (int(Q[0]), (-int(Q[1])) % int(p))
    return ec_add(P, nq, 0, int(p))[0]


def bip_schnorr_verify(pk_b, msg_b, sig_b, p, a, b, n, G, L, name, check_decode_r=True):
    """Pure-Python reference of bip-bk-schnorr Verification (lines 94-101)."""
    p, a, b, n, L = int(p), int(a), int(b), int(n), int(L)
    pk_b, msg_b, sig_b = bytes(pk_b), bytes(msg_b), bytes(sig_b)
    if len(pk_b) != L or len(sig_b) != 2 * L:
        return False
    P = bip_decode_point(pk_b, L, a, b, p)
    if P is None:
        return False
    r_b = sig_b[:L]
    if check_decode_r:
        if bip_decode_point(r_b, L, a, b, p) is None:
            return False
    s = int.from_bytes(sig_b[L:2 * L], "big")
    if s >= n:
        return False
    e = bip_hash_to_scalar(name, "challenge", r_b + pk_b + msg_b, L, n)
    sG = ec_mul_projective(s, G, a, p)
    eP = ec_mul_projective(e, P, a, p)
    neg_eP = None if eP is None else (eP[0], (-eP[1]) % p)
    Rp = ec_add(sG, neg_eP, a, p)[0]
    if Rp is None:
        return False
    return bip_encode_point(Rp, L) == r_b


def bip_schnorr_sign(sk_b, msg_b, aux_b, p, a, b, n, G, L, name):
    """Pure-Python reference of bip-bk-schnorr Default signing (lines 71-79). Returns (pk_bytes, sig_bytes)."""
    p, a, b, n, L = int(p), int(a), int(b), int(n), int(L)
    sk_b, msg_b, aux_b = bytes(sk_b), bytes(msg_b), bytes(aux_b)
    d = int.from_bytes(sk_b, "big")
    if d == 0 or d >= n or len(sk_b) != L:
        return None, None
    P = ec_mul_projective(d, G, a, p)
    pk_b = bip_encode_point(P, L)
    aux_cat = bip_tagged_hash(f"{name}/aux/0", aux_b) + bip_tagged_hash(f"{name}/aux/1", aux_b)
    t = bytes(x ^ y for x, y in zip(sk_b, aux_cat[:L]))
    k = bip_hash_to_scalar(name, "nonce", t + pk_b + msg_b, L, n)
    if k == 0:
        return None, None
    R = ec_mul_projective(k, G, a, p)
    r_b = bip_encode_point(R, L)
    e = bip_hash_to_scalar(name, "challenge", r_b + pk_b + msg_b, L, n)
    sig_b = r_b + ((k + e * d) % n).to_bytes(L, "big")
    return pk_b, sig_b


def batch_j0_orders(pairs):
    """Exact #E(F_p) for a list of (p, b) j=0 (y^2=x^3+b) curves via native PARI ellcard in ONE gp process."""
    pairs = [(int(p), int(b)) for p, b in pairs]
    if not pairs:
        return []
    gp_script = "\n".join(f"print(ellcard(ellinit([0, {to_gp_literal(b)}], {to_gp_literal(p)})));" for p, b in pairs)
    rc, out, _ = run_gp(gp_script, timeout=120)
    vals = [l.strip() for l in out.splitlines() if l.strip().isdigit()]
    if rc != 0 or len(vals) != len(pairs):
        raise RuntimeError(f"batch ellcard failed ({len(vals)}/{len(pairs)} lines)")
    return [int(v) for v in vals]
