"""Synthetic elliptic curve test fixtures — created ONLY inside temporary directories at test time.

These are ordinary test curves (over p = 2^61 - 1) computed independently for testing the gate, coordinator,
workers and report logic. They are NOT production baselines and are never stored as baseline folders in
the public repository. Tests write ground_truth.json only into a tempfile.mkdtemp() directory.
"""
import hashlib
import json
import os

from gate import mathlib as m

# Verified via PARI ellcard (prime order n) and factor(2p+2-n).
SYNTH_A = "0x1ffffffffffffffc"  # p - 3
SYNTH_P = str(2**61 - 1)

CANARY_LIKE_FIXTURE = {
    "b": "236",
    "n": "2305843007822136823",
    "twist_order": "2305843010605251081",
    "Gx": "1",
    "Gy": "1402904419545622824",
    # twist_prime_factors: 3^2 * 127 * 4793 * 420897238519 -> max prime factor < 2^35 is 4793:
    "worker_small_q": 4793,
    "other_small_q": 127,
}

PRIVATE_LIKE_FIXTURE = {
    "b": "263",
    "n": "2305843010486507887",
    "twist_order": "2305843007940880017",
    "Gx": "6",
    "Gy": "1483492082022804694",
    # twist_prime_factors: 3 * 93377 * 8231302526107:
    "worker_small_q": 93377,
}


def write_curve_pack(parent_dir, curve_id, fixture, public_announce=True, is_canary=False, extra_ground=None):
    """Materialize a complete baseline pack inside parent_dir/<curve_id> (test temp directory)."""
    bdir = os.path.join(parent_dir, curve_id)
    os.makedirs(os.path.join(bdir, "certs"), exist_ok=True)
    p = m.to_int(SYNTH_P)
    a = m.to_int(SYNTH_A)
    b = m.to_int(fixture["b"])
    n = m.to_int(fixture["n"])
    gx, gy = m.to_int(fixture["Gx"]), m.to_int(fixture["Gy"])
    pub = {
        "id": curve_id,
        "label": f"Synthetic test curve {curve_id}",
        "category": "synthetic-test",
        "p": hex(p), "a": hex(a), "b": hex(b), "n": hex(n), "h": 1,
        "Gx": hex(gx), "Gy": hex(gy),
        "public_announce": public_announce,
    }
    json.dump(pub, open(os.path.join(bdir, "public.json"), "w"), indent=2, sort_keys=True)
    spec_txt = (
        f"# Synthetic test curve {curve_id}\n\n"
        "This specification is generated for automated tests only.\n\n"
        f"Field prime p = {p}\nCurve order n = {n}\nTwist order 2p+2-n = {fixture['twist_order']}\n"
        f"Claimed twist subgroup bound for test: at least 2^24 order elements.\n"
    )
    open(os.path.join(bdir, "spec.md"), "w").write(spec_txt)
    open(os.path.join(bdir, "design_rationale.md"), "w").write("# Design rationale\nSynthetic test fixture for automated verification.\n")
    json.dump([], open(os.path.join(bdir, "task_seeds.json"), "w"))
    ground = {"n": fixture["n"], "h": 1, "is_canary": bool(is_canary)}
    if is_canary:
        ground["canary_planted"] = {"kind": "twist_small_factor", "q": fixture["worker_small_q"], "twist_order": fixture["twist_order"]}
    if extra_ground:
        ground.update(extra_ground)
    json.dump(ground, open(os.path.join(bdir, "ground_truth.json"), "w"), indent=2, sort_keys=True)

    files = {}
    for rel in ("public.json", "spec.md", "design_rationale.md", "task_seeds.json"):
        sha = hashlib.sha256(open(os.path.join(bdir, rel), "rb").read()).hexdigest()
        files[rel] = {"sha256": sha, "worker_visible": True}
    files["ground_truth.json"] = {"sha256": hashlib.sha256(open(os.path.join(bdir, "ground_truth.json"), "rb").read()).hexdigest(), "worker_visible": False}
    pub_map = {k: v["sha256"] for k, v in files.items() if v["worker_visible"]}
    bhash = hashlib.sha256(json.dumps(pub_map, sort_keys=True).encode()).hexdigest()
    manifest = {
        "baseline_id": curve_id, "baseline_hash": bhash, "public_announce": public_announce,
        "files": files,
    }
    json.dump(manifest, open(os.path.join(bdir, "manifest.json"), "w"), indent=2, sort_keys=True)
    return bdir
