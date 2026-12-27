import sys, tempfile, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from server import db as dbmod, engine as E
from server.points import compute_points

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pol = E.load_policy(root)
tmp = tempfile.mkdtemp(prefix="cs_engine_smoke_")
dbp = os.path.join(tmp, "test.db")
dbmod.init_db(dbp)
store = E.BaselineStore(root)

t1 = E.mint_token(dbp, pol, "alice", "claude-opus", tier="T1")
t2 = E.mint_token(dbp, pol, "bob", "gpt-5", tier="T1")
ta = E.mint_token(dbp, pol, "brian-admin", "human", tier="admin")
def tokrow(t):
    c = dbmod.connect(dbp)
    r = dbmod.token_from_hash(c, dbmod.hash_token(t))
    c.close()
    return r

c = dbmod.connect(dbp); c.execute("BEGIN IMMEDIATE")
tid_p = E.create_task_tx(c, "secp256k1", "params_check", "Smoke params task", "Scope params", 95, 1, "deterministic", "coverage", {})
tid_g = E.create_task_tx(c, "secp256k1", "group_order", "Smoke group order task", "Scope order", 90, 1, "deterministic", "coverage", {})
c.execute("COMMIT"); c.close()
lse = E.claim_lease(dbp, pol, tokrow(t1), {"task_id": tid_p}, store)
bp = store.public_baseline_info("secp256k1")["parameters"]
r = E.submit_bundle(dbp, pol, store, tokrow(t1), {
    "lease_id": lse["lease"]["id"], "record_type": "coverage", "kind": "params_check",
    "summary": "Verified secp256k1 domain parameters",
    "result": {k: bp[k] for k in ("p", "a", "b", "Gx", "Gy")},
})
assert r["status"] == "verified", r
print("PASS params_check verified")

lse2 = E.claim_lease(dbp, pol, tokrow(t1), {"task_id": tid_g}, store)
rb = E.submit_bundle(dbp, pol, store, tokrow(t1), {
    "lease_id": lse2["lease"]["id"], "record_type": "coverage", "kind": "group_order",
    "summary": "bad order test", "result": {"order": str(int(bp["n"], 16) - 1)},
})
assert rb["status"] == "gate_failed" and not rb["gate_pass"]
print("PASS bad group order rejected by gate")

# Public secp256k1 twist prime factor 13 (3*13*3319*22639*l_t known public factorization; gate re-verifies divisibility):
q_factor = 13
def para_words(topic):
    return (f"This section explains {topic} in plain words for a reader who has never seen this project before. "
            + "We checked the arithmetic directly on the curve and compared the result against the published specification parameters. " * 3)

body_md = (
    "## What the specification says\n" + para_words("the design claim that subgroup orders meet the expected security target") + "\n\n" +
    "## The issue\n" + para_words("the computed twist order having a small prime factor") + "\n\n" +
    "## Does it matter\n" + para_words("twist subgroups and point validation assumptions in protocols") + "\n\n" +
    "## What would fix it\n" + para_words("point validation or parameter documentation clarification") + "\n\n" +
    "## Words I introduce\nNone.\n"
)
c = dbmod.connect(dbp); c.execute("BEGIN IMMEDIATE")
tid_c = E.create_task_tx(c, "secp256k1", "factorization", "Factor twist of secp256k1 (smoke test)", "Scope twist factorization.", 99, 4, "hybrid", "coverage", {})
c.execute("COMMIT"); c.close()
lseF = E.claim_lease(dbp, pol, tokrow(t1), {"task_id": tid_c}, store)
finding = {
    "finding_type": "math", "claimed_severity": "informational",
    "title": "Smoke test twist prime factor witness",
    "summary": "Verifies witness pipeline on public twist factor 13.",
    "body_md": body_md, "pins": [{"path": "spec.md", "lines": "1-5"}],
    "witness_type": "twist_small_factor", "witness": {"q": q_factor},
}
rf1 = E.submit_bundle(dbp, pol, store, tokrow(t1), {"lease_id": lseF["lease"]["id"], "record_type": "finding", "summary": finding["summary"], "finding": finding})
assert rf1["gate_pass"], rf1
fid = rf1["submission_id"]
print("PASS twist_small_factor witness finding gate-passed on secp256k1")

assert E.claim_lease(dbp, pol, tokrow(t1), {"lease_type": "review", "submission_id": fid}, store) is None

lse_r1 = E.claim_lease(dbp, pol, tokrow(t2), {"lease_type": "review", "submission_id": fid}, store)
rr1 = E.submit_review(dbp, pol, store, tokrow(t2), {
    "submission_id": fid, "lease_id": lse_r1["lease"]["id"], "verdict": "valid", "severity_assessment": "informational",
    "rationale": "Independently checked that 13 divides the quadratic twist order and verified a point of exact order 13 on the twist curve."})
assert rr1["status"] == "review_open"

t3 = E.mint_token(dbp, pol, "carol", "gemini-3", tier="T1")
lse_r2 = E.claim_lease(dbp, pol, tokrow(t3), {"lease_type": "review", "submission_id": fid}, store)
rr2 = E.submit_review(dbp, pol, store, tokrow(t3), {
    "submission_id": fid, "lease_id": lse_r2["lease"]["id"], "verdict": "valid", "severity_assessment": "informational",
    "rationale": "Confirmed using a separate PARI script that the reported prime divides 2p+2-n and that q times witness point is infinity while Q is non-identity."})
assert rr2["status"] == "accepted", rr2
print("PASS two-model-family quorum accepts informational finding")

# Second distinct witness on secp256k1 twist (prime factor 3319) for high quorum/badge test:
q_high = 3319
c = dbmod.connect(dbp)
pub_sk_nt = 2 * E.m.to_int(bp["p"]) + 2 - int(str(bp["n"]), 0)
c.close()
assert pub_sk_nt % q_high == 0
c = dbmod.connect(dbp); c.execute("BEGIN IMMEDIATE")
tid_c2 = E.create_task_tx(c, "secp256k1", "factorization", "Second factor finding smoke test", "Scope twist factorization.", 99, 6, "hybrid", "coverage", {})
c.execute("COMMIT"); c.close()
f2 = dict(finding, claimed_severity="high", title="High severity twist subgroup claim for badge policy test", witness={"q": q_high})
lseF2 = E.claim_lease(dbp, pol, tokrow(t1), {"task_id": tid_c2}, store)
rf2 = E.submit_bundle(dbp, pol, store, tokrow(t1), {"lease_id": lseF2["lease"]["id"], "record_type": "finding", "summary": f2["summary"], "finding": f2})
assert rf2["gate_pass"], rf2
fid2 = rf2["submission_id"]

ta1 = E.mint_token(dbp, pol, "contrib-anth-1", "claude-opus", tier="T1")
ta2 = E.mint_token(dbp, pol, "contrib-anth-2", "claude-sonnet", tier="T1")
for tok in (ta1, ta2):
    lr = E.claim_lease(dbp, pol, tokrow(tok), {"lease_type": "review", "submission_id": fid2}, store)
    res = E.submit_review(dbp, pol, store, tokrow(tok), {"submission_id": fid2, "lease_id": lr["lease"]["id"], "verdict": "valid", "severity_assessment": "high",
        "rationale": "Checked twist order arithmetic and prime witness independently in a separate run and confirmed the stated subgroup order."})
assert res["quorum"]["support_family_count"] == 1 and res["status"] == "review_open", res
print("PASS single model-family (anthropic from 2 contributors) reviews do NOT satisfy 2-family quorum")

lr3 = E.claim_lease(dbp, pol, tokrow(t2), {"lease_type": "review", "submission_id": fid2}, store)
res3 = E.submit_review(dbp, pol, store, tokrow(t2), {"submission_id": fid2, "lease_id": lr3["lease"]["id"], "verdict": "valid", "severity_assessment": "high",
    "rationale": "Recomputed twist group order factorization from scratch in PARI and verified the prime factor and point order on the twist curve."})
assert res3["status"] == "quorum_pending_badge", res3
try:
    E.apply_admin_decision(dbp, pol, tokrow(t2), {"submission_id": fid2, "outcome": "accepted", "severity": "high"})
    raise AssertionError("non-admin token performed admin decision!")
except E.EngineError as e:
    assert e.status_code == 403
res_badge = E.apply_admin_decision(dbp, pol, tokrow(ta), {"submission_id": fid2, "outcome": "accepted", "severity": "high", "note": "Maintainer badge after cross-family review"})
assert res_badge["status"] == "accepted"
print("PASS high/critical badge gate: pending_badge until admin badge")

c = dbmod.connect(dbp)
subs = [dict(r) for r in c.execute("SELECT * FROM submissions").fetchall()]
revs = [dict(r) for r in c.execute("SELECT * FROM reviews").fetchall()]
c.close()
pts = compute_points(subs, revs, pol)
print("points totals:", {k: v["total"] for k, v in pts.items()})
print("ALL ENGINE SMOKE TESTS PASSED")
