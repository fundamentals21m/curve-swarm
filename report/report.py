"""Static report & JSON feed generator for the curve review swarm.

Usage:
  python3 -m report.report --db state.db --root /path/to/curve-swarm --out-dir reports/site --mode public-live
  Modes:
    operator     : full private view including canary calibration stats and non-announced baselines
    public-live  : public view DURING review window (hides canary flag/stats and non-announced baselines)
    final        : end-of-window public report (publishes canary calibration results too)

Never prints claims like "is secure" or "proven secure" as verdicts (enforced by an automated check).
"""
import argparse
import datetime
import hashlib
import html
import json
import os
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import db as dbmod
from server import engine as E
from server.points import compute_points, SEV_ORDER
from gate import mathlib as m
import math as _math
from report.pngcard import make_og_card
from report import dashboard_ui as DUI

STATUS_LABELS = {
    "accepted": "Accepted (verified severity recorded)",
    "rescoped": "Accepted at narrower severity",
    "quorum_pending_badge": "Quorum reached — PENDING maintainer badge (not yet confirmed)",
    "quorum_refuted_pending_badge": "Refute quorum reached — PENDING maintainer badge",
    "review_open": "In review (gate-passed; quorum not met)",
    "gate_passed": "Gate passed (awaiting review)",
    "refuted": "Refuted (final decision)",
    "duplicate": "Duplicate / independent corroboration linked",
    "veto": "Vetoed by maintainer",
    "verified": "Machine-verified coverage",
    "recorded": "Self-reported coverage (structure/pins checked; NOT yet independently reviewed)",
    "gate_failed": "Rejected at machine gate",
}


def esc(s):
    return html.escape(str(s if s is not None else ""))


def sev_label_for(s):
    return s.get("decided_severity") or s.get("claimed_severity") or "informational"



def build_twist_exposure_rows(store, visible_bids, db_known_factors):
    """Compute known-factor reductions and open residual bit sizes per group-order/twist class.

    Purely describes integer factorization progress on group orders for invalid-curve context. Never a curve score.
    """
    db_map = {}
    for row in db_known_factors:
        try:
            tn = int(str(row["target_n"]))
            f = int(str(row["factor"]))
            db_map.setdefault(tn, set()).add(f)
        except Exception:
            continue
    out_rows = []
    for bid in visible_bids:
        try:
            b = store.get(bid)
            pub = b["pub"]
            p, a, b_c, n = m.to_int(pub["p"]), m.to_int(pub["a"]), m.to_int(pub["b"]), m.to_int(pub["n"])
            pre_set = set()
            kfp = os.path.join(b["dir"], "known_factors.json")
            if os.path.isfile(kfp):
                kfm = json.load(open(kfp, "r", encoding="utf-8"))
                for vals in kfm.values():
                    for v in vals:
                        try:
                            pre_set.add(int(v))
                        except Exception:
                            pass
            nt_q = 2 * p + 2 - n
            if a == 0 and p % 3 == 1:
                orders = sorted(set(m.cornacchia_j0_orders(p)))
            else:
                orders = sorted(set([n, nt_q]))
            small_primes = m.primes_up_to(100000)
            for N in orders:
                label = "main group order" if N == n else ("quadratic twist order" if N == nt_q else "other sextic twist order")
                rem = N
                removed = set()
                for q in small_primes:
                    while rem % q == 0:
                        rem //= q
                        removed.add(q)
                cand_f = set(pre_set) | set(db_map.get(N, set())) | set(db_map.get(rem, set()))
                for f in sorted(cand_f):
                    if f > 1 and rem % f == 0:
                        # Only divide proven primes (DB & preloaded are proven; double check small via is_probable_prime):
                        if f < 100000 or m.is_probable_prime(f):
                            while rem % f == 0:
                                rem //= f
                                removed.add(f)
                f_sorted = sorted(removed)
                sample_f = [str(x) for x in f_sorted[:5]]
                f_display = ", ".join(sample_f) + (f", +{len(f_sorted)-5} more" if len(f_sorted) > 5 else "") if sample_f else "none"
                out_rows.append({
                    "target_id": bid, "class_label": label, "order_bits": N.bit_length(),
                    "factors_removed_count": len(f_sorted), "sample_factors": f_display,
                    "residual_bits": (rem.bit_length() if rem > 1 else 0), "fully_factored": rem == 1,
                })
        except Exception:
            continue
    return out_rows


def build_snapshot(db_path, root, mode="public-live"):
    policy = E.load_policy(root)
    store = E.BaselineStore(root)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        subs = [dict(r) for r in conn.execute("SELECT * FROM submissions").fetchall()]
        reviews = [dict(r) for r in conn.execute("SELECT * FROM reviews").fetchall()]
        decisions = [dict(r) for r in conn.execute("SELECT * FROM decisions").fetchall()]
        tasks = [E._task_public(r) for r in conn.execute("SELECT * FROM tasks").fetchall()]
        leases = [dict(r) for r in conn.execute("SELECT * FROM leases").fetchall()]
        known_factors = [dict(r) for r in conn.execute("SELECT * FROM known_factors").fetchall()]
        intake_open = dbmod.get_meta(conn, "intake_open", "1") == "1"
    finally:
        conn.close()

    # Filter non-announced targets and (during a live window) canary targets consistently across every public surface:
    canary_ids = {bid for bid in store.list_ids() if store.get(bid)["ground"].get("is_canary")}
    hidden_bids = set()
    for bid in store.list_ids():
        if not store.get(bid)["manifest"].get("public_announce", True) and mode != "operator":
            hidden_bids.add(bid)
        elif mode == "public-live" and bid in canary_ids:
            hidden_bids.add(bid)
    hidden_target_ns = {str(t["payload"]["target_n"]) for t in tasks if t["target_id"] in hidden_bids and t.get("payload", {}).get("target_n")}

    pub_visible_subs = [s for s in subs if s["target_id"] not in hidden_bids and s["status"] != "gate_failed"]
    findings = [s for s in pub_visible_subs if s["record_type"] == "finding" and s["status"] != "duplicate"]
    duplicates = [s for s in pub_visible_subs if s["status"] == "duplicate"]
    coverage = [s for s in pub_visible_subs if s["record_type"] == "coverage"]
    known_factors = [kf for kf in known_factors if str(kf.get("target_n")) not in hidden_target_ns]

    # Enrich findings with payload/gate/reviews/decisions:
    dec_by_sub = defaultdict(list)
    for d in decisions:
        dec_by_sub[d["submission_id"]].append(d)
    rev_by_sub = defaultdict(list)
    for r in reviews:
        rev_by_sub[r["submission_id"]].append(r)

    enriched_findings = []
    for f in findings:
        payload = json.loads(f["payload_json"])
        gate = json.loads(f["gate_json"])
        f2 = dict(f)
        f2["payload"] = payload
        f2["gate"] = gate
        f2["reviews"] = rev_by_sub.get(f["id"], [])
        f2["decisions"] = dec_by_sub.get(f["id"], [])
        f2["severity_display"] = sev_label_for(f)
        f2["status_label"] = STATUS_LABELS.get(f["status"], f["status"])
        enriched_findings.append(f2)

    # Severity sort: critical first then high, medium, low, informational; status groups kept separate in report
    def sort_key(x):
        return (-(SEV_ORDER.index(x["severity_display"]) if x["severity_display"] in SEV_ORDER else 0), -x["created_at"])

    groups = {
        "accepted": sorted([f for f in enriched_findings if f["status"] in ("accepted", "rescoped")], key=sort_key),
        "pending_badge": sorted([f for f in enriched_findings if "pending_badge" in f["status"]], key=sort_key),
        "open_review": sorted([f for f in enriched_findings if f["status"] in ("review_open", "gate_passed")], key=sort_key),
        "other": sorted([f for f in enriched_findings if f["status"] in ("refuted", "veto")], key=sort_key),
    }

    # Coverage matrix per visible target:
    visible_bids = [b for b in store.list_ids() if b not in hidden_bids]
    if mode == "public-live":
        visible_bids = [b for b in visible_bids if b not in canary_ids]
    coverage_matrix = {}
    for bid in visible_bids:
        t_list = [t for t in tasks if t["target_id"] == bid]
        cov_list = [c for c in coverage if c["target_id"] == bid]
        kinds = {}
        for t in t_list:
            k = t["kind"]
            kinds.setdefault(k, {"open_tasks": 0, "slots_total": 0, "slots_completed": 0, "verified_cov": 0, "self_reported_cov": 0})
            if t["status"] == "open":
                kinds[k]["open_tasks"] += 1
            kinds[k]["slots_total"] += t["slots"]
            kinds[k]["slots_completed"] += t["completed_slots"]
        for c in cov_list:
            ck = c["kind"]
            if ck in kinds:
                if c["status"] == "verified":
                    kinds[ck]["verified_cov"] += 1
                elif c["status"] in ("recorded", "accepted"):
                    kinds[ck]["self_reported_cov"] += 1
        ver_cov = sum(1 for c in cov_list if c["status"] == "verified")
        rep_cov = sum(1 for c in cov_list if c["status"] in ("recorded", "accepted"))
        coverage_matrix[bid] = {
            "label": store.get(bid)["pub"].get("label", bid),
            "public_announce": store.get(bid)["manifest"].get("public_announce", True),
            "is_canary_hidden": bid in canary_ids,
            "by_kind": kinds,
            "machine_verified_coverage_records": ver_cov,
            "self_reported_coverage_records": rep_cov,
        }

    # Gate failure / rejection analysis (coordinator health & noise rate):
    gate_failed = [s for s in subs if s["status"] == "gate_failed" and s["target_id"] not in hidden_bids]
    err_counter = Counter()
    for s in gate_failed:
        g = json.loads(s["gate_json"])
        for e in g.get("errors", [])[:1]:
            err_counter[e[:100]] += 1

    # Guardrail & lease stats:
    lease_reasons = Counter(l["reason"] for l in leases if l["status"] != "active")
    guardrail_total = sum(1 for l in leases if l.get("reason") == "guardrail")

    # Model family distribution of reviews:
    fam_review_counts = Counter(r["family_group"] for r in reviews)

    # Points leaderboard:
    points = compute_points(subs, reviews, policy)

    # Canary stats (only populated for operator/final reports):
    canary_stats = []
    if mode in ("operator", "final"):
        for cid in sorted(canary_ids):
            g = store.get(cid)["ground"]
            planted = g.get("canary_planted", {})
            first_time = min([t["created_at"] for t in tasks if t["target_id"] == cid] + [time.time()])
            f_on_c = [f for f in enriched_findings if f["target_id"] == cid and f["gate"].get("witness_verified")]
            # Findings matching planted small factor q specifically:
            q_pl = str(planted.get("q", ""))
            detections = []
            for f in f_on_c:
                w = (f["gate"].get("recomputed") or {}).get("canonical_witness", {})
                if w.get("q") == q_pl:
                    detections.append(f)
            t_first = min([x["created_at"] for x in detections], default=None)
            null_cov_before = [c for c in coverage if c["target_id"] == cid and c["status"] in ("verified", "recorded", "accepted") and (t_first is None or c["created_at"] < t_first)]
            canary_stats.append({
                "target_id": cid, "planted_q": planted.get("q"), "detected_by_gate_witness": len(detections) > 0,
                "independent_finding_records": len(detections),
                "independent_contributors_detecting": len(set(x["contributor_id"] for x in detections)),
                "model_families_detecting": sorted(set(x["family_group"] for x in detections)),
                "seconds_to_first_detection": round(t_first - first_time, 1) if t_first else None,
                "coverage_notes_recorded_before_detection": len(null_cov_before),
            })

    known_factor_counts = Counter(kf["target_n"] for kf in known_factors)
    twist_exposure = build_twist_exposure_rows(store, visible_bids, known_factors)

    return {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "intake_open": intake_open,
        "policy_version": policy["version"],
        "summary": {
            "accepted_findings": len(groups["accepted"]),
            "accepted_by_severity": {sv: sum(1 for f in groups["accepted"] if f["severity_display"] == sv) for sv in SEV_ORDER},
            "pending_badge": len(groups["pending_badge"]),
            "open_review": len(groups["open_review"]),
            "refuted_or_veto": len(groups["other"]),
            "duplicate_corroborations": len(duplicates),
            "machine_verified_coverage": sum(1 for c in coverage if c["status"] == "verified"),
            "self_reported_coverage": sum(1 for c in coverage if c["status"] in ("recorded", "accepted")),
            "gate_failed_submissions": len(gate_failed),
            "gate_pass_rate_percent": round(100.0 * (len(subs) - len(gate_failed)) / max(1, len(subs)), 2),
            "active_leases": sum(1 for l in leases if l["status"] == "active"),
            "lease_release_reasons": dict(lease_reasons),
            "guardrail_releases": guardrail_total,
            "review_family_distribution": dict(fam_review_counts),
        },
        "groups": groups,
        "duplicates": duplicates,
        "coverage": coverage,
        "coverage_matrix": coverage_matrix,
        "gate_error_top": err_counter.most_common(12),
        "points": points,
        "canary_stats": canary_stats,
        "known_factor_counts": {k: v for k, v in known_factor_counts.items()},
        "twist_exposure": twist_exposure,
        "recent_factors": [{"target_n": r["target_n"], "factor": r["factor"]} for r in sorted(known_factors, key=lambda r: -(r.get("created_at") or 0))[:200]],
        "tasks_count": len(tasks),
    }


CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;background:#0b1220;color:#e2e8f0;margin:0;padding:0;line-height:1.55}
a{color:#38bdf8;text-decoration:none} a:hover{text-decoration:underline}
header{background:#0f172a;border-bottom:2px solid #38bdf8;padding:20px 28px}
header h1{margin:0 0 6px;font-size:24px;color:#f8fafc}
.banner{margin:16px 28px;padding:12px 16px;background:#1e293b;border-left:4px solid #f59e0b;color:#fde68a;font-weight:600}
nav{padding:8px 28px;background:#0f172a;border-bottom:1px solid #1e293b} nav a{margin-right:20px;font-weight:600}
main{padding:10px 28px 40px;max-width:1300px}
h2{margin-top:30px;color:#f8fafc;border-bottom:1px solid #1e293b;padding-bottom:6px;font-size:20px}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.card{background:#111c33;border:1px solid #1e293b;border-radius:8px;padding:12px 16px;min-width:150px}
.card .num{font-size:24px;font-weight:700;color:#f8fafc} .card .lbl{font-size:12px;color:#94a3b8}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}
th,td{border:1px solid #1e293b;padding:8px 10px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#111c33;color:#cbd5e1}
.crit{color:#f87171;font-weight:700} .high{color:#fb923c;font-weight:700} .med{color:#facc15;font-weight:600}
.ok{color:#34d399;font-weight:600} .warn{color:#fbbf24;font-weight:600} .muted{color:#94a3b8}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;background:#1e293b;font-size:12px}
pre{background:#070d19;padding:12px;border-radius:6px;overflow-x:auto;color:#cbd5e1;font-size:12px}
code{background:#111c33;padding:1px 4px;border-radius:3px;font-size:13px}
.small{font-size:13px;color:#94a3b8}
.barwrap{background:#1e293b;border-radius:4px;height:10px;width:130px;display:inline-block;vertical-align:middle;margin-right:8px}
.barfill{background:#34d399;height:10px;border-radius:4px;display:block}
"""


def page_html(title, body_inner, base_url="", og_rel="og-image.png", kicker="CURVE REVIEW SWARM", subtitle="Coverage is not assurance", rel_prefix="", live=False, refresh_sec=None):
    return DUI.page_html(title, body_inner, base_url=base_url, og_rel=og_rel, kicker=kicker, subtitle=subtitle, rel_prefix=rel_prefix, live=live, refresh_sec=refresh_sec)


def render_findings_table(findings, prefix="", live=False):
    if not findings:
        return '<p class="muted">None recorded in this category.</p>'
    rows = ['<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Title</th><th>Target</th><th>Support / families</th><th>Witness verified</th></tr></thead><tbody>']
    for f in findings:
        qs = f["gate"].get("quorum_snapshot", {})
        sc = qs.get("support_count", len(f["reviews"]))
        mf = qs.get("support_family_count", len(set(r["family_group"] for r in f["reviews"])))
        sv = f["severity_display"]
        cls = {"critical": "crit", "high": "high", "medium": "med"}.get(sv, "")
        title = (f.get("payload", {}).get("finding") or {}).get("title", f.get("summary", ""))
        link = f'/findings/{f["id"]}' if live else f'{prefix}findings/{f["id"]}/index.html'
        wv = "yes" if f["gate"].get("witness_verified") else "no (pins/prose)"
        rows.append(f"<tr><td><a href=\"{esc(link)}\">{esc(f['id'])}</a></td><td class=\"{cls}\">{esc(sv)}</td><td>{esc(f['status_label'])}</td><td>{esc(title)}</td><td><code>{esc(f['target_id'])}</code></td><td>{sc} reviews / {mf} families</td><td>{esc(wv)}</td></tr>")
    rows.append("</tbody></table>")
    return "\n".join(rows)


def render_body_md_html(body_md):
    """Escape untrusted contributor Markdown FIRST (prevents stored XSS), then render a tiny safe subset.

    Supports `## heading` -> <h3>, blank-line separated paragraphs -> <p>, inline `code` -> <code>, newlines -> <br>.
    Never emits raw contributor HTML.
    """
    out = []
    for block in str(body_md or "").split("\n\n"):
        b = block.strip()
        if not b:
            continue
        esc_b = esc(b)
        lines = esc_b.split("\n")
        rendered_lines = []
        for ln in lines:
            if ln.startswith("## "):
                rendered_lines.append("<h3>" + ln[3:] + "</h3>")
            elif ln.startswith("### "):
                rendered_lines.append("<h4>" + ln[4:] + "</h4>")
            else:
                rendered_lines.append(ln)
        html_block = "<br>".join(rendered_lines)
        # Convert `code` spans safely (only backtick-delimited fragments already HTML-escaped):
        parts = html_block.split("`")
        if len(parts) % 2 == 1:
            html_block = "".join((f"<code>{p}</code>" if i % 2 == 1 else p) for i, p in enumerate(parts))
        if not html_block.startswith("<h3>") and not html_block.startswith("<h4>"):
            html_block = f"<p>{html_block}</p>"
        else:
            html_block = "<div>" + html_block.replace("</h3><br>", "</h3>").replace("</h4><br>", "</h4>") + "</div>"
        out.append(html_block)
    return "\n".join(out)


LANE_INFO = {
    "glv_check": ("GLV endomorphism & lattice basis", "Checks beta/lambda cube roots, (beta*x,y)=lambda*P, basis determinant and decomposition bounds."),
    "generator_rule": ("Generator point derivation rule", "Verifies smallest positive liftable x with even y (or fixed SEC 2 G)."),
    "point_encoding_vectors": ("Point encoding / decoding vectors", "Tests BIP decode_point parity bit, canonical x < p, non-residue and length checks."),
    "schnorr_vectors": ("Schnorr test vectors (independent pure Python)", "Recomputes published bip-bk-schnorr CSV verification results and signatures without running reference scripts."),
    "verify_upstream_certs": ("Upstream ECPP primality certificates", "Re-verifies upstream PARI ECPP certificates and checks they prove the pinned targets."),
    "spec_claim_check": ("Published numeric & competitor spec claims", "Recomputes typed BIP rho/twist-rho/fold/parameter/competitor claims against curve integers."),
    "embedding_degree": ("Embedding degree (exact or bounded)", "Verifies exact multiplicative order ord_n(p) from proven n-1 factors or bounded lower bounds."),
    "selection_rule_range": ("Selection rule provenance shards", "Exhaustively re-scanned c-intervals proving no earlier (c,b) hit than the published selection_c."),
    "params_check": ("Parameter & curve consistency", "Verifies p prime, G on curve, non-zero discriminant, coefficients match pinned parameters."),
    "group_order": ("Group order and cofactor", "Verifies group order primality, N*G = O and Hasse uniqueness."),
    "rho": ("Rho cost estimates", "Recomputes generic rho bit cost under stated formula (group or prime subgroup l_max)."),
    "factorization": ("Full group/twist factorization", "Verifies complete prime factorization of target group order."),
    "partial_factorization": ("Partial / novel factor search", "Records only novel proven prime factors (excluding preloaded and server-known factors)."),
    "primality_cert": ("ECPP primality certificates", "Generates and verifies ECPP certificates via PARI primecertisvalid."),
    "point_vectors": ("Scalar multiplication vectors", "Cross-checks k*G coordinates including boundary scalars against independent Jacobian math."),
    "ecm_range": ("Seeded ECM range sweeps", "Runs seeded pure-Python ECM curves with secret server spot-checks for omitted factors."),
    "area_review": ("Prose cross-document area review (self-reported)", "Agent prose review with pins — self-reported until independently reviewed."),
    "literature_audit": ("Literature / prior-art audit (self-reported)", "Prose literature check with pins — self-reported until independently reviewed."),
}

BANNED_ASSURANCE_PHRASES = ("is secure", "proven secure", "guaranteed secure", "curve is safe")


def assert_no_banned_phrases(text):
    low = text.lower()
    for banned in BANNED_ASSURANCE_PHRASES:
        if banned in low:
            raise AssertionError(f"report content contains banned assurance phrase {banned!r}")


def build_lane_progress_html(snap):
    main_rows = []
    prose_rows = []
    # Sort targets with bk primaries first by label/id deterministically:
    for bid in sorted(snap["coverage_matrix"].keys()):
        m = snap["coverage_matrix"][bid]
        for kind in sorted(m["by_kind"].keys()):
            kv = m["by_kind"][kind]
            stot = kv["slots_total"]
            scmp = kv["slots_completed"]
            open_t = kv["open_tasks"]
            vc = kv.get("verified_cov", 0)
            rc = kv.get("self_reported_cov", 0)
            if stot == 0 and open_t == 0 and vc == 0 and rc == 0:
                continue
            lbl, desc = LANE_INFO.get(kind, (kind, "Curve review task lane."))
            pct = min(100, int(round(100.0 * scmp / stot))) if stot > 0 else 100
            bar = f'<span class="barwrap"><span class="barfill" style="width:{pct}%"></span></span>{pct}%'
            row = (f"<tr><td><code>{esc(bid)}</code></td><td><b>{esc(lbl)}</b><br><span class='small'>{esc(desc)}</span><br><code>{esc(kind)}</code></td>"
                   f"<td>{scmp} / {stot} slots</td><td>{bar}</td><td>{open_t}</td><td class='ok'>{vc}</td><td class='muted'>{rc}</td></tr>")
            if kind in ("area_review", "literature_audit"):
                prose_rows.append(row)
            else:
                main_rows.append(row)
    main_tbl = ("<table><thead><tr><th>Target</th><th>Property lane</th><th>Slots completed</th><th>Progress</th><th>Open tasks</th>"
                "<th>Machine-verified records</th><th>Self-reported records</th></tr></thead><tbody>"
                + ("".join(main_rows) if main_rows else "<tr><td colspan='7' class='muted'>No property tasks seeded yet on this coordinator.</td></tr>")
                + "</tbody></table>")
    prose_tbl = ("<table><thead><tr><th>Target</th><th>Prose lane (self-reported until reviewed)</th><th>Slots completed</th><th>Progress</th><th>Open tasks</th>"
                 "<th>Machine-verified records</th><th>Self-reported records</th></tr></thead><tbody>"
                 + ("".join(prose_rows) if prose_rows else "<tr><td colspan='7' class='muted'>No prose coverage tasks seeded or recorded yet.</td></tr>")
                 + "</tbody></table>")
    return f"""
<h2 id="property-lanes">Property lanes progress (primary coverage view — coverage is not assurance)</h2>
<p class="small">Machine-gated property lanes below: a task slot counts completed only when its deterministic result passes the server machine gate. Selection rule shards count chunks whose full c-interval the gate re-scanned and matched.</p>
{main_tbl}
<h3>Self-reported prose and literature tasks (labelled separately — not machine-verified)</h3>
{prose_tbl}
"""


def build_overview_body(snap, live=False):
    return DUI.build_overview_body(snap, live=live)


def build_coverage_body(snap, live=False):
    return DUI.build_coverage_body(snap, live=live)


def build_leaderboard_body(snap, live=False):
    return DUI.build_leaderboard_body(snap, live=live)


def finding_markdown_text(f):
    fid = f["id"]
    fobj = f["payload"].get("finding", {})
    title = fobj.get("title", f["summary"])
    md_lines = [
        f"# {title}", "",
        f"- Record ID: `{fid}`",
        f"- Status: `{f['status']}` ({f['status_label']})",
        f"- Claimed severity: `{f.get('claimed_severity')}` · Verified/decided severity: `{f.get('decided_severity')}`",
        f"- Baseline target: `{f['target_id']}` · Contributor: `{f['contributor_id']}` (model `{f['model_family']}`, group `{f['family_group']}`)",
        f"- Gate witness verified: `{f['gate'].get('witness_verified')}`",
        f"- Created: `{datetime.datetime.utcfromtimestamp(f['created_at']).strftime('%Y-%m-%dT%H:%M:%SZ') if f.get('created_at') else 'n/a'}`",
        "",
        fobj.get("body_md", ""),
        "",
        "## Machine gate output (recomputed values)", "",
        "```json", json.dumps(f["gate"].get("recomputed", {}), indent=2), "```", "",
        "## Reviews and quorum", "",
        f"```json\n{json.dumps(f['gate'].get('quorum_snapshot', {}), indent=2)}\n```", "",
        "| Reviewer | Model family | Verdict | Severity assessment | Rationale |",
        "|---|---|---|---|---|",
    ]
    for r in f["reviews"]:
        rat = r["rationale"].replace("|", "\|").replace("\n", " ")
        md_lines.append(f"| {r['reviewer_contributor_id']} | {r['family_group']} | {r['verdict']} | {r.get('severity_assessment') or ''} | {rat} |")
    md_lines.extend(["", "## Maintainer decisions", ""])
    for d in f["decisions"]:
        md_lines.append(f"- `{d['outcome']}` severity `{d.get('severity') or ''}` by `{d['admin_id']}`: {d.get('note', '')}")
    return "\n".join(md_lines) + "\n"


def build_finding_body(f, live=False):
    return DUI.build_finding_body(f, live=live)


def find_in_groups(snap, fid):
    for group in snap["groups"].values():
        for f in group:
            if f["id"] == fid:
                return f
    return None


def dashboard_json(snap):
    """Public JSON payload of the live dashboard (built from a filtered snapshot — never hidden targets)."""
    lanes = []
    for bid in sorted(snap["coverage_matrix"].keys()):
        m = snap["coverage_matrix"][bid]
        for kind in sorted(m["by_kind"].keys()):
            kv = m["by_kind"][kind]
            if kind in ("area_review", "literature_audit"):
                continue
            lanes.append({
                "target_id": bid, "kind": kind,
                "label": LANE_INFO.get(kind, (kind, ""))[0],
                "open_tasks": kv["open_tasks"], "slots_total": kv["slots_total"], "slots_completed": kv["slots_completed"],
                "verified_cov": kv.get("verified_cov", 0), "self_reported_cov": kv.get("self_reported_cov", 0),
            })
    findings_brief = []
    for gname, fl in snap["groups"].items():
        for f in fl:
            fobj = f.get("payload", {}).get("finding") or {}
            qs = f["gate"].get("quorum_snapshot", {})
            findings_brief.append({
                "id": f["id"], "group": gname, "status": f["status"], "severity": f["severity_display"],
                "title": fobj.get("title", f["summary"]), "target_id": f["target_id"],
                "witness_verified": f["gate"].get("witness_verified", False),
                "support_count": qs.get("support_count", len(f["reviews"])),
                "support_family_count": qs.get("support_family_count", len(set(r["family_group"] for r in f["reviews"]))),
                "url": f"/findings/{f['id']}",
            })
    return {
        "generated_utc": snap["generated_utc"], "mode": snap["mode"], "intake_open": snap["intake_open"],
        "summary": snap["summary"], "lanes": lanes, "findings": findings_brief,
        "coverage_matrix": snap["coverage_matrix"], "twist_exposure": snap.get("twist_exposure", []),
        "gate_error_top": snap["gate_error_top"],
    }


def write_findings_pages(out_dir, snapshot, base_url):
    for group in snapshot["groups"].values():
        for f in group:
            fid = f["id"]
            fdir = os.path.join(out_dir, "findings", fid)
            os.makedirs(fdir, exist_ok=True)
            fobj = f["payload"].get("finding", {})
            title = fobj.get("title", f["summary"])
            make_og_card(os.path.join(fdir, "og-image.png"), f"FINDING {fid} - {f['severity_display'].upper()}",
                         title[:70], f"Status: {f['status_label']}")
            open(os.path.join(out_dir, "findings", f"{fid}.md"), "w", encoding="utf-8").write(finding_markdown_text(f))
            inner = build_finding_body(f, live=False)
            open(os.path.join(fdir, "index.html"), "w", encoding="utf-8").write(
                page_html(f"{fid} — {title}", inner, base_url, og_rel=f"findings/{fid}/og-image.png", subtitle=title[:150], rel_prefix="../../")
            )


def generate_reports(db_path, root, out_dir, mode="public-live", base_url="", write_digest=True):
    os.makedirs(out_dir, exist_ok=True)
    snap = build_snapshot(db_path, root, mode=mode)
    s = snap["summary"]

    # Global OG card:
    make_og_card(os.path.join(out_dir, "og-image.png"), "CURVE REVIEW SWARM REPORT",
                 f"{s['accepted_findings']} accepted findings · {s['open_review']} in review",
                 f"Machine-verified coverage: {s['machine_verified_coverage']} · Mode: {mode}")

    # Coverage & leaderboard OG cards:
    make_og_card(os.path.join(out_dir, "coverage_og.png"), "COVERAGE AND NULL RESULTS", f"{s['machine_verified_coverage']} machine-verified records", "Checked items and open avenues, not security guarantees", accent=(52, 211, 153))
    make_og_card(os.path.join(out_dir, "points_og.png"), "PARTICIPATION INCENTIVE POINTS", "Deterministic ledger scoring", "Points measure incentives, never truth", accent=(251, 191, 36))

    open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8").write(
        page_html("Curve Review Swarm — Public Review Report", build_overview_body(snap, live=False), base_url)
    )
    open(os.path.join(out_dir, "dashboard.js"), "w", encoding="utf-8").write(DUI.JS)
    open(os.path.join(out_dir, "coverage.html"), "w", encoding="utf-8").write(
        page_html("Coverage and Null Results", build_coverage_body(snap, live=False), base_url, og_rel="coverage_og.png")
    )
    open(os.path.join(out_dir, "leaderboard.html"), "w", encoding="utf-8").write(
        page_html("Participation Points Leaderboard", build_leaderboard_body(snap, live=False), base_url, og_rel="points_og.png")
    )

    # Canary page (operator/final only):
    if mode in ("operator", "final") and snap["canary_stats"]:
        crows = []
        for cs in snap["canary_stats"]:
            crows.append(f"<tr><td><code>{esc(cs['target_id'])}</code></td><td>{cs['planted_q']}</td><td>{'YES' if cs['detected_by_gate_witness'] else 'NO — not yet caught'}</td><td>{cs['independent_contributors_detecting']}</td><td>{esc(', '.join(cs['model_families_detecting']))}</td><td>{cs['seconds_to_first_detection']}</td><td>{cs['coverage_notes_recorded_before_detection']}</td></tr>")
        cbody = f"""
<p><a href="index.html">← Back to overview</a></p>
<h2>Calibration canary sensitivity (operator / post-window view)</h2>
<p class="small">Measures whether crowd workers caught planted twist weaknesses, how fast, and how many coverage notes reported checking that target before the flaw was found. Never publish this panel during a live window before freezing intake.</p>
<table><thead><tr><th>Target</th><th>Planted factor q</th><th>Detected with valid witness?</th><th>Contributors detecting</th><th>Model families</th><th>Seconds to first detection</th><th>Prior coverage notes (noise/reassurance indicator)</th></tr></thead><tbody>{''.join(crows)}</tbody></table>
"""
        open(os.path.join(out_dir, "canary.html"), "w").write(page_html("Canary Calibration Health", cbody, base_url))

    # Write finding pages (last so parent dirs exist):
    write_findings_pages(out_dir, snap, base_url)

    # JSON feeds:
    pub_snap = dict(snap)
    open(os.path.join(out_dir, "status.json"), "w").write(json.dumps({"summary": snap["summary"], "generated_utc": snap["generated_utc"], "mode": mode, "policy_version": snap["policy_version"], "intake_open": snap["intake_open"]}, indent=2))
    open(os.path.join(out_dir, "coverage.json"), "w").write(json.dumps({"coverage_matrix": snap["coverage_matrix"], "known_factor_counts": snap["known_factor_counts"], "twist_exposure": snap.get("twist_exposure", [])}, indent=2))
    open(os.path.join(out_dir, "leaderboard.json"), "w").write(json.dumps(snap["points"], indent=2))
    open(os.path.join(out_dir, "findings.json"), "w").write(json.dumps({gname: [f["id"] for f in fl] for gname, fl in snap["groups"].items()}, indent=2))

    # llms.txt (modeled on shrincs.review agent-readable map):
    llms = f"""# Curve Review Swarm Report

Base URLs (relative to this directory):
- index.html : Executive summary and findings sorted by lifecycle status and severity
- coverage.html : Coverage records, distinguishing machine-verified from self-reported coverage
- leaderboard.html : Participation points (incentive metric, never a truth score)
- status.json : Machine-readable summary counts, gate pass rate, active leases, model-family distribution
- findings/<ID>.md and findings/<ID>/index.html : Individual findings with plain-language sections, gate output, reviews and decisions
"""
    if mode in ("operator", "final") and snap["canary_stats"]:
        llms += "- canary.html : Calibration canary sensitivity results (post-window / operator view)\n"
    llms += """
Rules for agents reading this report:
- Do not treat coverage numbers or absence of accepted findings as evidence of security.
- `pending_badge` items are NOT confirmed. `review_open` items are unconfirmed. `recorded` coverage is self-reported.
- Verify findings against their recorded baseline hashes and machine witnesses rather than trusting summaries.
"""
    open(os.path.join(out_dir, "llms.txt"), "w").write(llms)

    # Automated never-claim-secure check across all generated HTML/MD:
    for root_d, _, files in os.walk(out_dir):
        for fn in files:
            if fn.endswith((".html", ".md", ".txt")):
                content = open(os.path.join(root_d, fn), encoding="utf-8").read().lower()
                assert_no_banned_phrases(content)

    digest_path = None
    if write_digest:
        digest_path = os.path.join(out_dir, f"digest-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')}.md")
        write_daily_digest(db_path, digest_path, snap)
    return {"out_dir": out_dir, "mode": mode, "summary": snap["summary"], "digest": digest_path}


def write_daily_digest(db_path, digest_path, snap):
    """Writes a concise Markdown daily digest with delta vs previous snapshot if available."""
    state_file = os.path.join(os.path.dirname(digest_path), ".last_snapshot.json")
    prev = json.load(open(state_file)) if os.path.isfile(state_file) else None
    s = snap["summary"]
    acc_s = prev["summary"] if prev else {}

    def delta(k):
        return s.get(k, 0) - (acc_s.get(k, 0) if acc_s else 0)

    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    lines = [
        f"# Curve Review Swarm — Daily Digest ({today})",
        "",
        f"Mode: `{snap['mode']}` · Intake open: `{snap['intake_open']}` · Generated: {snap['generated_utc']}",
        "",
        "## Headline counts (change since previous snapshot)",
        "",
        "| Metric | Current | Change |",
        "|---|---:|---:|",
        f"| Accepted findings | {s['accepted_findings']} | {delta('accepted_findings'):+d} |",
        f"| Pending maintainer badge (NOT confirmed) | {s['pending_badge']} | {delta('pending_badge'):+d} |",
        f"| In review (unconfirmed) | {s['open_review']} | {delta('open_review'):+d} |",
        f"| Machine-verified coverage | {s['machine_verified_coverage']} | {delta('machine_verified_coverage'):+d} |",
        f"| Self-reported coverage | {s['self_reported_coverage']} | {delta('self_reported_coverage'):+d} |",
        f"| Gate-failed submissions (noise caught at gate) | {s['gate_failed_submissions']} | {delta('gate_failed_submissions'):+d} |",
        "",
        f"Gate pass rate: **{s['gate_pass_rate_percent']}%** · Active leases: **{s['active_leases']}** · Guardrail releases: **{s['guardrail_releases']}**",
        "",
        "## Accepted findings (severity-sorted)",
        "",
    ]
    if snap["groups"]["accepted"]:
        for f in snap["groups"]["accepted"][:20]:
            title = (f["payload"].get("finding") or {}).get("title", f["summary"])
            lines.append(f"- **{f['severity_display'].upper()}** `{f['id']}` ({f['target_id']}): {title}")
    else:
        lines.append("- None accepted so far.")
    lines += ["", "## Pending badge / decisions needed from coordinator operator", ""]
    if snap["groups"]["pending_badge"]:
        for f in snap["groups"]["pending_badge"]:
            title = (f["payload"].get("finding") or {}).get("title", f["summary"])
            lines.append(f"- `{f['id']}` ({f['severity_display']}): {title}")
    else:
        lines.append("- No pending-badge items.")
    if snap["canary_stats"] and snap["mode"] == "operator":
        lines += ["", "## Operator-only canary sensitivity", ""]
        for cs in snap["canary_stats"]:
            lines.append(f"- `{cs['target_id']}`: detected={cs['detected_by_gate_witness']} in {cs['seconds_to_first_detection']}s by {cs['independent_contributors_detecting']} contributor(s), families={cs['model_families_detecting']}")
    lines += ["", "---", "Reminder: coverage measures what has been checked, never that a curve is proven unbroken. Points are incentive accounting only.", ""]
    open(digest_path, "w").write("\n".join(lines))
    json.dump({"summary": snap["summary"], "generated_utc": snap["generated_utc"]}, open(state_file, "w"), indent=2)


def main():
    ap = argparse.ArgumentParser(description="Generate static curve swarm report + JSON feeds + daily digest")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--db", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--mode", default="public-live", choices=["operator", "public-live", "final"])
    ap.add_argument("--base-url", default="")
    ap.add_argument("--no-digest", action="store_true")
    args = ap.parse_args()
    res = generate_reports(args.db, args.root, args.out_dir, mode=args.mode, base_url=args.base_url, write_digest=not args.no_digest)
    print(json.dumps({"out_dir": res["out_dir"], "mode": res["mode"], "digest": res["digest"], "accepted": res["summary"]["accepted_findings"]}))


if __name__ == "__main__":
    main()
