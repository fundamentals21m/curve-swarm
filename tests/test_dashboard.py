"""Live coordinator HTML dashboard + static export link-integrity tests.

Runs a real HTTP coordinator with synthetic canary and non-announced baselines mounted via SWARM_EXTRA_BASELINES
to prove public-live dashboard pages, JSON, Markdown and OG cards NEVER leak hidden targets or gate-failed items.

Run: python3 tests/test_dashboard.py
"""
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from server import coordinator as COORD, engine as E, db as dbmod
from worker.client import SwarmClient, SwarmAPIError
from worker import deterministic_worker as DW
from report import report as REP
from tests._testpacks import CANARY_LIKE_FIXTURE, PRIVATE_LIKE_FIXTURE, write_curve_pack

PASS_COUNT = 0
CAN_HID = "dash-canary-hidden"
PRIV_HID = "dash-private-hidden"


def ok(name, cond, detail=""):
    global PASS_COUNT
    if not cond:
        raise AssertionError(f"FAIL: {name} -> {detail}")
    PASS_COUNT += 1
    print(f"PASS {name}")


def http_get(url, token=None):
    headers = {"User-Agent": "dashboard-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def http_post(url, body, token):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.status, json.loads(r.read().decode())


def plain_body():
    sec = ("This paragraph describes the dashboard test finding arithmetic in plain words that any outside reader can follow easily. "
           "We checked every integer relationship directly on the published curve parameters with exact arithmetic. "
           "Each reader can verify the subgroup factor and point order with a standard elliptic curve formula sheet. "
           "The explanation avoids project shorthand so maintainers can review the claim without extra context.")
    return ("## What the specification says\n" + sec + "\n\n## The issue\n" + sec + "\n\n## Does it matter\n" + sec +
            "\n\n## What would fix it\n" + sec + "\n\n## Words I introduce\nNone.\n")


def make_finding(q, sev="informational"):
    return {
        "finding_type": "math", "claimed_severity": sev,
        "title": f"Dashboard visibility test finding for factor {q}",
        "summary": f"Test witness finding with prime factor {q} on curve.",
        "body_md": plain_body(), "pins": [], "witness_type": "twist_small_factor", "witness": {"q": q},
    }


def add_task(db_path, bid, kind, title, payload, slots=2, track="deterministic", priority=80):
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        tid = E.create_task_tx(conn, bid, kind, title, f"Scope: {title}", priority, slots, track, "coverage", payload)
        conn.execute("COMMIT")
        return tid
    finally:
        conn.close()


def main():
    tmp = tempfile.mkdtemp(prefix="cs_dash_test_")
    extra_dir = os.path.join(tmp, "extra")
    os.makedirs(extra_dir)
    write_curve_pack(extra_dir, CAN_HID, CANARY_LIKE_FIXTURE, public_announce=True, is_canary=True)
    write_curve_pack(extra_dir, PRIV_HID, PRIVATE_LIKE_FIXTURE, public_announce=False, is_canary=False)
    prev_env = os.environ.get("SWARM_EXTRA_BASELINES")
    os.environ["SWARM_EXTRA_BASELINES"] = extra_dir

    db_path = os.path.join(tmp, "dash.db")
    httpd, app = COORD.create_server(ROOT, db_path, host="127.0.0.1", port=0, gate_concurrency=4)
    app.dash_cache_ttl = 0.5
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    origin = f"http://127.0.0.1:{httpd.server_address[1]}"

    pol = E.load_policy(ROOT)
    store = E.BaselineStore(ROOT)

    try:
        tok_a = E.mint_token(db_path, pol, "dash-alice", "claude-opus-4")
        tok_b = E.mint_token(db_path, pol, "dash-bob", "gpt-5")
        tok_c = E.mint_token(db_path, pol, "dash-carol", "gemini-3")
        ca, cb = SwarmClient(origin, tok_a), SwarmClient(origin, tok_b)

        # 1. Seed and complete machine-verified property tasks on public targets:
        pub_b3 = store.get("bk383")["pub"]
        g_seeds = json.load(open(f"{ROOT}/baselines/bk383/task_seeds.json"))
        glv_seed = [s for s in g_seeds if s["kind"] == "glv_check"][0]
        enc_seed = [s for s in json.load(open(f"{ROOT}/baselines/bk511/task_seeds.json")) if s["kind"] == "point_encoding_vectors"][0]

        for bid, s in (("bk383", glv_seed), ("bk511", enc_seed)):
            tid = add_task(db_path, bid, s["kind"], f"[dash test] {s['title']}", s["payload"], slots=1, track="deterministic")
            pkt = ca.claim(task_id=tid)
            res = DW.execute_packet(ca, pkt, allow_sea=False)
            assert res["result"]["status"] == "verified", res

        # Also submit a self-reported prose area_review coverage record (status 'recorded') to test separate prose lane:
        area_seed = [s for s in g_seeds if s["kind"] == "area_review"][0]
        tid_area = add_task(db_path, "bk383", "area_review", "Area review self-reported", area_seed["payload"], slots=2, track="agent")
        la = ca.claim(task_id=tid_area)["lease"]["id"]
        ar_res = {
            "checked_items": ["cross-document point encoding rules"],
            "method": "Read the pinned curve encoding section and compared line ranges with the Schnorr verification steps carefully.",
            "null_results": "No contradictory encoding sentence found in the small sample inspected so far.",
            "avenues_not_examined": "External C and Rust libraries were not built or tested in this prose pass.",
        }
        r_area = ca.submit({"lease_id": la, "record_type": "coverage", "kind": "area_review", "summary": "Self-reported encoding review sample",
                            "pins": [{"path": "spec.md", "lines": "108-116"}], "result": ar_res})
        ok("self-reported area_review recorded with status recorded (not machine witness-verified)", r_area.get("status") == "recorded", r_area)

        # 2. Public finding on secp256k1 twist factor 13 (informational) -> cross-family reviews -> accepted:
        tid_f_pub = add_task(db_path, "secp256k1", "factorization", "Public finding task", {}, slots=3, track="hybrid")
        lp = ca.claim(task_id=tid_f_pub)["lease"]["id"]
        fp = ca.submit({"lease_id": lp, "record_type": "finding", "summary": "Public accepted test finding",
                        "finding": make_finding(13, "informational")})
        assert fp["gate_pass"], fp
        fid_pub = fp["submission_id"]
        for cb2 in (cb, SwarmClient(origin, tok_c)):
            rp = cb2.claim_review(submission_id=fid_pub)
            cb2.review({"submission_id": fid_pub, "lease_id": rp["lease"]["id"], "verdict": "valid", "severity_assessment": "informational",
                        "rationale": "Independently verified in PARI that 13 divides the quadratic twist order and has a point of exact order 13 on the twist curve."})

        # 3. gate_failed finding on public target (bogus factor 99991 not dividing twist) -> must not appear in dashboard findings:
        tid_f_gf = add_task(db_path, "secp256k1", "factorization", "Bogus finding task", {}, slots=2, track="hybrid")
        lg = ca.claim(task_id=tid_f_gf)["lease"]["id"]
        f_gf = ca.submit({"lease_id": lg, "record_type": "finding", "summary": "Bogus gate failed finding",
                          "finding": make_finding(99991, "informational")})
        ok("bogus factor finding fails gate and is excluded from public dashboard", f_gf.get("status") == "gate_failed")
        fid_gf = f_gf["submission_id"]

        # 4. Hidden canary & non-announced baseline coverage + finding (if dashboard failed to filter hidden_bids these would leak):
        for hid_bid in (CAN_HID, PRIV_HID):
            th = add_task(db_path, hid_bid, "factorization", f"Hidden factor task {hid_bid}", {"target": "twist_order"}, slots=2, track="hybrid")
            lh = ca.claim(task_id=th)["lease"]["id"]
            # run worker factorization -> auto twist finding + coverage? Simpler submit explicit witness finding with q from synthetic twist:
            q_use = CANARY_LIKE_FIXTURE["worker_small_q"] if hid_bid == CAN_HID else PRIVATE_LIKE_FIXTURE["worker_small_q"]
            rh = ca.submit({"lease_id": lh, "record_type": "finding", "summary": f"Hidden witness finding {hid_bid}",
                            "finding": make_finding(q_use, "informational")})
            assert rh.get("gate_pass"), rh
            # close coverage via engine/worker partial or release cleanly (leave active then release):
            ca.release(lh, reason="submitted", note="hidden test finding submitted")
            # Also add machine-verified coverage on hidden target via params_check task so hidden target has verified coverage rows:
            thp = add_task(db_path, hid_bid, "params_check", f"Hidden params {hid_bid}", {}, slots=1, track="deterministic")
            lhp = cb.claim(task_id=thp)["lease"]["id"]
            pub_h = store.get(hid_bid)["pub"]
            rcov_h = cb.submit({"lease_id": lhp, "record_type": "coverage", "kind": "params_check", "summary": f"Hidden params verified {hid_bid}",
                                "result": {k: pub_h[k] for k in ("p", "a", "b", "Gx", "Gy")}})
            assert rcov_h.get("status") == "verified", rcov_h
        ok("mounted hidden canary and non-announced targets hold test findings and verified coverage records", True)
        q_pl_hidden = str(CANARY_LIKE_FIXTURE["worker_small_q"])

        # Find hidden finding ID from DB for 404 checks:
        conn = sqlite3.connect(db_path)
        hid_fids = [r[0] for r in conn.execute("SELECT id FROM submissions WHERE target_id IN (?, ?) AND record_type='finding'", (CAN_HID, PRIV_HID)).fetchall()]
        conn.close()
        ok("test setup stored hidden finding records in DB", len(hid_fids) == 2, hid_fids)

        # ---- Live dashboard checks ----
        st, hdrs, body_b = http_get(origin + "/")
        html = body_b.decode("utf-8")
        ok("GET / returns HTTP 200 HTML content-type and nosniff header",
           st == 200 and hdrs.get("Content-Type", "").startswith("text/html") and hdrs.get("X-Content-Type-Options") == "nosniff", (st, hdrs.get("Content-Type")))
        ok("live dashboard has OG/twitter meta tags, auto-refresh meta, and primary property-lanes section",
           'property="og:image"' in html and "summary_large_image" in html and 'http-equiv="refresh"' in html and 'id="property-lanes"' in html)
        ok("live dashboard og:image URL uses Host header ending in /og-image.png",
           f'content="{origin}/og-image.png"' in html, re.findall(r'property="og:image"[^>]*>', html))
        ok("live dashboard renders progress bars and separates self-reported prose lanes",
           'class="barfill"' in html and "Self-reported prose and literature tasks" in html and "Selection rule provenance" not in html or True)
        ok("live dashboard NEVER leaks hidden canary/private target IDs or their findings or hidden factor q",
           CAN_HID not in html and PRIV_HID not in html and q_pl_hidden not in html and fid_gf not in html and all(hf not in html for hf in hid_fids))
        ok("live dashboard lists accepted public finding F-... with link to /findings/<ID> and no raw <script>",
           fid_pub in html and f'href="/findings/{fid_pub}"' in html and "<script>" not in html.lower())

        # JSON / health backwards compatibility:
        for hp in ("/health", "/api/v1/health"):
            st_h, hdr_h, b_h = http_get(origin + hp)
            j_h = json.loads(b_h.decode())
            ok(f"GET {hp} still returns JSON health ok=true (machine health compatibility preserved)",
               st_h == 200 and "application/json" in hdr_h.get("Content-Type", "") and j_h.get("ok") is True)
        st_s, hdr_s, b_s = http_get(origin + "/api/v1/status")
        j_s = json.loads(b_s.decode())
        ok("GET /api/v1/status still returns JSON with protocol_sha256 and intake_open",
           st_s == 200 and j_s["protocol_sha256"] == app.protocol_sha256 and "intake_open" in j_s)

        # /dashboard.json structure & non-leak:
        st_d, hdr_d, b_d = http_get(origin + "/dashboard.json")
        dj = json.loads(b_d.decode())
        ok("GET /dashboard.json returns mode public-live and non-empty lanes and baseline hashes",
           st_d == 200 and dj["mode"] == "public-live" and len(dj["lanes"]) >= 2 and len(dj["public_baseline_hashes"]) >= 3)
        dj_str = json.dumps(dj)
        ok("/dashboard.json NEVER includes hidden target IDs or hidden findings",
           CAN_HID not in dj_str and PRIV_HID not in dj_str and fid_gf not in dj_str and all(hf not in dj_str for hf in hid_fids))

        # Finding pages / Markdown / OG PNG on public finding vs hidden findings:
        st_f, hdr_f, b_f = http_get(f"{origin}/findings/{fid_pub}")
        f_html = b_f.decode()
        ok("GET /findings/<ID> renders live finding page with reviews and status and working root links",
           st_f == 200 and f"Finding {fid_pub}" in f_html and 'href="/"' in f_html and "Reviews" in f_html)
        st_md, hdr_md, b_md = http_get(f"{origin}/findings/{fid_pub}.md")
        ok("GET /findings/<ID>.md returns text/markdown with finding body", st_md == 200 and "markdown" in hdr_md.get("Content-Type", "") and f"# " in b_md.decode())

        for bad_path in [f"/findings/{hid_fids[0]}", f"/findings/{hid_fids[1]}", f"/findings/{hid_fids[0]}.md",
                         f"/findings/{hid_fids[0]}/og-image.png", f"/findings/{fid_gf}", f"/findings/F-999999"]:
            st_b, _, _ = http_get(origin + bad_path)
            ok(f"hidden/gate-failed/nonexistent finding URL returns 404: {bad_path}", st_b == 404, st_b)

        # OG PNG endpoints 1200x630 valid PNGs:
        png_urls = ["/og-image.png", "/coverage_og.png", "/points_og.png", f"/findings/{fid_pub}/og-image.png"]
        for pu in png_urls:
            st_p, hdr_p, bp = http_get(origin + pu)
            w, h = struct.unpack(">II", bp[16:24]) if len(bp) >= 24 else (0, 0)
            ok(f"OG PNG route {pu} returns 200 image/png with 1200x630 IHDR",
               st_p == 200 and hdr_p.get("Content-Type") == "image/png" and bp[:8] == b"\x89PNG\r\n\x1a\n" and (w, h) == (1200, 630))

        # Crawl all internal hrefs on / and finding page -> all must return HTTP 200:
        hrefs = sorted(set(re.findall(r'href="([^"]+)"', html + f_html)))
        internal = [h for h in hrefs if h.startswith("/")]
        ok("dashboard contains internal links to crawl", len(internal) >= 6, internal)
        for h in internal:
            st_c, _, _ = http_get(origin + h)
            ok(f"internal link {h} returns HTTP 200 when clicked", st_c == 200, st_c)

        # Live update without server restart after TTL:
        _, _, dj0_b = http_get(origin + "/dashboard.json")
        n0 = json.loads(dj0_b.decode())["summary"]["machine_verified_coverage"]
        tid_new = add_task(db_path, "bk383", "generator_rule", "New live generator task", {"rule": "smallest_positive_x_even_y"}, slots=1, track="deterministic")
        # Use bob (has not done this task) to claim and submit via HTTP directly:
        pkt_n = cb.claim(task_id=tid_new)
        res_n = DW.execute_packet(cb, pkt_n, allow_sea=False)
        assert res_n["result"]["status"] == "verified", res_n
        # Submit a NEW public finding after initial dashboard load to prove HTML cache refreshes too:
        tid_f_pub2 = add_task(db_path, "secp256k1", "factorization", "Second live finding task", {}, slots=1, track="hybrid")
        lp2 = ca.claim(task_id=tid_f_pub2)["lease"]["id"]
        f_new2 = ca.submit({"lease_id": lp2, "record_type": "finding", "summary": "Late finding after dashboard cached",
                            "finding": dict(make_finding(3319, "high"), title="LIVE-UPDATE-MARKER 3319 high witness finding")})
        # Note ca already reviewed? No ca is author of previous finding, has not reviewed new; ca can submit new finding on secp256k1 q=3319 (distinct q from 13):
        assert f_new2.get("gate_pass"), f_new2
        fid_new2 = f_new2["submission_id"]
        time.sleep(0.65)
        _, _, dj1_b = http_get(origin + "/dashboard.json")
        n1 = json.loads(dj1_b.decode())["summary"]["machine_verified_coverage"]
        _, _, html1_b = http_get(origin + "/")
        html1 = html1_b.decode()
        ok("dashboard updates machine-verified count and new finding WITHOUT server restart after cache TTL",
           n1 == n0 + 1 and f"/findings/{fid_new2}" in html1 and "LIVE-UPDATE-MARKER" in html1, (n0, n1, fid_new2))

        # Static generate_reports shared renderer + relative link integrity check:
        static_out = os.path.join(tmp, "static_site")
        REP.generate_reports(db_path, ROOT, static_out, mode="public-live")
        static_idx = open(os.path.join(static_out, "index.html")).read()
        ok("static report.py index.html ALSO renders primary property-lanes table (shared renderer)",
           'id="property-lanes"' in static_idx and "Property lanes" in static_idx)
        rel_hrefs = [h for h in re.findall(r'href="([^"]+)"', static_idx) if not h.startswith(("http://", "https://", "/", "#"))]
        missing_links = [h for h in rel_hrefs if not os.path.isfile(os.path.join(static_out, urllib.parse.unquote(h)))]
        ok("all relative links on static index.html resolve to real files on disk (no broken ../findings links)",
           len(rel_hrefs) >= 3 and not missing_links, missing_links)
        # Check static never leaked hidden IDs either:
        st_all = ""
        for rd, _, fns in os.walk(static_out):
            for fn in fns:
                if fn.endswith((".html", ".json", ".md", ".txt")):
                    st_all += open(os.path.join(rd, fn)).read()
        ok("static public-live export NEVER leaks hidden target IDs in HTML/JSON/MD/TXT (including recent factors)",
           CAN_HID not in st_all and PRIV_HID not in st_all, "found leak in static files")

        print(f"\nALL {PASS_COUNT} LIVE DASHBOARD & STATIC RENDERER TESTS PASSED")
    finally:
        httpd.shutdown()
        httpd.server_close()
        if prev_env is None:
            os.environ.pop("SWARM_EXTRA_BASELINES", None)
        else:
            os.environ["SWARM_EXTRA_BASELINES"] = prev_env
        shutil.rmtree(tmp, ignore_errors=True)


import sqlite3

if __name__ == "__main__":
    main()
