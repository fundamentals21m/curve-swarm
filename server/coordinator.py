"""HTTP coordinator for the curve review swarm (stdlib ThreadingHTTPServer + SQLite).

Run:
  python3 -m server.coordinator --host 0.0.0.0 --port 8765 --db /path/to/swarm.db --root /path/to/curve-swarm

Security & resilience:
- Bearer tokens stored hashed (SHA-256); token tier and model_family come from the token record, never from client claims.
- Rate limiting (in-memory sliding windows per token/IP) on public reads and mutations.
- Body size caps before reading body bytes.
- Gate execution runs behind a semaphore so crowd bursts get backpressure (HTTP 503 + retry_after) instead of spawning hundreds of PARI processes.
- Idempotency-Key supported on POST requests (24h window in SQLite).
- Never serves ground_truth.json or canary flags; never runs contributor code; never contacts upstream.
"""
import argparse
import hashlib
import json
import os
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import sys
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import db as dbmod
from server import engine as E
from server import device_auth
from report import report as REP
from report.pngcard import og_card_bytes
from report import dashboard_ui as DUI


class RateLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = {}

    def allow(self, key, limit, window_sec=60.0):
        now = time.time()
        with self.lock:
            arr = self.events.get(key, [])
            cutoff = now - window_sec
            # prune
            i = 0
            while i < len(arr) and arr[i] < cutoff:
                i += 1
            arr = arr[i:]
            if len(arr) >= limit:
                self.events[key] = arr
                retry = max(1, int(arr[0] + window_sec - now) + 1) if arr else 1
                return False, retry
            arr.append(now)
            self.events[key] = arr
            return True, 0


class CoordinatorApp:
    def __init__(self, root, db_path, gate_concurrency=4, policy=None):
        self.root = root
        self.db_path = db_path
        self.policy = policy or E.load_policy(root)
        self.store = E.BaselineStore(root)
        self.rates = RateLimiter()
        self.gate_sem = threading.Semaphore(gate_concurrency)
        self.gate_acquire_timeout = 20.0
        self._stop = threading.Event()
        self.sweeper_thread = None
        self.sweep_interval = 20.0
        proto_path = os.path.join(root, "AGENT_PROMPT.md")
        self.protocol_sha256 = None
        if os.path.isfile(proto_path):
            self.protocol_sha256 = hashlib.sha256(open(proto_path, "rb").read()).hexdigest()
        self.oauth_cfg = {
            "client_id": os.environ.get("CURVE_SWARM_GITHUB_CLIENT_ID", ""),
            "github_base_url": os.environ.get("CURVE_SWARM_GITHUB_BASE_URL", "https://github.com"),
            "github_api_url": os.environ.get("CURVE_SWARM_GITHUB_API_URL", "https://api.github.com"),
            "admin_logins": {x.strip() for x in os.environ.get("CURVE_SWARM_ADMIN_GITHUB_LOGINS", "").split(",") if x.strip()},
        }
        self.dash_cache_lock = threading.Lock()
        self.dash_cache = None
        self.dash_cache_at = 0.0
        self.dash_cache_ttl = 5.0  # seconds; rebuild at most once per TTL, cached HTML strings reused across requests

    def get_public_dashboard_cache(self):
        """Return cached public-live dashboard snapshot + in-memory OG PNG bytes (5s default TTL, zero disk writes)."""
        now = time.monotonic()
        with self.dash_cache_lock:
            if self.dash_cache is not None and (now - self.dash_cache_at) < self.dash_cache_ttl:
                return self.dash_cache
            snap = REP.build_snapshot(self.db_path, self.root, mode="public-live")
            s = snap["summary"]
            ogs = {
                "og-image.png": og_card_bytes("CURVE REVIEW SWARM LIVE", f"{s['accepted_findings']} accepted - {s['pending_badge']} pending badge",
                                              f"Machine-verified coverage: {s['machine_verified_coverage']} | Public live dashboard"),
                "coverage_og.png": og_card_bytes("COVERAGE AND LANES", f"{s['machine_verified_coverage']} machine-verified records",
                                                 "Lane progress and bounds - coverage is not assurance", accent=(52, 211, 153)),
                "points_og.png": og_card_bytes("INCENTIVE POINTS", "Participation points",
                                               "Incentive metric only - never a truth score", accent=(251, 191, 36)),
            }
            entry = {"snapshot": snap, "og_pngs": ogs, "finding_ogs": {}, "html_cache": {}}
            self.dash_cache = entry
            self.dash_cache_at = time.monotonic()
            return entry

    def start_sweeper(self, interval_sec=20.0):
        self.sweep_interval = interval_sec
        def loop():
            while not self._stop.is_set():
                try:
                    E.sweep_leases(self.db_path, self.policy)
                except Exception:
                    pass
                self._stop.wait(self.sweep_interval)
        self.sweeper_thread = threading.Thread(target=loop, name="lease-sweeper", daemon=True)
        self.sweeper_thread.start()

    def stop(self):
        self._stop.set()


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "CurveSwarmCoordinator/0.1"

        def log_message(self, fmt, *args):
            # Quiet default logs to stderr for status line only; avoid logging Authorization headers or bodies:
            pass

        def _send_json(self, status, obj, extra_headers=None):
            body = json.dumps(obj, sort_keys=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return status, body

        def _send_text(self, status, text, content_type="text/plain; charset=utf-8"):
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return status, body

        def _send_html(self, text, status=200, cache_control="public, max-age=5"):
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline' 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return status, body

        def _send_markdown(self, text, status=200):
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Cache-Control", "public, max-age=5")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return status, body

        def _send_png(self, data, status=200):
            self.send_response(status)
            self.send_header("Content-Type", "image/png")
            self.send_header("Cache-Control", "public, max-age=5")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return status, data

        def _public_base_url(self):
            proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip().lower()
            if proto not in ("http", "https"):
                proto = "http"
            host = self.headers.get("Host", "").strip()
            if re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]{1,5})?", host):
                return f"{proto}://{host}"
            return ""

        def _cached_page_html(self, entry, cache_key, build_fn):
            base_url = self._public_base_url()
            k = (cache_key, base_url)
            hc = entry["html_cache"]
            if k in hc:
                return hc[k]
            html_txt = build_fn(base_url)
            REP.assert_no_banned_phrases(html_txt)
            if len(hc) > 64:
                hc.clear()
            hc[k] = html_txt
            return html_txt

        def _route_dashboard_get(self, path):
            if path == "/dashboard.js":
                self._send_text(200, DUI.JS, content_type="application/javascript; charset=utf-8")
                return True
            entry = app.get_public_dashboard_cache()
            snap = entry["snapshot"]

            if path == "/":
                html_txt = self._cached_page_html(entry, "index", lambda bu: REP.page_html(
                    "Curve Review Swarm — Live Public Dashboard", REP.build_overview_body(snap, live=True),
                    bu, og_rel="/og-image.png", live=True, refresh_sec=30,
                    subtitle="Live public curve review dashboard — coverage is not assurance",
                ))
                self._send_html(html_txt)
                return True

            if path == "/dashboard.json":
                d = REP.dashboard_json(snap)
                d["protocol_version"] = app.policy["protocol_version"]
                d["protocol_sha256"] = app.protocol_sha256
                d["public_baseline_hashes"] = {
                    bid: app.store.get(bid)["manifest"]["baseline_hash"]
                    for bid in app.store.list_ids() if bid in snap["coverage_matrix"]
                }
                self._send_json(200, d)
                return True

            if path in ("/coverage", "/coverage.html"):
                html_txt = self._cached_page_html(entry, "coverage", lambda bu: REP.page_html(
                    "Coverage and Factorization Bounds — Curve Review Swarm", REP.build_coverage_body(snap, live=True),
                    bu, og_rel="/coverage_og.png", live=True, subtitle="Machine-verified coverage records and group-order factorization bounds",
                ))
                self._send_html(html_txt)
                return True

            if path in ("/leaderboard", "/leaderboard.html"):
                html_txt = self._cached_page_html(entry, "leaderboard", lambda bu: REP.page_html(
                    "Participation Points — Curve Review Swarm", REP.build_leaderboard_body(snap, live=True),
                    bu, og_rel="/points_og.png", live=True, subtitle="Participation incentive points (incentive metric, never a truth score)",
                ))
                self._send_html(html_txt)
                return True

            if path == "/llms.txt":
                s = snap["summary"]
                txt = (f"# Curve Review Swarm live public dashboard\n- HTML dashboard: /\n- JSON feed: /dashboard.json\n"
                       f"- Machine status: /api/v1/status\n- Agent protocol: /protocol.txt\n"
                       f"- Finding pages: /findings/<ID> (Markdown at /findings/<ID>.md)\n\n"
                       f"Counts measure coverage and review states, never proof that a curve is secure.\n"
                       f"Accepted findings: {s['accepted_findings']}, pending maintainer badge (unconfirmed): {s['pending_badge']}, "
                       f"in review: {s['open_review']}, machine-verified coverage records: {s['machine_verified_coverage']}.\n")
                self._send_text(200, txt)
                return True

            if path in ("/og-image.png", "/coverage_og.png", "/points_og.png"):
                self._send_png(entry["og_pngs"][path.lstrip("/")])
                return True

            if path.startswith("/findings/"):
                rest = path[len("/findings/"):]
                if rest.endswith(".md") and "/" not in rest[:-3] and re.fullmatch(r"[A-Za-z0-9-]{1,64}", rest[:-3]):
                    f = REP.find_in_groups(snap, rest[:-3])
                    if f is None:
                        self._send_text(404, "finding not found (or not public)\n")
                        return True
                    self._send_markdown(REP.finding_markdown_text(f))
                    return True
                if rest.endswith("/og-image.png") and "/" not in rest[:-len("/og-image.png")]:
                    fid = rest[:-len("/og-image.png")]
                    f = REP.find_in_groups(snap, fid) if re.fullmatch(r"[A-Za-z0-9-]{1,64}", fid) else None
                    if f is None:
                        self._send_text(404, "finding not found\n")
                        return True
                    if fid not in entry["finding_ogs"]:
                        fobj = f["payload"].get("finding", {})
                        entry["finding_ogs"][fid] = og_card_bytes(
                            f"FINDING {fid} - {f['severity_display'].upper()}", fobj.get("title", f["summary"])[:70],
                            f"Status: {f['status_label'][:45]}",
                        )
                    self._send_png(entry["finding_ogs"][fid])
                    return True
                if re.fullmatch(r"[A-Za-z0-9-]{1,64}", rest):
                    f = REP.find_in_groups(snap, rest)
                    if f is None:
                        self._send_html("<!doctype html><title>Not found</title><p>Finding not found or not public.</p>", status=404)
                        return True
                    fobj = f["payload"].get("finding", {})
                    title = fobj.get("title", f["summary"])
                    html_txt = self._cached_page_html(entry, ("finding", rest), lambda bu: REP.page_html(
                        f"{rest} — {title}", REP.build_finding_body(f, live=True),
                        bu, og_rel=f"/findings/{rest}/og-image.png", live=True, subtitle=title[:150],
                    ))
                    self._send_html(html_txt)
                    return True
            return False

        def _client_ip(self):
            # Only trust X-Forwarded-For when explicitly enabled? Keep direct client address by default for anti-spoof:
            return self.client_address[0]

        def _bearer_token(self):
            h = self.headers.get("Authorization", "")
            if h.startswith("Bearer "):
                return h[7:].strip()
            return None

        def _auth(self, required=True, admin=False):
            tok = self._bearer_token()
            if not tok:
                if required:
                    raise E.EngineError(401, "missing Authorization: Bearer <token> header")
                return None
            th = dbmod.hash_token(tok)
            conn = dbmod.connect(app.db_path)
            try:
                row = device_auth.resolve_bearer(conn, tok)
            finally:
                conn.close()
            if not row:
                raise E.EngineError(401, "invalid or revoked token")
            if admin and row["tier"] != "admin":
                raise E.EngineError(403, "admin tier token required")
            return row

        def _rate_check(self, token_row):
            r = app.policy["rates"]
            if token_row:
                key = ("mut", token_row["token_hash"])
                lim = r.get("mutations_per_minute", 90)
            else:
                key = ("pub", self._client_ip())
                lim = r.get("public_reads_per_minute", 600)
            ok, retry = app.rates.allow(key, lim, 60.0)
            if not ok:
                raise E.EngineError(429, "rate limit exceeded", {"retry_after": retry})

        def _read_body(self, limit):
            cl = self.headers.get("Content-Length")
            if cl is None:
                return {}
            try:
                n = int(cl)
            except ValueError:
                raise E.EngineError(400, "invalid Content-Length")
            if n < 0 or n > limit:
                raise E.EngineError(413, f"request body exceeds limit of {limit} bytes")
            raw = self.rfile.read(n)
            if not raw.strip():
                return {}
            try:
                obj = json.loads(raw.decode("utf-8"))
            except Exception:
                raise E.EngineError(400, "request body is not valid UTF-8 JSON")
            if not isinstance(obj, dict):
                raise E.EngineError(400, "request JSON body must be an object")
            return obj

        def _run_post(self, fn, body, token_row, idem_key):
            # Idempotency lookup for authenticated mutations:
            th = token_row["token_hash"] if token_row else ("ip:" + self._client_ip())
            if idem_key:
                if len(idem_key) > 200:
                    raise E.EngineError(400, "Idempotency-Key too long (max 200 chars)")
                conn = dbmod.connect(app.db_path)
                try:
                    row = conn.execute(
                        "SELECT response_status, response_body FROM idempotency WHERE idem_key=? AND token_hash=? AND created_at >= ?",
                        (idem_key, th, time.time() - 86400),
                    ).fetchone()
                    if row:
                        return self._send_json(row["response_status"], json.loads(row["response_body"]))
                finally:
                    conn.close()

            status, resp_obj = fn(body, token_row)
            out_body = json.dumps(resp_obj).encode("utf-8")
            if idem_key:
                conn = dbmod.connect(app.db_path)
                try:
                    conn.execute(
                        "INSERT OR IGNORE INTO idempotency (idem_key, token_hash, response_status, response_body, created_at) VALUES (?,?,?,?,?)",
                        (idem_key, th, status, json.dumps(resp_obj), time.time()),
                    )
                except Exception:
                    pass
                finally:
                    conn.close()
            return self._send_json(status, resp_obj)

        def do_GET(self):
            try:
                path, query = self._split_url()
                self._route_get(path, query)
            except E.EngineError as e:
                self._send_json(e.status_code, dict({"error": e.message}, **e.extra))
            except Exception as e:
                self._send_json(500, {"error": f"internal server error ({type(e).__name__})"})

        def do_POST(self):
            try:
                path, query = self._split_url()
                self._route_post(path)
            except E.EngineError as e:
                extra = e.extra or {}
                status = e.status_code
                hdrs = {}
                if "retry_after" in extra:
                    hdrs["Retry-After"] = str(extra["retry_after"])
                self._send_json(status, dict({"error": e.message}, **extra), hdrs)
            except Exception as e:
                self._send_json(500, {"error": f"internal server error ({type(e).__name__})"})

        def do_PUT(self):
            # Profile updates accept PUT (shrincs.review style) and POST on /api/v1/me/profile:
            self.do_POST()

        def _split_url(self):
            from urllib.parse import urlparse, parse_qs
            u = urlparse(self.path)
            return u.path.rstrip("/") or "/", parse_qs(u.query)

        # ------------------------- GET routes -------------------------
        def _route_get(self, path, query):
            # Public read rate check:
            tok_opt = self._bearer_token()
            trow_opt = None
            if tok_opt:
                conn = dbmod.connect(app.db_path)
                try:
                    trow_opt = device_auth.resolve_bearer(conn, tok_opt)
                finally:
                    conn.close()
            self._rate_check(trow_opt)

            if self._route_dashboard_get(path):
                return

            if path in ("/health", "/api/v1/health"):
                return self._send_json(200, {"ok": True, "service": "curve-review-swarm", "time": time.time()})

            if path in ("/protocol.txt", "/api/v1/protocol"):
                pfile = os.path.join(app.root, "AGENT_PROMPT.md")
                txt = open(pfile, "r", encoding="utf-8").read() if os.path.isfile(pfile) else "Protocol file AGENT_PROMPT.md not found"
                if path == "/protocol.txt":
                    return self._send_text(200, txt)
                return self._send_json(200, {"protocol_version": app.policy["protocol_version"], "sha256": app.protocol_sha256, "text": txt})

            if path == "/api/v1/status":
                conn = dbmod.connect(app.db_path)
                try:
                    pub_ids = [b for b in app.store.list_ids() if app.store.get(b)["manifest"].get("public_announce", True)]
                    bsummary = {}
                    for bid in pub_ids:
                        bsummary[bid] = app.store.get(bid)["manifest"]["baseline_hash"]
                    counts = {}
                    for row in conn.execute("SELECT status, record_type, COUNT(*) AS c FROM submissions GROUP BY status, record_type").fetchall():
                        counts[f"{row['record_type']}:{row['status']}"] = row["c"]
                    active_leases = conn.execute("SELECT COUNT(*) AS c FROM leases WHERE status='active'").fetchone()["c"]
                    tasks_open = conn.execute("SELECT COUNT(*) AS c FROM tasks WHERE status='open'").fetchone()["c"]
                    intake_open = dbmod.get_meta(conn, "intake_open", "1") == "1"
                finally:
                    conn.close()
                return self._send_json(200, {
                    "service": "curve-review-swarm",
                    "protocol_version": app.policy["protocol_version"],
                    "protocol_sha256": app.protocol_sha256,
                    "policy_version": app.policy["version"],
                    "intake_open": intake_open,
                    "public_baselines": bsummary,
                    "submission_counts": counts,
                    "active_leases": active_leases,
                    "open_tasks": tasks_open,
                    "assurance_note": "Counts measure recorded coverage and gate/quorum states, never proof that a curve is secure.",
                    "time": time.time(),
                })

            if path == "/api/v1/targets":
                include_all = trow_opt is not None  # authenticated contributors see non-announced tasks too (excluding ground_truth)
                out = []
                for bid in app.store.list_ids():
                    b_meta = app.store.get(bid)["manifest"]
                    if not include_all and not b_meta.get("public_announce", True):
                        continue
                    info = app.store.public_baseline_info(bid, include_non_announced=include_all)
                    out.append(info)
                return self._send_json(200, {"baselines": out})

            if path.startswith("/api/v1/targets/") and path.endswith("/files"):
                bid = path.split("/")[4]
                info = app.store.public_baseline_info(bid, include_non_announced=(trow_opt is not None))
                return self._send_json(200, {"baseline_id": bid, "files": info["files"], "baseline_hash": info["baseline_hash"]})

            if path.startswith("/api/v1/files/"):
                # /api/v1/files/<bid>/<relpath...>
                rest = path[len("/api/v1/files/"):]
                parts = rest.split("/", 1)
                if len(parts) != 2:
                    raise E.EngineError(400, "expected /api/v1/files/<baseline_id>/<relpath>")
                bid, rel = parts
                b = app.store.get(bid)
                fmeta = b["manifest"]["files"].get(rel)
                if not fmeta or not fmeta.get("worker_visible"):
                    raise E.EngineError(404, f"file {rel!r} is not a published baseline file")
                fp = os.path.join(b["dir"], rel)
                if not os.path.isfile(fp):
                    raise E.EngineError(404, "baseline file not found on disk")
                raw = open(fp, "rb").read()
                sha = hashlib.sha256(raw).hexdigest()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-Content-SHA256", sha)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/v1/me":
                tr = self._auth(required=True)
                conn = dbmod.connect(app.db_path)
                try:
                    act = conn.execute("SELECT COUNT(*) AS c FROM leases WHERE contributor_id=? AND status='active'", (tr["contributor_id"],)).fetchone()["c"]
                    st = device_auth.standing_for_token(conn, tr, app.policy, app.oauth_cfg["admin_logins"], db_path=app.db_path)
                finally:
                    conn.close()
                autonomy_val = st.get("autonomy")
                model_val = st.get("model_family", tr["model_family"])
                eligible = st["eligible"] and tr["tier"] != "T0"
                return self._send_json(200, {
                    "contributor_id": tr["contributor_id"], "model_family": model_val, "family_group": E.family_group_for(model_val, app.policy),
                    "tier": st["tier"], "active_leases": act, "max_active_leases": app.policy["leases"].get("max_active_per_contributor", 8),
                    "eligible": st["eligible"], "eligible_to_lease": eligible and act < app.policy["leases"].get("max_active_per_contributor", 8),
                    "tier_source": st["tier_source"], "missing_requirements": st["missing_requirements"],
                    "recheck_after": st["recheck_after"], "next_action": st["next_action"], "next_action_hint": "POST /api/v1/leases/next with {} for task work, or {\"lease_type\": \"review\"} to review others' findings",
                    "autonomy": autonomy_val,
                })
                return self._send_json(200, {
                    "contributor_id": tr["contributor_id"], "model_family": tr["model_family"], "family_group": tr["family_group"],
                    "tier": tr["tier"], "active_leases": act, "max_active_leases": app.policy["leases"].get("max_active_per_contributor", 8),
                    "eligible_to_lease": act < app.policy["leases"].get("max_active_per_contributor", 8),
                    "next_action": "POST /api/v1/leases/next with {} for task work, or {\"lease_type\": \"review\"} to review others' findings",
                })

            if path == "/api/v1/submissions":
                include_failed = query.get("include_failed", ["0"])[0] == "1"
                if include_failed:
                    tr = self._auth(required=True, admin=True)
                conn = dbmod.connect(app.db_path)
                try:
                    sql = "SELECT * FROM submissions"
                    if not include_failed:
                        sql += " WHERE status != 'gate_failed'"
                    sql += " ORDER BY created_at DESC LIMIT 500"
                    rows = conn.execute(sql).fetchall()
                    out = [E.public_submission_dict(conn, r) for r in rows]
                    # Strip any coordinator-only computation details? gate_json only has math recomputations - public by design.
                finally:
                    conn.close()
                return self._send_json(200, {"submissions": out})

            if path.startswith("/api/v1/submissions/"):
                sid = path.split("/")[-1]
                conn = dbmod.connect(app.db_path)
                try:
                    r = conn.execute("SELECT * FROM submissions WHERE id=?", (sid,)).fetchone()
                    if not r or (r["status"] == "gate_failed"):
                        if not r:
                            raise E.EngineError(404, f"submission {sid} not found")
                        tr = self._auth(required=True, admin=True)
                    out = E.public_submission_dict(conn, r)
                    revs = conn.execute(
                        "SELECT id, reviewer_contributor_id, model_family, family_group, verdict, severity_assessment, rationale, created_at FROM reviews WHERE submission_id=? ORDER BY created_at",
                        (sid,),
                    ).fetchall()
                    out["reviews"] = [dict(x) for x in revs]
                    decs = conn.execute("SELECT admin_id, outcome, severity, note, created_at FROM decisions WHERE submission_id=? ORDER BY created_at", (sid,)).fetchall()
                    out["decisions"] = [dict(x) for x in decs]
                finally:
                    conn.close()
                return self._send_json(200, out)

            raise E.EngineError(404, f"unknown GET endpoint {path}")

        # ------------------------- POST routes -------------------------
        def _route_post(self, path):
            # Rate limit & body limit & idempotency wrapper:
            # Determine token row if bearer present:
            tok = self._bearer_token()
            trow_opt = None
            if tok:
                conn = dbmod.connect(app.db_path)
                try:
                    trow_opt = device_auth.resolve_bearer(conn, tok)
                finally:
                    conn.close()
                if not trow_opt:
                    raise E.EngineError(401, "invalid or revoked token")
            self._rate_check(trow_opt)
            is_sub = path == "/api/v1/submissions"
            lim = app.policy["rates"]["submission_body_limit_bytes"] if is_sub else app.policy["rates"]["public_body_limit_bytes"]
            body = self._read_body(lim)
            idem_key = self.headers.get("Idempotency-Key")
            if idem_key and ((path.startswith("/api/v1/leases/") and path.endswith("/heartbeat")) or path.startswith("/api/v1/auth/")):
                # Heartbeats and auth login/refresh flows must always execute fresh (never cached as stale 'pending'):
                idem_key = None

            # Auth required check before entering _run_post:
            public_post_paths = ("/api/v1/auth/device/start", "/api/v1/auth/device/poll", "/api/v1/auth/refresh")
            if public_post_paths and path in public_post_paths:
                pass
            elif not trow_opt:
                raise E.EngineError(401, "POST endpoints require Authorization: Bearer <token>")

            def fn(b, tr):
                return self._handle_post(path, b, tr)

            return self._run_post(fn, body, trow_opt, idem_key)

        def _handle_post(self, path, body, tr):
            # Public self-serve device-flow endpoints (no Bearer token yet):
            if path == "/api/v1/auth/device/start":
                return 200, device_auth.device_start(app.db_path, app.policy, app.oauth_cfg, body)
            if path == "/api/v1/auth/device/poll":
                return 200, device_auth.device_poll(app.db_path, app.policy, app.oauth_cfg, body)
            if path == "/api/v1/auth/refresh":
                return 200, device_auth.auth_refresh(app.db_path, app.policy, app.oauth_cfg, body)

            # Session-aware endpoints (require Bearer token — enforced in _route_post):
            if path == "/api/v1/auth/logout":
                return 200, device_auth.auth_logout(app.db_path, tr)
            if path == "/api/v1/auth/recheck-tier":
                return 200, device_auth.recheck_tier(app.db_path, app.policy, app.oauth_cfg, tr)
            if path == "/api/v1/me/profile":
                return 200, device_auth.update_profile(app.db_path, app.policy, app.oauth_cfg, tr, body)

            if path in ("/api/v1/leases/next", "/api/v1/leases/claim"):
                pkt = E.claim_lease(app.db_path, app.policy, tr, body, app.store)
                if pkt is None:
                    return 200, {"lease": None, "message": "No claimable work matching your filters right now. Try again after other leases complete or specify another kind."}
                return 200, pkt

            if path.startswith("/api/v1/leases/"):
                parts = path.split("/")
                # /api/v1/leases/<id>/<action>
                if len(parts) != 6:
                    raise E.EngineError(400, "expected /api/v1/leases/<lease_id>/<action>")
                lid, action = parts[4], parts[5]
                if action == "heartbeat":
                    return 200, E.heartbeat_lease(app.db_path, app.policy, tr, lid)
                if action == "notes":
                    return 200, E.add_lease_note(app.db_path, app.policy, tr, lid, body)
                if action == "release":
                    return 200, E.release_lease(app.db_path, app.policy, tr, lid, body)
                if action == "extend":
                    return 200, E.extend_lease(app.db_path, app.policy, tr, lid)
                raise E.EngineError(404, f"unknown lease action {action}")

            if path == "/api/v1/submissions":
                acquired = app.gate_sem.acquire(timeout=app.gate_acquire_timeout)
                if not acquired:
                    raise E.EngineError(503, "coordinator gate is busy at capacity; retry with backoff", {"retry_after": 15})
                try:
                    res = E.submit_bundle(app.db_path, app.policy, app.store, tr, body)
                finally:
                    app.gate_sem.release()
                status_code = 200
                return status_code, res

            if path == "/api/v1/reviews":
                acquired = app.gate_sem.acquire(timeout=app.gate_acquire_timeout)
                if not acquired:
                    raise E.EngineError(503, "coordinator verification busy; retry shortly", {"retry_after": 15})
                try:
                    res = E.submit_review(app.db_path, app.policy, app.store, tr, body)
                finally:
                    app.gate_sem.release()
                return 200, res

            # Admin endpoints:
            if path.startswith("/api/v1/admin/"):
                admin_row = self._auth(required=True, admin=True)
                if path == "/api/v1/admin/decisions":
                    return 200, E.apply_admin_decision(app.db_path, app.policy, admin_row, body)
                if path == "/api/v1/admin/sweep":
                    return 200, {"released": E.sweep_leases(app.db_path, app.policy)}
                if path == "/api/v1/admin/intake":
                    is_open = bool(body.get("open", True))
                    conn = dbmod.connect(app.db_path)
                    try:
                        dbmod.set_meta(conn, "intake_open", "1" if is_open else "0")
                    finally:
                        conn.close()
                    return 200, {"intake_open": is_open}
                if path == "/api/v1/admin/tasks":
                    required = ("target_id", "kind", "title", "scope")
                    if any(k not in body for k in required):
                        raise E.EngineError(400, f"admin task creation requires {required}")
                    app.store.get(body["target_id"])
                    conn = dbmod.connect(app.db_path)
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        tid = E.create_task_tx(
                            conn, body["target_id"], body["kind"], body["title"], body["scope"],
                            body.get("priority", 50), body.get("slots", 1), body.get("skill_track", "hybrid"),
                            body.get("record_type", "coverage"), body.get("payload", {}),
                        )
                        conn.execute("COMMIT")
                    finally:
                        conn.close()
                    return 200, {"task_id": tid}
                raise E.EngineError(404, f"unknown admin endpoint {path}")

            raise E.EngineError(404, f"unknown POST endpoint {path}")

    return Handler


def create_server(root, db_path, host="127.0.0.1", port=0, gate_concurrency=4, policy=None):
    dbmod.init_db(db_path)
    app = CoordinatorApp(root, db_path, gate_concurrency=gate_concurrency, policy=policy)
    handler_cls = make_handler(app)
    httpd = ThreadingHTTPServer((host, port), handler_cls)
    httpd.daemon_threads = True
    httpd.coordinator_app = app
    return httpd, app


def main():
    ap = argparse.ArgumentParser(description="Curve review swarm HTTP coordinator")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--db", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--gate-concurrency", type=int, default=4)
    args = ap.parse_args()
    httpd, app = create_server(args.root, args.db, host=args.host, port=args.port, gate_concurrency=args.gate_concurrency)
    app.start_sweeper(interval_sec=20.0)
    actual_port = httpd.server_address[1]
    print(f"Curve review swarm coordinator listening on http://{args.host}:{actual_port}/api/v1 (db={args.db}, gate_concurrency={args.gate_concurrency})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
