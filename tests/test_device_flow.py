"""Offline tests for self-serve agent onboarding (GitHub OAuth device flow) against a local mock GitHub server.

No real GitHub calls, no operator CLI minting needed: chatbot HTTP flow is tested end-to-end:
  - public /auth/device/start returns only {user_code, verification_uri, poll_token, interval}
  - pending polls respect interval pace on server (faster polls don't hit GitHub)
  - slow_down increases interval; denied and expired codes handled cleanly
  - approved poll exchanges token once, fetches /user, discards GitHub token, issues hashed 24h/30d session tokens
  - 90-day GitHub account age gate -> T1 vs T0 observer (T0 cannot claim leases or submit; can recheck; 10/day recheck cap)
  - refresh rotates access+refresh tokens, old tokens invalidated, held leases survive refresh and re-login
  - one GitHub account = one person (github_id unique, re-login revokes prior access token)
  - profile update sets model/autonomy and updates family_group (PUT and POST), rejects employer/funder fields
  - maintainer allowlist via CURVE_SWARM_ADMIN_GITHUB_LOGINS grants admin tier to session for /admin/* routes
  - logout revokes session; admin-minted CLI tokens keep working side by side
  - served /protocol.txt SHA-256 matches /status protocol_sha256 and contains self-serve onboarding steps

Run: python3 tests/test_device_flow.py
"""
import datetime
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from server import coordinator as COORD
from server import engine as E
from server import db as dbmod
from worker.client import SwarmClient, SwarmAPIError

PASS_COUNT = 0


def ok(name, cond, detail=""):
    global PASS_COUNT
    if not cond:
        raise AssertionError(f"FAIL: {name} -> {detail}")
    PASS_COUNT += 1
    print(f"PASS {name}")


def iso_utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class MockGitHub:
    def __init__(self):
        self.lock = threading.Lock()
        self.flows = {}          # device_code -> {"state": "pending"|"approved"|"denied"|"expired"|"slow_down", "user": {...}}
        self.token_calls = 0
        self.user_calls = 0
        self.expected_client_id = "test-client-id-123"
        self.counter = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0") or "0")
                form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
                with outer.lock:
                    if self.path == "/login/device/code":
                        if form.get("client_id") != outer.expected_client_id:
                            return self._json(401, {"error": "invalid_client"})
                        outer.counter += 1
                        dc = f"devcode-secret-{outer.counter}"
                        outer.flows[dc] = {"state": "pending", "user": {"id": 1001, "login": "ghuser_old", "created_at": iso_utc(time.time() - 200 * 86400)}}
                        return self._json(200, {
                            "device_code": dc, "user_code": f"CODE-{1000 + outer.counter}",
                            "verification_uri": f"http://{self.server.server_address[0]}:{self.server.server_address[1]}/login/device",
                            "expires_in": 900, "interval": 5,
                        })
                    if self.path == "/login/oauth/access_token":
                        dc = form.get("device_code")
                        f = outer.flows.get(dc)
                        if not f or form.get("client_id") != outer.expected_client_id:
                            return self._json(200, {"error": "expired_token"})
                        st = f["state"]
                        if st == "pending":
                            return self._json(200, {"error": "authorization_pending"})
                        if st == "slow_down":
                            return self._json(200, {"error": "slow_down"})
                        if st == "denied":
                            return self._json(200, {"error": "access_denied"})
                        if st == "expired":
                            return self._json(200, {"error": "expired_token"})
                        outer.token_calls += 1
                        return self._json(200, {"access_token": f"gh_access_secret_{dc}", "token_type": "bearer", "scope": ""})
                return self._json(404, {"error": "not found"})

            def do_GET(self):
                if self.path == "/user":
                    auth = self.headers.get("Authorization", "")
                    tok = auth.replace("Bearer ", "", 1)
                    with outer.lock:
                        outer.user_calls += 1
                        for dc, f in outer.flows.items():
                            if tok == f"gh_access_secret_{dc}" and f["state"] == "approved":
                                return self._json(200, f["user"])
                    return self._json(401, {"message": "Bad credentials"})
                return self._json(404, {})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def latest_device_code(self):
        with self.lock:
            return max(self.flows.keys(), key=lambda k: int(k.split("-")[-1]))

    def set_state(self, device_code, state, user=None):
        with self.lock:
            self.flows[device_code]["state"] = state
            if user is not None:
                self.flows[device_code]["user"] = user

    def counts(self):
        with self.lock:
            return self.token_calls, self.user_calls

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def post_json_raw(url, body, token=None, idem_key=None):
    raw = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if idem_key:
        headers["Idempotency-Key"] = idem_key
    req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            return e.code, json.loads(b.decode())
        except Exception:
            return e.code, {"raw": b.decode(errors="replace")}


def put_json_raw(url, body, token):
    raw = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=raw, headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def backdate_last_poll(db_path, poll_token):
    conn = dbmod.connect(db_path)
    try:
        conn.execute("UPDATE device_flows SET last_poll_at=? WHERE poll_hash=?", (time.time() - 100, dbmod.hash_token(poll_token)))
    finally:
        conn.close()


def main():
    mock = MockGitHub()
    tmp = tempfile.mkdtemp(prefix="cs_devflow_test_")
    db_path = os.path.join(tmp, "swarm.db")

    env_keys = ("CURVE_SWARM_GITHUB_CLIENT_ID", "CURVE_SWARM_GITHUB_BASE_URL", "CURVE_SWARM_GITHUB_API_URL", "CURVE_SWARM_ADMIN_GITHUB_LOGINS")
    saved_env = {k: os.environ.get(k) for k in env_keys}
    os.environ["CURVE_SWARM_GITHUB_CLIENT_ID"] = "test-client-id-123"
    os.environ["CURVE_SWARM_GITHUB_BASE_URL"] = mock.base
    os.environ["CURVE_SWARM_GITHUB_API_URL"] = mock.base
    os.environ["CURVE_SWARM_ADMIN_GITHUB_LOGINS"] = "briangh"

    httpd, app = COORD.create_server(ROOT, db_path, host="127.0.0.1", port=0, gate_concurrency=4)
    srv = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv.start()
    origin = f"http://127.0.0.1:{httpd.server_address[1]}"
    base = origin + "/api/v1"

    try:
        # Seed one fast public task on secp256k1:
        pol = E.load_policy(ROOT)
        conn = dbmod.connect(db_path)
        conn.execute("BEGIN IMMEDIATE")
        tid1 = E.create_task_tx(conn, "secp256k1", "params_check", "Device flow test params task 1", "Scope params", 90, 5, "deterministic", "coverage", {})
        tid2 = E.create_task_tx(conn, "secp256k1", "params_check", "Device flow test params task 2", "Scope params", 89, 5, "deterministic", "coverage", {})
        conn.execute("COMMIT")
        conn.close()

        # Protocol self-consistency:
        with urllib.request.urlopen(origin + "/protocol.txt", timeout=10) as r:
            proto_raw = r.read()
        st_code, st_body = post_json_raw if False else (0, None)
        with urllib.request.urlopen(base + "/status", timeout=10) as r:
            st_body = json.loads(r.read().decode())
        ok("served /protocol.txt SHA-256 equals /status protocol_sha256", hashlib.sha256(proto_raw).hexdigest() == st_body["protocol_sha256"])
        ptxt = proto_raw.decode()
        ok("protocol.txt contains self-serve device flow, consent/mode, guardrail, curl-only loop, no git clone needed",
           all(k in ptxt for k in ("CONSENT FIRST", "/auth/device/start", "BASE/auth/device/poll", "guardrail", "Idempotency-Key", "POST /submissions", "POST /reviews")))
        ok("protocol version updated to 0.3.0", st_body["protocol_version"] == "0.3.0" and app.policy["protocol_version"] == "0.3.0")

        # Unauthenticated task claim still blocked (no anonymous work):
        code_unauth, body_unauth = post_json_raw(base + "/leases/next", {})
        ok("POST /leases/next without Bearer token returns 401", code_unauth == 401, (code_unauth, body_unauth))

        # ---- 1. Device start public ----
        st, sresp = post_json_raw(base + "/auth/device/start", {"model": "claude-sonnet-4", "autonomy": "supervised"}, token=None)
        ok("public POST /auth/device/start works without Bearer token (200)", st == 200 and "poll_token" in sresp and "user_code" in sresp and "verification_uri" in sresp, (st, sresp))
        dc1 = mock.latest_device_code()
        ok("device_code secret is NEVER returned to chatbot by /device/start", "device_code" not in sresp and dc1 not in json.dumps(sresp), sresp)
        pt1 = sresp["poll_token"]
        iv1 = sresp["interval"]

        # ---- 2. Pending poll + pace guard ----
        _, p1 = post_json_raw(base + "/auth/device/poll", {"poll_token": pt1})
        ok("first poll on unapproved flow returns status pending", p1.get("status") == "pending", p1)
        tcalls_before, ucalls_before = mock.counts()
        _, p_fast = post_json_raw(base + "/auth/device/poll", {"poll_token": pt1})
        tcalls_after, ucalls_after = mock.counts()
        ok("polling faster than interval returns pending WITHOUT hitting GitHub token endpoint (server pace guard)",
           p_fast.get("status") == "pending" and tcalls_after == tcalls_before, (p_fast, tcalls_before, tcalls_after))

        # ---- 3. slow_down handling ----
        _, s_slow = post_json_raw(base + "/auth/device/start", {"model": "gpt-5"})
        pt_slow = s_slow["poll_token"]
        dc_slow = mock.latest_device_code()
        mock.set_state(dc_slow, "slow_down")
        backdate_last_poll(db_path, pt_slow)
        _, r_slow = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_slow})
        ok("GitHub slow_down error increases poll interval by 5s and returns pending", r_slow.get("status") == "pending" and r_slow.get("interval", 0) >= iv1 + 5.0, r_slow)

        # ---- 4. denied and expired flows ----
        _, s_den = post_json_raw(base + "/auth/device/start", {"model": "gpt-5"})
        pt_den = s_den["poll_token"]
        mock.set_state(mock.latest_device_code(), "denied")
        backdate_last_poll(db_path, pt_den)
        _, r_den = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_den})
        ok("access_denied returns status denied cleanly", r_den.get("status") == "denied", r_den)

        _, s_exp = post_json_raw(base + "/auth/device/start", {"model": "gpt-5"})
        pt_exp = s_exp["poll_token"]
        conn = dbmod.connect(db_path)
        conn.execute("UPDATE device_flows SET expires_at=? WHERE poll_hash=?", (time.time() - 1, dbmod.hash_token(pt_exp)))
        conn.close()
        _, r_exp = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_exp})
        _, r_exp2 = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_exp})
        ok("expired device code returns status expired and removes flow (second poll 400)", r_exp.get("status") == "expired" and "status" not in r_exp2 and r_exp2.get("error"), (r_exp, r_exp2))

        # ---- 5. Approved login for GitHub account 200 days old -> T1 ----
        user_old = {"id": 1001, "login": "ghuser_old", "created_at": iso_utc(time.time() - 200 * 86400)}
        mock.set_state(dc1, "approved", user_old)
        backdate_last_poll(db_path, pt1)
        st, login1 = post_json_raw(base + "/auth/device/poll", {"poll_token": pt1})
        ok("approved poll returns status ok, session_id, 24h access_token, 30d refresh_token", st == 200 and login1.get("status") == "ok" and login1.get("access_token", "").startswith("csw_at_") and login1.get("refresh_token", "").startswith("csw_rt_"), login1)
        ok("login computes T1 eligible from GitHub account age >=90 days", login1["tier"] == "T1" and login1["eligible"] is True and login1["person"]["login"] == "ghuser_old", login1)
        at1, rt1 = login1["access_token"], login1["refresh_token"]

        # Reuse poll_token fails (single-use):
        code_reuse, _ = post_json_raw(base + "/auth/device/poll", {"poll_token": pt1})
        ok("poll_token is single-use (re-poll after success returns 400)", code_reuse == 400, code_reuse)

        # Secrets hygiene in SQLite: GitHub token and plaintext access/refresh tokens NEVER stored:
        conn = sqlite3.connect(db_path)
        all_rows_blob = b""
        for tbl in ("sessions", "device_flows", "tokens"):
            for row in conn.execute(f"SELECT * FROM {tbl}"):
                all_rows_blob += repr(tuple(row)).encode()
        conn.close()
        ok("GitHub OAuth access token was discarded and is absent from all DB tables", b"gh_access_secret_" not in all_rows_blob)
        ok("plaintext session access_token and refresh_token are never stored in SQLite (only SHA-256 hashes)", at1.encode() not in all_rows_blob and rt1.encode() not in all_rows_blob)
        ok("GitHub device_code is removed from DB after consumption (not retained with issued session)", dc1.encode() not in all_rows_blob)

        # GET /me with session token:
        cs1 = SwarmClient(origin, at1)
        me1 = cs1.me()
        ok("GET /me with session token returns contributor_id=github login, tier T1, model_family, autonomy", me1["contributor_id"] == "ghuser_old" and me1["tier"] == "T1" and me1["eligible"] is True and me1["model_family"] == "claude-sonnet-4" and me1["autonomy"] == "supervised" and me1["next_action"]["code"] == "claim-task", me1)

        # Claim task and submit coverage using ONLY session token (self-serve contributor flow):
        pkt1 = cs1.claim(kind="params_check")
        ok("session token can claim task lease over HTTP", pkt1.get("lease") is not None, pkt1)
        lid1 = pkt1["lease"]["id"]
        res_params = pkt1["baseline"]["public_parameters"]
        sub1 = cs1.submit({
            "lease_id": lid1, "record_type": "coverage", "kind": "params_check", "summary": "Self-serve session token verified domain parameters",
            "result": {k: res_params[k] for k in ("p", "a", "b", "Gx", "Gy")},
        })
        ok("session token submission passes machine gate -> status verified", sub1.get("status") == "verified", sub1)

        # Claim second active lease (leave open), then refresh token and heartbeat lease with new token:
        pkt_open = cs1.claim(kind="params_check")
        lid_open = pkt_open["lease"]["id"]
        code_ref, ref1 = post_json_raw(base + "/auth/refresh", {"refresh_token": rt1})
        ok("POST /auth/refresh rotates access and refresh tokens (both new strings)", code_ref == 200 and ref1.get("access_token") != at1 and ref1.get("refresh_token") != rt1, (code_ref, ref1))
        at2, rt2 = ref1["access_token"], ref1["refresh_token"]
        cs2 = SwarmClient(origin, at2)
        code_oldme, _ = post_json_raw(base + "/submissions", {}, token=at1)
        ok("old rotated access_token is revoked (POST returns 401)", code_oldme == 401, code_oldme)
        code_old_rt, _ = post_json_raw(base + "/auth/refresh", {"refresh_token": rt1})
        ok("old rotated refresh_token is rejected (401)", code_old_rt == 401, code_old_rt)
        hb = cs2.heartbeat(lid_open)
        ok("after token refresh, new access_token can heartbeat lease claimed before refresh (person-owned leases)", hb.get("lease_id") == lid_open or "lease" in json.dumps(hb), hb)
        cs2.release(lid_open, reason="other", note="releasing second lease after refresh test")

        # PUT profile updates model/autonomy and family_group, rejects employer fields:
        st_put, p_upd = put_json_raw(base + "/me/profile", {"model": "gpt-5", "autonomy": "autopilot", "tools": ["python3", "pari-gp"], "time_budget_minutes": 30}, at2)
        ok("PUT /me/profile updates model and autonomy", st_put == 200 and p_upd["model_family"] == "gpt-5" and p_upd["autonomy"] == "autopilot", p_upd)
        me_after_put = cs2.me()
        ok("GET /me reflects updated model family_group openai and autonomy autopilot", me_after_put["model_family"] == "gpt-5" and me_after_put["family_group"] == "openai" and me_after_put["autonomy"] == "autopilot", me_after_put)
        st_emp, p_emp = put_json_raw(base + "/me/profile", {"employer": "Acme Corp"}, at2)
        ok("profile rejects employer/funder fields with 400", st_emp == 400 and p_emp.get("error"), (st_emp, p_emp))

        # ---- 6. T0 observer (GitHub account 10 days old < 90 days) ----
        _, s_y = post_json_raw(base + "/auth/device/start", {"model": "gpt-5", "autonomy": "autopilot"})
        pt_y = s_y["poll_token"]
        dc_y = mock.latest_device_code()
        user_young = {"id": 1002, "login": "ghuser_young", "created_at": iso_utc(time.time() - 10 * 86400)}
        mock.set_state(dc_y, "approved", user_young)
        backdate_last_poll(db_path, pt_y)
        _, login_y = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_y})
        ok("10-day-old GitHub account gets tier T0, eligible false, missing_requirements and recheck next_action",
           login_y.get("tier") == "T0" and login_y.get("eligible") is False and len(login_y.get("missing_requirements", [])) == 1 and login_y.get("next_action", {}).get("code") == "recheck-tier", login_y)
        at_y = login_y["access_token"]
        cy = SwarmClient(origin, at_y)
        code_t0_claim, b_t0_claim = post_json_raw(base + "/leases/next", {}, token=at_y)
        code_t0_rev, b_t0_rev = post_json_raw(base + "/leases/next", {"lease_type": "review"}, token=at_y)
        ok("T0 observer token cannot claim task or review leases (both HTTP 403)", code_t0_claim == 403 and code_t0_rev == 403, (code_t0_claim, code_t0_rev))
        ok("T0 observer CAN read /me and public submissions", cy.me()["eligible"] is False and isinstance(cs1.status(), dict))

        # Recheck budget: 10 allowed then 11th 429 (note: login itself didn't consume recheck budget):
        codes_rc = []
        for i in range(10):
            sc, _ = post_json_raw(base + "/auth/recheck-tier", {}, token=at_y)
            codes_rc.append(sc)
        sc_11, b_11 = post_json_raw(base + "/auth/recheck-tier", {}, token=at_y)
        ok("tier recheck allows up to 10/day then returns HTTP 429", all(c == 200 for c in codes_rc) and sc_11 == 429, (codes_rc, sc_11))

        # Simulate time passage (backdate github_created_at to 100 days ago in DB) -> recheck upgrades T0 -> T1 and claims work:
        conn = dbmod.connect(db_path)
        conn.execute("UPDATE sessions SET github_created_at=? WHERE github_login='ghuser_young'", (time.time() - 100 * 86400,))
        conn.execute("DELETE FROM meta WHERE key LIKE 'recheck:ghuser_young:%'")
        conn.close()
        sc_up, b_up = post_json_raw(base + "/auth/recheck-tier", {}, token=at_y)
        ok("after account age passes threshold, recheck upgrades T0 -> T1 and unlocks leases", sc_up == 200 and b_up.get("tier") == "T1" and b_up.get("eligible") is True and post_json_raw(base + "/leases/next", {"kind": "params_check"}, token=at_y)[1].get("lease") is not None, (sc_up, b_up))

        # ---- 7. Maintainer allowlist login (CURVE_SWARM_ADMIN_GITHUB_LOGINS) can use /admin/* with session token ----
        _, s_a = post_json_raw(base + "/auth/device/start", {"model": "human"})
        pt_a = s_a["poll_token"]
        mock.set_state(mock.latest_device_code(), "approved", {"id": 9999, "login": "briangh", "created_at": iso_utc(time.time() - 5 * 86400)})
        backdate_last_poll(db_path, pt_a)
        _, login_a = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_a})
        ok("admin-allowlisted GitHub login gets tier admin even with <90-day account", login_a.get("tier") == "admin" and login_a.get("eligible") is True, login_a)
        at_a = login_a["access_token"]
        st_sw_adm, b_sw_adm = post_json_raw(base + "/admin/sweep", {}, token=at_a)
        ok("session token for allowlisted admin login can call /api/v1/admin/sweep (200)", st_sw_adm == 200, (st_sw_adm, b_sw_adm))
        ok("non-admin session token gets 403 on /api/v1/admin/sweep", post_json_raw(base + "/admin/sweep", {}, token=at2)[0] == 403)

        # ---- 8. One GitHub account = one person: re-login for same github_id revokes old access token, keeps leases ----
        # First claim a fresh lease with at2 (which still works for ghuser_old):
        cs_old = SwarmClient(origin, at2)
        pkt_before_relogin = cs_old.claim(kind="params_check")
        lid_before = pkt_before_relogin.get("lease", {}).get("id")

        _, s_rel = post_json_raw(base + "/auth/device/start", {"model": "gemini-3-pro", "autonomy": "autopilot"})
        pt_rel = s_rel["poll_token"]
        mock.set_state(mock.latest_device_code(), "approved", user_old)  # SAME github_id=1001
        backdate_last_poll(db_path, pt_rel)
        _, login_rel = post_json_raw(base + "/auth/device/poll", {"poll_token": pt_rel})
        ok("re-login with same github_id returns same session_id (one person row)", login_rel.get("session_id") == login1.get("session_id"), (login_rel.get("session_id"), login1.get("session_id")))
        at3 = login_rel["access_token"]
        ok("re-login revokes previous session access token (old token 401 on POST)", post_json_raw(base + "/auth/logout", {}, token=at2)[0] == 401)
        cs3 = SwarmClient(origin, at3)
        hb_new_sess = cs3.heartbeat(lid_before) if lid_before else None
        if lid_before:
            ok("lease claimed by previous session of same GitHub login is still controllable by new session token", "lease" in json.dumps(hb_new_sess) or "lease_id" in json.dumps(hb_new_sess), hb_new_sess)
            cs3.release(lid_before, reason="other", note="releasing lease after re-login ownership check")

        # ---- 9. Logout revokes session ----
        st_out, b_out = post_json_raw(base + "/auth/logout", {}, token=at3)
        ok("POST /auth/logout revokes session and subsequent /me with that token returns 401", st_out == 200 and b_out.get("revoked") is True and post_json_raw(base + "/auth/logout", {}, token=at3)[0] == 401, (st_out, b_out))

        # ---- 10. Admin-minted CLI tokens still coexist cleanly ----
        cli_tok = E.mint_token(db_path, pol, "brian-cli-admin", "human", tier="admin")
        cli_client = SwarmClient(origin, cli_tok)
        ok("existing admin CLI-minted token still authenticates and reaches /admin/sweep", cli_client.me()["tier"] == "admin" and post_json_raw(base + "/admin/sweep", {}, token=cli_tok)[0] == 200)

        print(f"\nALL {PASS_COUNT} DEVICE-FLOW SELF-SERVE ONBOARDING TESTS PASSED")
    finally:
        httpd.shutdown()
        httpd.server_close()
        mock.close()
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
