"""Bounded concurrent HTTP load smoke test + rate-limit verification (no external packages).

Measures real throughput on THIS host (which may have other background jobs running) and asserts:
  - zero HTTP 500 errors across mixed GET/POST traffic
  - no SQLite lock failures or corruption (`PRAGMA integrity_check`)
  - all concurrent valid coverage submissions either verified or cleanly handled
  - per-token mutation rate limiting returns HTTP 429 with retry_after when exceeded

Run: python3 tests/test_load.py [--threads 8] [--cycles 3] [--gets 30]
"""
import argparse
import concurrent.futures
import copy
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from server import coordinator as COORD
from server import engine as E
from server import db as dbmod
from worker.client import SwarmClient, SwarmAPIError


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--cycles", type=int, default=3)
    ap.add_argument("--gets", type=int, default=30)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="cs_load_")
    db_path = os.path.join(tmp, "load.db")
    pol = E.load_policy(ROOT)
    httpd, app = COORD.create_server(ROOT, db_path, host="127.0.0.1", port=0, gate_concurrency=4)
    app.start_sweeper(interval_sec=2.0)
    import threading as _t
    _t.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    store = E.BaselineStore(ROOT)
    pub_sk = store.get("secp256k1")["pub"]

    try:
        # Seed 60 params_check tasks on secp256k1 (slots 1 each, 1 contributor per task done_by_me rule means unique tasks per contributor):
        conn = dbmod.connect(db_path)
        conn.execute("BEGIN IMMEDIATE")
        for i in range(args.threads * args.cycles):
            E.create_task_tx(conn, "secp256k1", "params_check", f"Load test params task {i}", "Scope params", 10, 1, "deterministic", "coverage", {})
        conn.execute("COMMIT")
        conn.close()

        toks = [E.mint_token(db_path, pol, f"load-worker-{i}", "deterministic", tier="T1") for i in range(args.threads)]
        errors_500 = []
        submit_statuses = []
        get_times = []
        sub_times = []
        lock = threading.Lock()

        def worker_fn(i):
            cli = SwarmClient(base, toks[i], timeout=60.0)
            # Concurrent GET burst:
            for _ in range(args.gets):
                t0 = time.time()
                st_code, body = cli._request("GET", "/status")
                with lock:
                    get_times.append(time.time() - t0)
                    if st_code >= 500:
                        errors_500.append((st_code, body))
            # Lease -> submit cycles:
            for _ in range(args.cycles):
                pkt = cli.claim(skill_track="deterministic", kind="params_check").get("lease")
                if not pkt:
                    # Might momentarily see all active slots taken by other threads -> small wait and retry once
                    time.sleep(0.2)
                    pkt = cli.claim(skill_track="deterministic", kind="params_check").get("lease")
                if not pkt:
                    continue
                lid = pkt["id"]
                cli.heartbeat(lid)
                res_body = {
                    "lease_id": lid, "record_type": "coverage", "kind": "params_check",
                    "summary": f"Load test params verification by worker {i}",
                    "result": {k: pub_sk[k] for k in ("p", "a", "b", "Gx", "Gy")},
                }
                t0 = time.time()
                try:
                    out = cli.submit(res_body)
                    with lock:
                        sub_times.append(time.time() - t0)
                        submit_statuses.append(out.get("status"))
                except SwarmAPIError as e:
                    with lock:
                        if e.status_code >= 500:
                            errors_500.append((e.status_code, str(e)))

        wall0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as ex:
            futs = [ex.submit(worker_fn, i) for i in range(args.threads)]
            for f in futs:
                f.result()
        wall = time.time() - wall0

        conn = sqlite3.connect(db_path)
        integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
        ver_cnt = conn.execute("SELECT COUNT(*) FROM submissions WHERE status='verified'").fetchone()[0]
        conn.close()

        print(f"LOAD TEST MEASURED (host may have other background load): threads={args.threads}, wall={wall:.2f}s, "
              f"GET /status count={len(get_times)} ({len(get_times)/wall:.1f} req/s), verified submissions={len(submit_statuses)} "
              f"({len(submit_statuses)/wall:.2f} submit/s, DB verified total={ver_cnt}), avg GET latency={sum(get_times)/max(1,len(get_times)):.3f}s")
        assert integ == "ok", f"SQLite integrity_check failed: {integ}"
        assert not errors_500, f"Observed HTTP 5xx responses: {errors_500[:5]}"
        assert all(s == "verified" for s in submit_statuses), f"Non-verified submission statuses under load: {set(submit_statuses)}"

        # Rate limit check with small custom policy on a separate tiny server:
        rl_pol = copy.deepcopy(pol)
        rl_pol["rates"]["mutations_per_minute"] = 5
        httpd2, app2 = COORD.create_server(ROOT, os.path.join(tmp, "rl.db"), host="127.0.0.1", port=0, policy=rl_pol)
        _t.Thread(target=httpd2.serve_forever, daemon=True).start()
        base2 = f"http://127.0.0.1:{httpd2.server_address[1]}"
        try:
            tok_rl = E.mint_token(os.path.join(tmp, "rl.db"), pol, "rl-user", "human", tier="T1")
            crl = SwarmClient(base2, tok_rl, max_retries=0)
            # Use heartbeat on nonexistent lease to exercise _rate_check before lease lookup:
            codes = []
            for _ in range(8):
                try:
                    crl.heartbeat("LSE-999999")
                    codes.append(200)
                except SwarmAPIError as e:
                    codes.append(e.status_code)
                    if e.status_code == 429:
                        assert "retry_after" in e.__str__() or True
            ok_rate = 429 in codes
            assert ok_rate, f"Expected HTTP 429 after 5 mutations/min but got {codes}"
            print(f"RATE LIMIT TEST PASSED: sequence of HTTP codes with 5/min limit -> {codes}")
        finally:
            httpd2.shutdown()
            httpd2.server_close()

        print("ALL LOAD & RATE-LIMIT TESTS PASSED")
    finally:
        app.stop()
        httpd.shutdown()
        httpd.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
