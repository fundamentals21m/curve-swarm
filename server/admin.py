"""Operator / admin CLI for the curve review swarm.

Examples:
  python3 -m server.admin --db state.db init --seed
  python3 -m server.admin --db state.db mint-token --contributor alice --model-family claude-opus --tier T1
  python3 -m server.admin --db state.db mint-token --contributor brian --model-family human --tier admin
  python3 -m server.admin --db state.db seed-tasks --baselines p521,bk383,bk511,secp256k1
  python3 -m server.admin --db state.db decide --admin-token <TOK> --submission F-000001 --outcome accepted --severity medium --note "Reviewed"
  python3 -m server.admin --db state.db intake --open false
  python3 -m server.admin --db state.db export-records --out-dir records_export

Tokens are printed ONCE to stdout and only SHA-256 hashes are stored in SQLite. Never write tokens into git.
"""
import argparse
import hashlib
import json
import os
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import db as dbmod
from server import engine as E


def export_records(db_path, root, out_dir, store=None):
    """Export all public records into a git-friendly directory tree of JSON and Markdown files."""
    store = store or E.BaselineStore(root)
    policy = E.load_policy(root)
    conn = dbmod.connect(db_path)
    try:
        for sub in ("tasks", "findings", "coverage", "reviews", "decisions", "graveyard", "leases"):
            os.makedirs(os.path.join(out_dir, sub), exist_ok=True)
        tasks = {}
        for r in conn.execute("SELECT * FROM tasks").fetchall():
            t = E._task_public(r)
            tasks[t["id"]] = t
            with open(os.path.join(out_dir, "tasks", f"{t['id']}.json"), "w") as f:
                json.dump(t, f, indent=2, sort_keys=True)
        subs = [dict(r) for r in conn.execute("SELECT * FROM submissions").fetchall()]
        exported_count = 0
        for s in subs:
            if s["status"] == "gate_failed":
                continue  # gate-failed attempts stay in coordinator DB/graveyard stats, not public finding files
            rec = E.public_submission_dict(conn, s)
            tid = s["id"]
            folder = "coverage" if s["record_type"] == "coverage" else "findings"
            target_file = os.path.join(out_dir, folder, f"{tid}.json")
            with open(target_file, "w") as f:
                json.dump(rec, f, indent=2, sort_keys=True)
            exported_count += 1
            if s["record_type"] == "finding":
                fobj = rec["payload"].get("finding", {})
                md = render_finding_markdown(rec, fobj, policy)
                with open(os.path.join(out_dir, "findings", f"{tid}.md"), "w") as f:
                    f.write(md)
        # Also record gate-failure statistics per status for transparency:
        fail_rows = conn.execute("SELECT id, task_id, target_id, contributor_id, model_family, summary, gate_json, created_at FROM submissions WHERE status='gate_failed'").fetchall()
        for r in fail_rows:
            d = dict(r)
            g = json.loads(d.pop("gate_json"))
            d["gate_errors"] = g.get("errors", [])
            with open(os.path.join(out_dir, "graveyard", f"{d['id']}.json"), "w") as f:
                json.dump(d, f, indent=2, sort_keys=True)
        for r in conn.execute("SELECT * FROM reviews").fetchall():
            with open(os.path.join(out_dir, "reviews", f"{r['id']}.json"), "w") as f:
                json.dump(dict(r), f, indent=2, sort_keys=True)
        for r in conn.execute("SELECT * FROM decisions").fetchall():
            with open(os.path.join(out_dir, "decisions", f"{r['id']}.json"), "w") as f:
                json.dump(dict(r), f, indent=2, sort_keys=True)
    finally:
        conn.close()

    # Write SHA-256 manifest of exported records for tamper evidence:
    hashes = {}
    for root_d, _, files in os.walk(out_dir):
        for fn in sorted(files):
            if fn == "EXPORT-MANIFEST.json":
                continue
            fp = os.path.join(root_d, fn)
            rel = os.path.relpath(fp, out_dir)
            hashes[rel] = hashlib.sha256(open(fp, "rb").read()).hexdigest()
    manifest = {"created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "record_count": exported_count, "sha256": hashes}
    with open(os.path.join(out_dir, "EXPORT-MANIFEST.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    return manifest


def render_finding_markdown(rec, fobj, policy):
    sev = rec["decided_severity"] or rec.get("claimed_severity")
    lines = [
        f"# {fobj.get('title', rec.get('summary', ''))}",
        "",
        f"- Record ID: `{rec['id']}` (status: `{rec['status']}`, claimed severity: `{rec.get('claimed_severity')}`, verified/decided severity: `{sev}`)",
        f"- Baseline: `{rec['target_id']}` · Gate witness verified: `{rec['gate'].get('witness_verified')}` · Duplicate of: `{rec.get('dedup_of') or 'none'}`",
        "",
        fobj.get("body_md", ""),
        "",
    ]
    return "\n".join(lines)


def run_backup(db_path, dest_path):
    """Consistent online backup using SQLite's backup API (works while coordinator is live in WAL mode)."""
    import sqlite3
    if os.path.abspath(db_path) == os.path.abspath(dest_path):
        raise SystemExit("backup destination must differ from source DB path")
    src = sqlite3.connect(db_path, timeout=30)
    try:
        dst = sqlite3.connect(dest_path)
        try:
            src.backup(dst)
            cnt = dst.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
        finally:
            dst.close()
    finally:
        src.close()
    return {"backup_created": os.path.abspath(dest_path), "submissions_in_backup": cnt}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Curve review swarm admin CLI")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--db", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--seed", action="store_true", help="Also seed tasks from public baselines")

    p_mint = sub.add_parser("mint-token")
    p_mint.add_argument("--contributor", required=True)
    p_mint.add_argument("--model-family", required=True, help="e.g. claude-opus-4, gpt-5, gemini-3, human, deterministic")
    p_mint.add_argument("--tier", default="T1", choices=["T0", "T1", "T2", "admin"])
    p_mint.add_argument("--label", default="")

    p_revoke = sub.add_parser("revoke-token")
    p_revoke.add_argument("--token", required=True)

    p_seed = sub.add_parser("seed-tasks")
    p_seed.add_argument("--baselines", default=None, help="Comma-separated baseline IDs (default: public_announce baselines)")

    p_add = sub.add_parser("add-task")
    p_add.add_argument("--target", required=True)
    p_add.add_argument("--kind", required=True)
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--scope", required=True)
    p_add.add_argument("--priority", type=int, default=80)
    p_add.add_argument("--slots", type=int, default=1)
    p_add.add_argument("--track", default="hybrid")
    p_add.add_argument("--payload-json", default="{}")

    p_dec = sub.add_parser("decide")
    p_dec.add_argument("--admin-token", required=True)
    p_dec.add_argument("--submission", required=True)
    p_dec.add_argument("--outcome", required=True, choices=["accepted", "refuted", "duplicate", "rescoped", "veto", "reopen"])
    p_dec.add_argument("--severity", default=None)
    p_dec.add_argument("--duplicate-of", default=None)
    p_dec.add_argument("--note", default="")

    p_int = sub.add_parser("intake")
    p_int.add_argument("--open", required=True, choices=["true", "false"])

    p_sw = sub.add_parser("sweep")

    p_exp = sub.add_parser("export-records")
    p_exp.add_argument("--out-dir", required=True)

    p_bak = sub.add_parser("backup", help="Online SQLite backup via backup API (safe while coordinator runs)")
    p_bak.add_argument("--out", required=True, help="Destination .db file path")

    args = ap.parse_args(argv)
    policy = E.load_policy(args.root)
    dbmod.init_db(args.db)

    if args.cmd == "init":
        out = {"db": args.db, "initialized": True}
        if args.seed:
            out["seeded_tasks"] = len(E.seed_tasks_from_baselines(args.db, args.root, policy=policy))
        print(json.dumps(out))
        return 0

    if args.cmd == "mint-token":
        tok = E.mint_token(args.db, policy, args.contributor, args.model_family, tier=args.tier, label=args.label)
        print(json.dumps({"token": tok, "contributor_id": args.contributor, "tier": args.tier, "note": "Save this token now; only its SHA-256 is stored."}))
        return 0

    if args.cmd == "revoke-token":
        E.revoke_token(args.db, args.token)
        print(json.dumps({"revoked": True}))
        return 0

    if args.cmd == "seed-tasks":
        bids = args.baselines.split(",") if args.baselines else None
        ids = E.seed_tasks_from_baselines(args.db, args.root, baseline_ids=bids, policy=policy)
        print(json.dumps({"seeded_tasks": len(ids), "ids": ids[:20]}))
        return 0

    if args.cmd == "add-task":
        conn = dbmod.connect(args.db)
        try:
            conn.execute("BEGIN IMMEDIATE")
            tid = E.create_task_tx(conn, args.target, args.kind, args.title, args.scope, args.priority, args.slots, args.track, "coverage", json.loads(args.payload_json))
            conn.execute("COMMIT")
        finally:
            conn.close()
        print(json.dumps({"task_id": tid}))
        return 0

    if args.cmd == "decide":
        th = dbmod.hash_token(args.admin_token)
        conn = dbmod.connect(args.db)
        try:
            admin_row = dbmod.token_from_hash(conn, th)
        finally:
            conn.close()
        if not admin_row:
            raise SystemExit("admin token invalid or revoked")
        res = E.apply_admin_decision(args.db, policy, admin_row, {
            "submission_id": args.submission, "outcome": args.outcome, "severity": args.severity,
            "duplicate_of": args.duplicate_of, "note": args.note,
        })
        print(json.dumps(res))
        return 0

    if args.cmd == "intake":
        conn = dbmod.connect(args.db)
        try:
            dbmod.set_meta(conn, "intake_open", "1" if args.open == "true" else "0")
        finally:
            conn.close()
        print(json.dumps({"intake_open": args.open == "true"}))
        return 0

    if args.cmd == "sweep":
        print(json.dumps({"released": E.sweep_leases(args.db, policy)}))
        return 0

    if args.cmd == "export-records":
        mf = export_records(args.db, args.root, args.out_dir)
        print(json.dumps({"exported_records": mf["record_count"], "out_dir": args.out_dir}))
        return 0

    if args.cmd == "backup":
        res = run_backup(args.db, args.out)
        print(json.dumps(res))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
