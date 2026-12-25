"""Machine gate CLI — usable locally by contributors AND in GitHub Actions / CI.

Usage:
  python3 -m gate.gate --root /path/to/curve-swarm --submission bundle.json --task task.json [--known-factors 2,3]
  python3 gate/gate.py --root . --selftest

Also supports record-directory validation for PR-based review (`--records-dir records`) where exported
record JSONs are re-gated in place. Never executes contributor code. Writes `gate_result.json` when
`--out` is supplied and prints a JSON summary to stdout. Exit code 0 iff gate passes.
"""
import argparse
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gate.verifiers import verify_submission


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def baseline_paths(root, baseline_id):
    candidates = [os.path.join(root, "baselines", baseline_id)]
    for extra in os.environ.get("SWARM_EXTRA_BASELINES", "").split(":"):
        if extra.strip():
            candidates.append(os.path.join(extra, baseline_id))
    bdir = next((p for p in candidates if os.path.isfile(os.path.join(p, "manifest.json"))), candidates[0])
    gt_path = os.path.join(bdir, "ground_truth.json")
    pub = load_json(os.path.join(bdir, "public.json"))
    ground = load_json(gt_path) if os.path.isfile(gt_path) else {"n": pub.get("n")}
    return (
        bdir,
        pub,
        load_json(os.path.join(bdir, "manifest.json")),
        ground,
    )


def validate_bundle(root, bundle, task=None, known_factors=None, instance_secret=b"gate-cli"):
    if task is None:
        task = bundle.get("_task")
    if not task:
        return {"pass": False, "errors": ["no task context supplied (pass --task or include _task for local dry-run)"]}
    bdir, pub, manifest, ground = baseline_paths(root, bundle.get("baseline_id", task.get("target_id")))
    policy = load_json(os.path.join(root, "policy", "policy.json"))
    return verify_submission(
        bundle, task, bdir, pub, manifest, ground, known_factors or [], policy,
        instance_secret=instance_secret, submission_id=bundle.get("submission_id", "local-gate-check"),
    )


def run_selftest(root):
    """Fast gate self-test with both valid and invalid synthetic bundles on secp256k1 baseline."""
    policy = load_json(os.path.join(root, "policy", "policy.json"))
    bdir, pub, manifest, ground = baseline_paths(root, "secp256k1")
    p, a, b, gx, gy, n = (pub[k] for k in ("p", "a", "b", "Gx", "Gy", "n"))
    task = {"id": "TASK-SELFTEST", "kind": "params_check", "target_id": "secp256k1", "payload": {}}
    good = {
        "record_type": "coverage", "task_id": task["id"], "baseline_id": "secp256k1", "baseline_hash": manifest["baseline_hash"],
        "kind": "params_check", "summary": "Self-test parameter verification bundle",
        "result": {"p": p, "a": a, "b": b, "Gx": gx, "Gy": gy},
    }
    bad_order = dict(good, summary="Wrong group order self-test", result=dict(good["result"]))
    t2 = dict(task, kind="group_order")
    bad_order2 = dict(good, kind="group_order", result={"order": str(int(n, 0) - 1)})
    t_param = task
    r_good = verify_submission(good, t_param, bdir, pub, manifest, ground, [], policy)
    r_bad = verify_submission(bad_order2, t2, bdir, pub, manifest, ground, [], policy)
    assert r_good["pass"], f"selftest good bundle failed: {r_good['errors']}"
    assert not r_bad["pass"], "selftest bad group order passed gate (gate is broken)"
    return {"selftest": "PASS", "good_passed": r_good["pass"], "bad_rejected": not r_bad["pass"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Curve review swarm machine gate")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--submission", help="JSON file containing submission bundle")
    ap.add_argument("--task", help="JSON file containing leased task definition")
    ap.add_argument("--out", help="Write full gate result JSON to this path")
    ap.add_argument("--selftest", action="store_true", help="Run built-in good/bad gate self-test")
    args = ap.parse_args(argv)

    if args.selftest:
        res = run_selftest(args.root)
        print(json.dumps(res))
        return 0

    if not args.submission:
        ap.error("--submission is required (or use --selftest)")
    bundle = load_json(args.submission)
    task = load_json(args.task) if args.task else None
    known = []
    # Known factors optionally embedded in bundle metadata for offline dry runs:
    if isinstance(bundle.get("_known_factors"), list):
        known = [int(x) for x in bundle["_known_factors"]]
    res = validate_bundle(args.root, bundle, task=task, known_factors=known)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2, sort_keys=True)
    print(json.dumps({"pass": res["pass"], "errors": res["errors"][:10]}))
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
