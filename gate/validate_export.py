"""Offline / CI validator for exported record directories (PR-based review mode).

Re-checks:
  - EXPORT-MANIFEST.json SHA-256 hashes match every file on disk (tamper evidence)
  - Every exported finding's `baseline_hash` matches its pinned baseline manifest in this checkout
  - Every machine-verifiable math witness re-verifies via `verify_witness`
  - Plain-writing and pin line-range checks still pass on exported finding text

Usage (in a GitHub Action or locally):
  python3 gate/validate_export.py --root . --records-dir records_export
"""
import argparse
import hashlib
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gate import mathlib as m
from gate.verifiers import verify_witness, verify_pins, verify_plain_writing


def validate_exported_records(root, records_dir):
    mf_path = os.path.join(records_dir, "EXPORT-MANIFEST.json")
    if not os.path.isfile(mf_path):
        return {"pass": False, "errors": ["missing EXPORT-MANIFEST.json in records dir"]}
    mf = json.load(open(mf_path))
    errors = []
    for rel, sha in mf.get("sha256", {}).items():
        fp = os.path.join(records_dir, rel)
        if not os.path.isfile(fp):
            errors.append(f"manifest lists missing file {rel}")
            continue
        actual = hashlib.sha256(open(fp, "rb").read()).hexdigest()
        if actual != sha:
            errors.append(f"sha256 mismatch for exported record {rel} (modified after export or by hand)")
    policy = json.load(open(os.path.join(root, "policy", "policy.json")))
    fdir = os.path.join(records_dir, "findings")
    checked_findings = 0
    if os.path.isdir(fdir):
        for fn in sorted(os.listdir(fdir)):
            if not fn.endswith(".json"):
                continue
            rec = json.load(open(os.path.join(fdir, fn)))
            bid = rec["target_id"]
            cand_dirs = [os.path.join(root, "baselines", bid)] + [
                os.path.join(p, bid) for p in os.environ.get("SWARM_EXTRA_BASELINES", "").split(":") if p.strip()
            ]
            bdir = next((p for p in cand_dirs if os.path.isdir(p)), cand_dirs[0])
            if not os.path.isdir(bdir):
                errors.append(f"{fn}: unknown baseline {bid}")
                continue
            manifest = json.load(open(os.path.join(bdir, "manifest.json")))
            pub = json.load(open(os.path.join(bdir, "public.json")))
            if rec.get("gate") is None or rec["payload"]["baseline_hash"] != manifest["baseline_hash"]:
                errors.append(f"{fn}: baseline_hash pin mismatch against current baseline manifest")
            fobj = rec["payload"].get("finding", {})
            errors.extend(f"{fn}: {e}" for e in verify_plain_writing(fobj.get("body_md", ""), fobj.get("title", ""), fobj.get("summary", ""), policy))
            if fobj.get("pins"):
                errors.extend(f"{fn}: {e}" for e in verify_pins(fobj["pins"], bdir, manifest, policy))
            if fobj.get("witness_type") and rec.get("status") in ("accepted", "rescoped", "quorum_pending_badge"):
                gt_path = os.path.join(bdir, "ground_truth.json")
                ground = json.load(open(gt_path)) if os.path.isfile(gt_path) else {}
                wok, werrs, _, _ = verify_witness(fobj["witness_type"], dict(fobj.get("witness") or {}, _pins=fobj.get("pins") or []), pub, ground, policy, baseline_dir=bdir, manifest=manifest)
                if not wok:
                    errors.append(f"{fn}: witness failed re-verification: {werrs[:2]}")
            checked_findings += 1
    return {"pass": not errors, "checked_finding_files": checked_findings, "errors": errors[:50]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--records-dir", required=True)
    args = ap.parse_args()
    res = validate_exported_records(args.root, args.records_dir)
    print(json.dumps(res, indent=2))
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
