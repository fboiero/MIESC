#!/usr/bin/env python3
"""Victim-contract DeFiHackLabs benchmark: per-class recall with Wilson 95% CI.

Inputs (see docs/research/DEFIHACKLABS_VICTIM_BENCHMARK.md):
  benchmarks/ground_truth/defihacklabs_victim_labels.json   hand labels (root-cause class)
  benchmarks/datasets/defihacklabs_victims/<DHL-id>/...      verified victim sources, built with
      python benchmarks/build_datasets.py --defihacklabs-victims   (needs ETHERSCAN_API_KEY)

Usage:
    python benchmarks/defihacklabs_victim_eval.py --out benchmarks/results/defihacklabs_victims.json
    python benchmarks/defihacklabs_victim_eval.py --findings scan_findings.json   # score pre-computed scans

A victim counts as *evaluable* only if its source was downloaded; labels without
source are reported as `no_source` and excluded from the recall denominator.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmarks"))
from evaluate_exploits import classify_finding, wilson_ci  # noqa: E402

LABELS = ROOT / "benchmarks" / "ground_truth" / "defihacklabs_victim_labels.json"
SOURCES = ROOT / "benchmarks" / "datasets" / "defihacklabs_victims"

# label class -> finding categories (evaluate_exploits.classify_finding) that count as a hit
CLASS_MATCH = {
    "access_control": {"access_control", "delegatecall", "selfdestruct"},
    "reentrancy": {"reentrancy"},
    "price_oracle_manipulation": {"oracle_manipulation", "flash_loan"},
    "input_validation": {"unchecked_calls", "delegatecall", "access_control"},
    "arithmetic_rounding": {"arithmetic"},
    "business_logic": set(),  # no static category maps to protocol-specific logic
}


def is_hit(label_class: str, finding_categories: set) -> bool:
    return bool(CLASS_MATCH.get(label_class, set()) & finding_categories)


def categories(findings: list) -> set:
    cats = {classify_finding(f) for f in findings}
    cats.discard(None)
    cats.discard("other")
    return cats


def per_class_recall(rows: list) -> dict:
    """rows: dicts with `class` and `status` in {hit, miss, no_source}. Returns per-class stats."""
    out = {}
    for cls in sorted({r["class"] for r in rows}):
        sub = [r for r in rows if r["class"] == cls]
        ev = [r for r in sub if r["status"] != "no_source"]
        hits = sum(r["status"] == "hit" for r in ev)
        lo, hi = wilson_ci(hits, len(ev))
        out[cls] = {"labeled": len(sub), "evaluable": len(ev), "hits": hits,
                    "recall": round(hits / len(ev), 4) if ev else None,
                    "wilson95": [lo, hi]}
    return out


def scan_victim(vdir: Path) -> list:
    from evaluate_exploits import run_miesc_on_file
    findings = []
    for sol in sorted(vdir.rglob("*.sol")):
        findings.extend(run_miesc_on_file(sol))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", help="write JSON results here")
    ap.add_argument("--findings", help="JSON {label_id: [finding, ...]} instead of scanning")
    args = ap.parse_args()

    meta = json.loads(LABELS.read_text())
    precomputed = json.loads(Path(args.findings).read_text()) if args.findings else None
    rows = []
    for lab in meta["labels"]:
        vdir = SOURCES / lab["id"]
        if precomputed is not None:
            findings = precomputed.get(lab["id"])
        else:
            findings = scan_victim(vdir) if vdir.exists() and any(vdir.rglob("*.sol")) else None
        if findings is None:
            rows.append({**lab, "status": "no_source"})
            continue
        cats = categories(findings)
        rows.append({**lab, "status": "hit" if is_hit(lab["class"], cats) else "miss",
                     "categories": sorted(cats)})

    result = {"defihacklabs_commit": meta["defihacklabs_commit"],
              "per_class": per_class_recall(rows), "rows": rows}
    ev = [r for r in rows if r["status"] != "no_source"]
    hits = sum(r["status"] == "hit" for r in ev)
    result["overall"] = {"evaluable": len(ev), "hits": hits,
                         "wilson95": list(wilson_ci(hits, len(ev)))}
    print(json.dumps({"overall": result["overall"], "per_class": result["per_class"]}, indent=1))
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
