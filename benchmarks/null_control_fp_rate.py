#!/usr/bin/env python3
"""Null-control: HIGH/CRITICAL false-positive rate on a clean corpus.

Runs the built-in SmartBugs detector engine (offline, no external tools) over
contracts that are known to be clean (audited production code and hand-written
safe examples) and reports how many contain at least one HIGH/CRITICAL finding.
Every such finding is a false positive by construction.

Usage:
    python benchmarks/null_control_fp_rate.py                 # report
    python benchmarks/null_control_fp_rate.py --write-baseline
    python benchmarks/null_control_fp_rate.py --check         # exit 1 on regression
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from miesc.detectors.smartbugs_detectors import SmartBugsDetectorEngine  # noqa: E402

BASELINE = Path(__file__).parent / "null_control" / "fp_baseline.json"
HIGH_SEVERITIES = {"high", "critical"}

# Clean corpus: globs relative to the repo root.
CORPUS_GLOBS = [
    "benchmarks/real_projects/**/*.sol",
    "examples/contracts/SafeCounter.sol",
    "examples/economic-invariants/SafeVault.sol",
    "examples/contracts/polkadot/polkavm_poc/clean/*.sol",
]


def corpus_files() -> list[Path]:
    files: set[Path] = set()
    for pattern in CORPUS_GLOBS:
        files.update(p for p in ROOT.glob(pattern) if p.is_file())
    return sorted(files)


def measure() -> dict:
    engine = SmartBugsDetectorEngine()
    rows = []
    for path in corpus_files():
        findings = engine.analyze_file(path)
        high = [f for f in findings if f.severity.value.lower() in HIGH_SEVERITIES]
        rows.append(
            {
                "file": path.relative_to(ROOT).as_posix(),
                "total_findings": len(findings),
                "high_findings": len(high),
                "high_categories": sorted({f.category for f in high}),
            }
        )
    n = len(rows)
    with_high = sum(1 for r in rows if r["high_findings"])
    total_high = sum(r["high_findings"] for r in rows)
    return {
        "contracts": n,
        "contracts_with_high": with_high,
        "total_high_findings": total_high,
        "fp_rate": round(with_high / n, 4) if n else 0.0,
        "precision_on_clean": round(1 - with_high / n, 4) if n else 1.0,
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--check", action="store_true", help="fail if FP rate exceeds baseline")
    ap.add_argument("--json", action="store_true", help="print JSON")
    args = ap.parse_args()

    result = measure()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Clean contracts: {result['contracts']}")
        print(
            f"With HIGH/CRITICAL finding: {result['contracts_with_high']} "
            f"({result['fp_rate']:.1%} FP rate; {result['total_high_findings']} findings)"
        )
        for r in result["rows"]:
            if r["high_findings"]:
                print(f"  FP {r['file']}: {r['high_findings']} {r['high_categories']}")

    if args.write_baseline:
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(f"Baseline written: {BASELINE}")
        return 0

    if args.check:
        base = json.loads(BASELINE.read_text())
        if result["fp_rate"] > base["fp_rate"] or (
            result["total_high_findings"] > base["total_high_findings"]
        ):
            print(
                f"REGRESSION: fp_rate {result['fp_rate']} > {base['fp_rate']} or "
                f"high findings {result['total_high_findings']} > {base['total_high_findings']}"
            )
            return 1
        print("OK: no regression vs baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
