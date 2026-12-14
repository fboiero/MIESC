#!/usr/bin/env python3
"""Sui Move PoC corpus: detection counts for MIESC's Move analyzer (seed for SuiMoveBench).

Labels: benchmarks/ground_truth/sui_move_poc_labels.json (fixed before scanning).
Every entry is SMOKE tier (written by us to exhibit a class), so this script reports
counts only: detected / missed vulnerable entries and findings on clean entries. It never
prints a recall or precision rate for this tier.

Usage:
    python benchmarks/sui_move_poc_eval.py
    python benchmarks/sui_move_poc_eval.py --out benchmarks/results/sui-move-poc/$(date +%F).json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from miesc.adapters.move_adapter import MoveAnalyzer  # noqa: E402

LABELS = ROOT / "benchmarks" / "ground_truth" / "sui_move_poc_labels.json"
DATASET = ROOT / "benchmarks" / "datasets" / "sui-move-poc"


def _pattern(finding: dict) -> str:
    first = (finding.get("description") or "").split("\n", 1)[0]
    return first.removeprefix("Pattern: ").strip()


def evaluate() -> dict:
    labels = json.loads(LABELS.read_text())
    analyzer = MoveAnalyzer()
    cache: dict[str, list] = {}
    rows = []
    for e in labels["entries"]:
        path = DATASET / e["path"]
        if e["path"] not in cache:
            cache[e["path"]] = analyzer.detect_vulnerabilities(analyzer.parse(path))
        findings = cache[e["path"]]
        patterns = [_pattern(f) for f in findings]
        if e["label"] == "vulnerable":
            outcome = "detected" if e["expected_pattern"] in patterns else "missed"
        else:
            outcome = "clean" if not findings else "false_positive"
        rows.append(
            {
                "id": e["id"],
                "label": e["label"],
                "expected_pattern": e.get("expected_pattern"),
                "outcome": outcome,
                "patterns": patterns,
            }
        )

    all_files = sorted(p.relative_to(DATASET).as_posix() for p in DATASET.rglob("*.move"))
    labelled = {e["path"] for e in labels["entries"]}
    unlabelled_findings = {}
    for rel in all_files:
        if rel in labelled:
            continue
        fs = analyzer.detect_vulnerabilities(analyzer.parse(DATASET / rel))
        if fs:
            unlabelled_findings[rel] = [_pattern(f) for f in fs]

    count = lambda o: sum(r["outcome"] == o for r in rows)  # noqa: E731
    return {
        "tier": "smoke",
        "note": labels["tier_note"],
        "analyzer": f"{analyzer.name} {analyzer.version}",
        "vulnerable_entries": sum(r["label"] == "vulnerable" for r in rows),
        "detected": count("detected"),
        "missed": count("missed"),
        "clean_entries": sum(r["label"] == "clean" for r in rows),
        "clean_with_findings": count("false_positive"),
        "findings_in_unlabelled_files": unlabelled_findings,
        "entries": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, help="write the JSON report here")
    args = ap.parse_args()
    report = evaluate()
    for r in report["entries"]:
        print(f"{r['outcome']:15} {r['id']:28} {', '.join(r['patterns']) or '-'}")
    print(
        f"\nsmoke tier (counts only): {report['detected']}/{report['vulnerable_entries']} vulnerable "
        f"entries detected; {report['clean_with_findings']}/{report['clean_entries']} clean entries "
        f"with findings; {len(report['findings_in_unlabelled_files'])} unlabelled files with findings"
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["missed"] == 0 and report["clean_with_findings"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
