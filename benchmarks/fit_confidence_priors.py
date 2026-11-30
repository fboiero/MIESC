#!/usr/bin/env python3
"""Fit per-tool / per-detector confidence priors from SmartBugs-curated outcomes.

Runs the in-process SmartBugs detector engine (the same detectors used by
``smartbugs_evaluation.py``) over the curated dataset, labels each finding
TP (finding category == the contract's ground-truth category directory) or FP,
and fits Beta-smoothed precision priors shrunk toward the hand-set prior.

Evaluation is K-fold cross-validated with contracts assigned to folds by a
stable hash, so held-out scores never see their own labels. Outputs:

- ``miesc/data/confidence/priors.json``   (shipped in the wheel)
- ``benchmarks/results/confidence_priors_report.json`` + ``.md`` (ECE,
  reliability bins, precision at thresholds)

Only tools runnable in-process are fit (currently ``smartbugs_detector``).
Slither/Aderyn etc. keep their hand-set priors until outcomes are added.

Reproducible: no wall-clock input; the timestamp comes from SOURCE_DATE_EPOCH
(default 0). Usage: ``python benchmarks/fit_confidence_priors.py [--check]``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from miesc.core import confidence as conf  # noqa: E402
from miesc.core.confidence_priors import detector_key, normalize_tool  # noqa: E402

DATASET = PROJECT_ROOT / "benchmarks" / "datasets" / "smartbugs-curated" / "dataset"
PRIORS_PATH = PROJECT_ROOT / "miesc" / "data" / "confidence" / "priors.json"
REPORT_DIR = PROJECT_ROOT / "benchmarks" / "results"
SCHEMA_VERSION = 1
FOLDS = 5
SHRINK = 10.0  # pseudo-observations pulling toward the hand-set prior
MIN_DETECTOR_N = 5  # min findings for a per-detector prior
BINS = 10
THRESHOLDS = (0.0, 0.5, 0.7)
TOOL = "smartbugs_detector"


def collect_outcomes() -> List[Dict]:
    """One record per finding: contract, tool, check, tp (0/1)."""
    from miesc.detectors.smartbugs_detectors import SmartBugsDetectorEngine

    engine = SmartBugsDetectorEngine()
    rows: List[Dict] = []
    for path in sorted(DATASET.glob("*/*.sol")):
        rel = path.relative_to(DATASET).as_posix()
        truth = path.parent.name
        try:
            findings = engine.analyze_file(path)
        except Exception:
            continue
        for f in findings:
            rows.append(
                {
                    "contract": rel,
                    "tool": TOOL,
                    "check": f.title,
                    "tp": int(f.category == truth),
                }
            )
    return rows


def fold_of(contract: str, folds: int = FOLDS) -> int:
    return int(hashlib.sha1(contract.encode()).hexdigest(), 16) % folds


def hand_prior(tool: str) -> float:
    return conf._TOOL_WEIGHTS.get(tool, conf._DEFAULT_TOOL_WEIGHT)


def fit(rows: List[Dict]) -> Dict:
    """Beta-smoothed precision, shrunk toward the hand-set prior."""
    by_tool: Dict[str, List[int]] = {}
    by_det: Dict[str, List[int]] = {}
    for r in rows:
        by_tool.setdefault(normalize_tool(r["tool"]), []).append(r["tp"])
        by_det.setdefault(detector_key(r["tool"], r["check"]), []).append(r["tp"])
    tools = {}
    for t, v in by_tool.items():
        p0 = hand_prior(t)
        tools[t] = round((sum(v) + SHRINK * p0) / (len(v) + SHRINK), 4)
    detectors = {}
    for k, v in by_det.items():
        if len(v) < MIN_DETECTOR_N:
            continue
        t = k.split("::", 1)[0]
        detectors[k] = round((sum(v) + SHRINK * tools[t]) / (len(v) + SHRINK), 4)
    return {"tools": dict(sorted(tools.items())), "detectors": dict(sorted(detectors.items()))}


def score(table: Optional[Dict], row: Dict) -> float:
    """Score a finding with the real calibrator, using ``table`` (None = hand-set)."""
    original = conf.fitted_prior

    def lookup(tool: str, check: str = ""):
        if table is None:
            return None
        v = table["detectors"].get(detector_key(tool, check)) if check else None
        return v if v is not None else table["tools"].get(normalize_tool(tool))

    conf.fitted_prior = lookup
    try:
        return conf.ConfidenceCalibrator().calibrate([row["tool"]], row["check"]).score
    finally:
        conf.fitted_prior = original


def ece(scores: List[float], labels: List[int], bins: int = BINS) -> Dict:
    n = len(scores)
    out_bins = []
    total = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, s in enumerate(scores) if lo <= s < hi or (b == bins - 1 and s == 1.0)]
        if not idx:
            continue
        conf_b = sum(scores[i] for i in idx) / len(idx)
        acc_b = sum(labels[i] for i in idx) / len(idx)
        total += len(idx) / n * abs(conf_b - acc_b)
        out_bins.append(
            {
                "range": [round(lo, 2), round(hi, 2)],
                "n": len(idx),
                "mean_confidence": round(conf_b, 4),
                "precision": round(acc_b, 4),
            }
        )
    return {"ece": round(total, 4) if n else None, "bins": out_bins}


def at_threshold(scores: List[float], labels: List[int], t: float) -> Dict:
    kept = [i for i, s in enumerate(scores) if s >= t]
    tp = sum(labels[i] for i in kept)
    total_pos = sum(labels)
    return {
        "threshold": t,
        "kept": len(kept),
        "precision": round(tp / len(kept), 4) if kept else None,
        "recall": round(tp / total_pos, 4) if total_pos else None,
    }


def cross_validate(rows: List[Dict]) -> Dict:
    """Out-of-fold scores for fitted vs hand-set priors."""
    fitted_s: List[float] = []
    hand_s: List[float] = []
    labels: List[int] = []
    for k in range(FOLDS):
        train = [r for r in rows if fold_of(r["contract"]) != k]
        test = [r for r in rows if fold_of(r["contract"]) == k]
        table = fit(train)
        for r in test:
            fitted_s.append(score(table, r))
            hand_s.append(score(None, r))
            labels.append(r["tp"])
    return {
        "n_findings": len(labels),
        "positives": sum(labels),
        "hand_set": {
            "calibration": ece(hand_s, labels),
            "thresholds": [at_threshold(hand_s, labels, t) for t in THRESHOLDS],
        },
        "fitted": {
            "calibration": ece(fitted_s, labels),
            "thresholds": [at_threshold(fitted_s, labels, t) for t in THRESHOLDS],
        },
    }


def timestamp() -> str:
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_md(report: Dict) -> str:
    lines = [
        "# Confidence prior fit — SmartBugs-curated",
        "",
        f"Findings: {report['n_findings']} ({report['positives']} TP), {FOLDS}-fold CV by contract hash.",
        "Labels are category-level (finding category == contract's directory). Only `smartbugs_detector` is fit.",
        "",
        "| priors | held-out ECE |",
        "|---|---|",
        f"| hand-set | {report['hand_set']['calibration']['ece']} |",
        f"| fitted | {report['fitted']['calibration']['ece']} |",
        "",
        "## Precision / recall at min-confidence (held-out)",
        "",
        "| min-confidence | hand-set P | hand-set R | fitted P | fitted R |",
        "|---|---|---|---|---|",
    ]
    for h, f in zip(report["hand_set"]["thresholds"], report["fitted"]["thresholds"]):
        lines.append(
            f"| {h['threshold']} | {h['precision']} | {h['recall']} | {f['precision']} | {f['recall']} |"
        )
    for name in ("hand_set", "fitted"):
        lines += [
            "",
            f"## Reliability bins — {name}",
            "",
            "| bin | n | mean confidence | precision |",
            "|---|---|---|---|",
        ]
        for b in report[name]["calibration"]["bins"]:
            lines.append(
                f"| {b['range'][0]:.1f}-{b['range'][1]:.1f} | {b['n']} | {b['mean_confidence']} | {b['precision']} |"
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--check", action="store_true", help="fail if shipped priors.json differs from a fresh fit"
    )
    args = ap.parse_args()

    rows = collect_outcomes()
    table = fit(rows)
    doc = {
        "schema_version": SCHEMA_VERSION,
        "version": f"smartbugs-curated-{len(rows)}f-k{FOLDS}",
        "generated_at": timestamp(),
        "source": "benchmarks/fit_confidence_priors.py on SmartBugs-curated",
        "shrinkage": SHRINK,
        "n_findings": len(rows),
        **table,
    }
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if args.check:
        ok = PRIORS_PATH.exists() and PRIORS_PATH.read_text() == text
        print("priors.json up to date" if ok else "priors.json DIFFERS from a fresh fit")
        return 0 if ok else 1

    PRIORS_PATH.write_text(text)
    report = cross_validate(rows)
    report["generated_at"] = doc["generated_at"]
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "confidence_priors_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n"
    )
    (REPORT_DIR / "confidence_priors_report.md").write_text(render_md(report))
    print(render_md(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
