#!/usr/bin/env python3
"""Fit per-tool / per-detector confidence priors from SmartBugs-curated outcomes.

Runs the SmartBugs detector adapter over the curated dataset, labels each finding
TP (finding category == the contract's ground-truth category directory) or FP,
and fits Beta-smoothed precision priors shrunk toward the hand-set prior.

Evaluation is K-fold cross-validated with contracts assigned to folds by a
stable hash, so held-out scores never see their own labels. Scores use the
production confidence annotator with the contract source and path. Outputs:

- ``miesc/data/confidence/priors.json``   (shipped in the wheel)
- ``benchmarks/results/confidence_priors_report.json`` + ``.md`` (ECE,
  reliability bins, precision at thresholds)

Only tools runnable in-process are fit (currently ``smartbugs_detector``).
Slither/Aderyn etc. keep their hand-set priors until outcomes are added.

Reproducible: no wall-clock input; the timestamp comes from SOURCE_DATE_EPOCH
(default 0) and is ignored by ``--check``.
Usage: ``python benchmarks/fit_confidence_priors.py [--check]``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path
from typing import Dict, List, Optional
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from miesc.core import confidence as conf  # noqa: E402
from miesc.core import confidence_priors  # noqa: E402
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


def collect_outcomes() -> List[Dict]:
    """Keep each adapter finding intact alongside its contract and label."""
    from miesc.adapters.smartbugs_detector_adapter import SmartBugsDetectorAdapter

    adapter = SmartBugsDetectorAdapter()
    rows: List[Dict] = []
    for path in sorted(DATASET.glob("*/*.sol")):
        rel = path.relative_to(DATASET).as_posix()
        truth = path.parent.name
        result = adapter.analyze(str(path))
        if not result["success"]:
            raise RuntimeError(f"SmartBugs analysis failed for {rel}: {result['error']}")
        for finding in result["findings"]:
            rows.append(
                {
                    "contract": rel,
                    "finding": finding,
                    "tp": int(finding["category"] == truth),
                }
            )
    return rows


def fold_of(contract: str, folds: int = FOLDS) -> int:
    return int(hashlib.sha1(contract.encode()).hexdigest(), 16) % folds


def fit(rows: List[Dict]) -> Dict:
    """Beta-smoothed precision, shrunk toward the hand-set prior."""
    by_tool: Dict[str, List[int]] = {}
    by_det: Dict[str, List[int]] = {}
    for r in rows:
        finding = r["finding"]
        tool = finding["tool"]
        check = conf.finding_detector(finding)
        by_tool.setdefault(normalize_tool(tool), []).append(r["tp"])
        if check:
            by_det.setdefault(detector_key(tool, check), []).append(r["tp"])
    tools = {}
    for t, v in by_tool.items():
        p0 = conf.hand_set_prior(t)
        tools[t] = round((sum(v) + SHRINK * p0) / (len(v) + SHRINK), 4)
    detectors = {}
    for k, v in by_det.items():
        if len(v) < MIN_DETECTOR_N:
            continue
        t = k.split("::", 1)[0]
        detectors[k] = round((sum(v) + SHRINK * tools[t]) / (len(v) + SHRINK), 4)
    return {"tools": dict(sorted(tools.items())), "detectors": dict(sorted(detectors.items()))}


def score(table: Optional[Dict], rows: List[Dict]) -> List[float]:
    """Score adapter findings with a fold's fitted table or the hand-set priors."""
    scores: List[float] = []
    with patch.object(confidence_priors, "load_fitted_priors", return_value=table or {}):
        for contract, group in groupby(rows, key=lambda row: row["contract"]):
            path = DATASET / contract
            findings = [row["finding"].copy() for row in group]
            conf.annotate_confidence(
                findings,
                contract_source=path.read_text(encoding="utf-8"),
                contract_path=path.relative_to(PROJECT_ROOT).as_posix(),
            )
            for finding in findings:
                if "confidence_level" not in finding:
                    raise RuntimeError(f"Confidence annotation failed for {contract}")
                scores.append(finding["confidence"])
    return scores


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
        fitted_s.extend(score(table, test))
        hand_s.extend(score(None, test))
        labels.extend(r["tp"] for r in test)
    return {
        "n_findings": len(labels),
        "positives": sum(labels),
        "per_detector_holdout": per_detector_holdout(rows),
        "hand_set": {
            "calibration": ece(hand_s, labels),
            "thresholds": [at_threshold(hand_s, labels, t) for t in THRESHOLDS],
        },
        "fitted": {
            "calibration": ece(fitted_s, labels),
            "thresholds": [at_threshold(fitted_s, labels, t) for t in THRESHOLDS],
        },
    }


def per_detector_holdout(rows: List[Dict]) -> Dict:
    """Held-out check per detector: prior fitted on train folds vs observed test precision."""
    pred: Dict[str, List[float]] = {}
    obs: Dict[str, List[int]] = {}
    for k in range(FOLDS):
        table = fit([r for r in rows if fold_of(r["contract"]) != k])
        for r in (r for r in rows if fold_of(r["contract"]) == k):
            f = r["finding"]
            check = conf.finding_detector(f)
            if not check:
                continue
            key = detector_key(f["tool"], check)
            p = table["detectors"].get(key, table["tools"].get(normalize_tool(f["tool"])))
            if p is None:
                continue
            pred.setdefault(key, []).append(p)
            obs.setdefault(key, []).append(r["tp"])
    out = {}
    for key in sorted(obs):
        n = len(obs[key])
        mean_p = sum(pred[key]) / n
        prec = sum(obs[key]) / n
        out[key] = {
            "n": n,
            "mean_prior": round(mean_p, 4),
            "precision": round(prec, 4),
            "abs_error": round(abs(mean_p - prec), 4),
        }
    return out


def timestamp() -> str:
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_md(report: Dict) -> str:
    lines = [
        "# Confidence prior fit — SmartBugs-curated",
        "",
        f"Findings: {report['n_findings']} ({report['positives']} TP), {FOLDS}-fold CV by contract hash.",
        "Labels are category-level (finding category == contract's directory).",
        "Scores come from the production confidence annotator on `smartbugs-detector` output.",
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
    for h, f in zip(report["hand_set"]["thresholds"], report["fitted"]["thresholds"], strict=True):
        lines.append(
            f"| {h['threshold']} | {h['precision']} | {h['recall']} | {f['precision']} | {f['recall']} |"
        )
    lines += [
        "",
        "## Per-detector held-out calibration",
        "",
        "| detector | n | mean prior | held-out precision | abs error |",
        "|---|---|---|---|---|",
    ]
    for key, d in report["per_detector_holdout"].items():
        lines.append(
            f"| {key} | {d['n']} | {d['mean_prior']} | {d['precision']} | {d['abs_error']} |"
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
        "source": "benchmarks/fit_confidence_priors.py on SmartBugs-curated",
        "shrinkage": SHRINK,
        "n_findings": len(rows),
        **table,
    }
    if args.check:
        try:
            shipped = json.loads(PRIORS_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            shipped = None
        if isinstance(shipped, dict):
            shipped.pop("generated_at", None)
        ok = shipped == doc
        print("priors.json up to date" if ok else "priors.json DIFFERS from a fresh fit")
        return 0 if ok else 1

    doc["generated_at"] = timestamp()
    report = cross_validate(rows)
    report["generated_at"] = doc["generated_at"]
    PRIORS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "confidence_priors_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n"
    )
    (REPORT_DIR / "confidence_priors_report.md").write_text(render_md(report))
    print(render_md(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
