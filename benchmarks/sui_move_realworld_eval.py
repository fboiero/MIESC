#!/usr/bin/env python3
"""Real-world Sui Move evaluation of MIESC's Move detectors.

Two questions, answered separately:
  1. Positives: does each detector fire on the real vulnerable code (integer-mate commits
     around the Cetus exploit) and stay silent on the patched commits?
  2. Noise: how many findings do the detectors raise on audited production repositories?
     Every finding there is listed with file:line so it can be reviewed by hand; this script
     does not decide whether a finding is a true or false positive.

Corpora marked ``dev`` were inspected while tuning the detectors; ``heldout`` corpora were
scanned once after tuning. Report the two splits separately and never pool them.

Sources are fetched at the pinned commit into a gitignored cache (blobless, sparse where a
path is given). Test modules and ``#[test_only]`` items are excluded, as they are not deployed.

Usage:
    python benchmarks/sui_move_realworld_eval.py
    python benchmarks/sui_move_realworld_eval.py --out benchmarks/results/sui-move-realworld/$(date +%F).json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from miesc.adapters.move_adapter import MoveAnalyzer  # noqa: E402

CONFIG = ROOT / "benchmarks" / "ground_truth" / "sui_move_realworld.json"
CACHE = ROOT / "benchmarks" / "datasets" / "sui-move-realworld" / ".fetch-cache"


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def fetch(repo: str, commit: str, paths: list[str] | None = None) -> Path:
    name = repo.rstrip("/").split("/")[-2] + "_" + repo.rstrip("/").split("/")[-1]
    dest = CACHE / f"{name}@{commit[:12]}"
    if (dest / ".fetched").exists():
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    _git("init", "-q", cwd=dest)
    _git("remote", "add", "origin", repo, cwd=dest)
    sparse = paths and paths != ["."]
    if sparse:
        _git("sparse-checkout", "set", *paths, cwd=dest)
    try:
        _git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit, cwd=dest)
    except subprocess.CalledProcessError:
        # Short SHAs cannot be fetched directly; fall back to a full blobless fetch.
        _git("fetch", "-q", "--filter=blob:none", "origin", cwd=dest)
    _git("checkout", "-q", commit, cwd=dest)
    (dest / ".fetched").write_text(commit + "\n")
    return dest


def _pattern(finding: dict) -> str:
    desc = finding.get("description") or ""
    first = desc.split("\n", 1)[0]
    return first.removeprefix("Pattern: ") if first.startswith("Pattern:") else finding["type"]


def _is_test_file(rel: Path) -> bool:
    return (
        "tests" in rel.parts or rel.name.endswith("_tests.move") or rel.name.endswith("_test.move")
    )


def scan_tree(analyzer: MoveAnalyzer, base: Path, paths: list[str]) -> dict:
    files, findings = 0, []
    for sub in paths:
        for f in sorted((base / sub).rglob("*.move")):
            rel = f.relative_to(base)
            if _is_test_file(rel) or "build" in rel.parts:
                continue
            files += 1
            for fd in analyzer.detect_vulnerabilities(analyzer.parse(f)):
                findings.append(
                    {
                        "pattern": _pattern(fd),
                        "severity": fd["severity"],
                        "location": f"{rel.as_posix()}:{fd['location']['line']}",
                        "message": fd["message"],
                    }
                )
    return {
        "files": files,
        "findings": len(findings),
        "by_pattern": dict(Counter(f["pattern"] for f in findings)),
        "list": findings,
    }


def evaluate() -> dict:
    cfg = json.loads(CONFIG.read_text())
    analyzer = MoveAnalyzer()
    positives = []
    for p in cfg["positives"]:
        base = fetch(p["repo"], p["commit"])
        fs = analyzer.detect_vulnerabilities(analyzer.parse(base / p["file"]))
        patterns = [_pattern(f) for f in fs]
        if p["label"] == "vulnerable":
            outcome = "detected" if p["expected_pattern"] in patterns else "missed"
        else:
            outcome = "clean" if not fs else "false_positive"
        positives.append(
            {"id": p["id"], "label": p["label"], "outcome": outcome, "patterns": patterns}
        )

    corpora = []
    for c in cfg["corpora"]:
        base = fetch(c["repo"], c["commit"], c["paths"])
        corpora.append(
            {
                "id": c["id"],
                "split": c["split"],
                "commit": c["commit"],
                **scan_tree(analyzer, base, c["paths"]),
            }
        )

    def split_total(split: str) -> dict:
        rows = [c for c in corpora if c["split"] == split]
        return {
            "repos": len(rows),
            "files": sum(r["files"] for r in rows),
            "findings": sum(r["findings"] for r in rows),
        }

    return {
        "analyzer": f"{analyzer.name} {analyzer.version}",
        "positives": positives,
        "dev": split_total("dev"),
        "heldout": split_total("heldout"),
        "corpora": corpora,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    r = evaluate()
    for p in r["positives"]:
        print(f"{p['outcome']:15} {p['id']:45} {', '.join(p['patterns']) or '-'}")
    for c in r["corpora"]:
        print(
            f"{c['split']:8} {c['id']:26} {c['files']:4} files  {c['findings']:3} findings  {c['by_pattern'] or ''}"
        )
        for f in c["list"]:
            print(f"           {f['severity']:6} {f['pattern']:34} {f['location']}")
    for s in ("dev", "heldout"):
        t = r[s]
        print(
            f"{s}: {t['findings']} findings in {t['files']} files across {t['repos']} audited repos"
        )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(r, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
