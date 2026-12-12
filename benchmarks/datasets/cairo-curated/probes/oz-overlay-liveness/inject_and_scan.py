#!/usr/bin/env python3
"""Clause-3 detector-liveness artifact for the OZ-overlay clean negatives (NEG-016..NEG-020).

For each clean control, silence only means "clean" if the detector would otherwise FIRE on that
exact function. This script proves that: it builds the OZ overlay on a THROWAWAY copy of a fetched
OpenZeppelin v0.20.0 checkout, applies one controlled injection per claimed file (inserting the
vulnerable form), scans with caracal, and asserts the mapped slug fires at the expected line. The
real (unmodified) files are silent for those slugs (see the scoring scan,
results/cairo-curated/2026-12-12_negatives-null-control-v5.json), so the silence is genuine.

This mutates a copy only; it never writes into the real fetch cache. Usage:

    python inject_and_scan.py /path/to/a/fetched/oz-v0.20.0/checkout

Requires the pinned caracal 0.3.0 fork on PATH (or $CARACAL_BIN). Exits non-zero if any expected
fire is missing.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(ROOT / "benchmarks"))
import cairo_curated_eval as ev  # noqa: E402

CARACAL = os.environ.get("CARACAL_BIN") or shutil.which("caracal")

# (relative file, (old, new) edit, detector expected to fire, file substring, expected line)
INJECTIONS = [
    (
        "packages/governance/src/votes/votes.cairo",
        (
            "            let block_timestamp = starknet::get_block_timestamp();\n            if from.is_zero() {",
            "            let block_timestamp = starknet::get_block_timestamp();\n            let _bad = core::pedersen::pedersen(block_timestamp.into(), 0);\n            if from.is_zero() {",
        ),
        "block-values-for-randomness",
        "votes/votes.cairo",
        316,
    ),
    (
        "packages/governance/src/timelock/timelock_controller.cairo",
        (
            "            self.TimelockController_timestamps.write(id, starknet::get_block_timestamp() + delay);",
            "            let _bad = core::pedersen::pedersen(starknet::get_block_timestamp().into(), 0);\n            self.TimelockController_timestamps.write(id, starknet::get_block_timestamp() + delay);",
        ),
        "block-values-for-randomness",
        "timelock/timelock_controller.cairo",
        653,
    ),
    (
        "packages/governance/src/multisig/multisig.cairo",
        (
            "                is_executed: false, submitted_block: starknet::get_block_number(),",
            "                is_executed: false, submitted_block: { let _b = core::pedersen::pedersen(starknet::get_block_number().into(), 0); starknet::get_block_number() },",
        ),
        "block-values-for-randomness",
        "multisig/multisig.cairo",
        335,
    ),
    (
        "packages/governance/src/governor/extensions/governor_votes.cairo",
        (
            "            votes_dispatcher.get_past_votes(account, timepoint)\n        }\n    }\n\n    //\n    // External",
            "            votes_dispatcher.get_past_votes(account, timepoint);\n            votes_dispatcher.get_past_votes(account, timepoint)\n        }\n    }\n\n    //\n    // External",
        ),
        "unused-return",
        "governor_votes.cairo",
        65,
    ),
    (
        "_oz_host/src/security.cairo",
        (
            "            self.reentrancy_guard.start();\n\n            self.count();\n            IAttackerDispatcher { contract_address: attacker }.call_sender();\n\n            self.reentrancy_guard.end();",
            "            self.reentrancy_guard.start();\n\n            IAttackerDispatcher { contract_address: attacker }.call_sender();\n            self.counter.write(self.counter.read() + 1);\n\n            self.reentrancy_guard.end();",
        ),
        "reentrancy-benign",
        "security.cairo",
        139,
    ),
]


def main() -> int:
    if CARACAL is None:
        print("SKIP: caracal not on PATH / CARACAL_BIN")
        return 0
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    src = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "oz"
        shutil.copytree(src, dest)
        _, err = ev._build_oz_overlay(dest)
        if err:
            print("overlay build failed:", err)
            return 1
        ok = True
        for rel, (old, new), _detector, _filesub, _line in INJECTIONS:
            f = dest / rel
            text = f.read_text()
            if old not in text:
                print(f"FAIL {rel}: injection anchor not found")
                ok = False
                continue
            f.write_text(text.replace(old, new, 1))
        proc = subprocess.run(
            [CARACAL, "detect", "--format", "json", "."],
            cwd=dest,
            capture_output=True,
            text=True,
            timeout=600,
        )
        out = proc.stdout[proc.stdout.find("[") :]
        findings = json.loads(out)
        sites = {
            (fd.get("detector"), loc.get("file"), loc.get("line_start") or loc.get("line"))
            for fd in findings
            for loc in (fd.get("locations") or [])
            if loc.get("file")
        }
        for _rel, _edit, detector, filesub, line in INJECTIONS:
            at = sorted(ln for d, fl, ln in sites if d == detector and filesub in fl)
            hit = line in at
            print(("OK  " if hit else "FAIL") + f" {detector} fires in {filesub} at line {line}: {hit} (fired at {at})")
            ok = ok and hit
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
