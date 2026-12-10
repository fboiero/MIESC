# cairo-curated — labelled Cairo/Starknet vulnerability benchmark corpus

Grant Starknet Foundation **Milestone 1**: a reproducible, externally-labelled Cairo corpus
with honest per-class recall, comparable to the SmartBugs-curated suite for EVM. Prerequisite
for M2 (≥90% recall on this corpus).

- **Methodology & roadmap**: [`docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md`](../../../docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md)
- **Labels (ground truth)**: [`benchmarks/ground_truth/cairo_curated_labels.json`](../../ground_truth/cairo_curated_labels.json)
- **Scorer**: [`benchmarks/cairo_curated_eval.py`](../../cairo_curated_eval.py)
- **Results**: `benchmarks/results/cairo-curated/<date>_*.json`

## Status: v0.1 (harness + smoke tier + first ported tier — NO recall is claimed yet)

This corpus lands the **measurement harness**, a 2-contract **smoke test**, and the **first
ported tier** (2 Damn Vulnerable DeFi Cairo challenges) — not the full corpus and not a recall
rate. The smoke contracts were *written to exhibit* a known Cairo vulnerability class and then
scanned, so a "recall" on them would be circular; the ported contracts are logic/economic bugs
that static analysis is expected to miss. Both tiers therefore report detection **counts only**
and publish **no recall or confidence interval**.

The path to 30–50 externally-sourced contracts is the itemized porting roadmap in the plan
document. A recall figure appears only once the independent tiers (`native-2x` / `onchain`) are
populated **and** the negatives null control the plan requires has been run.

```
cairo-curated/
  README.md
  PROVENANCE.md                 # per-contract origin, license, compile status, authorship
  smoke/
    vulnerable/*.cairo          # constructed minimal examples of a class (harness smoke test)
  ported/
    LICENSE.dvd-cairo           # vendored upstream MIT license (Damn Vulnerable DeFi)
    vulnerable/*.cairo          # external contracts ported Cairo 2.0.1 -> 2.20 (counts only)
  native-2x/                    # (pending) external contracts already on 2.20, unmodified  [independent]
  onchain/                      # (pending) real exploited contracts (e.g. zkLend)          [independent]
```

## How to run

```bash
python benchmarks/cairo_curated_eval.py \
  --out benchmarks/results/cairo-curated/$(date +%Y-%m-%d)_run.json
```

Requires the pinned Caracal fork (adrienlacombe v0.3.0, bundled Cairo 2.20) on `PATH` or via
`--caracal` / `CARACAL_BIN`. See `docs/guides/CAIRO.md` and `scripts/bootstrap_researcher_tools.sh`.

## Honesty rules

1. **Labels are fixed before scanning** — never read from tool output.
2. **No circularity**: Caracal's own detector test fixtures (`examples/contracts/cairo/caracal_poc/`)
   are EXCLUDED. Recall on them would be true by construction (see `benchmarks/cairo_conformance.py`).
   The `smoke` tier here is likewise built-to-be-caught, so it publishes no recall.
3. **Compile failures** are reported as `no_compile` (decided by Caracal's exit code) and are
   excluded from the recall denominator — the same way `no_source` is — never silently dropped.
4. **Tiers are reported separately.** The headline *independent* recall is computed on
   `native-2x` + `onchain` only. `smoke` and `ported` never fold into that figure.
5. **The finding→class match is PROVISIONAL** until a null control exists: the match is
   class-level, so an incidental finding of the right class still credits a hit. A control run
   (contracts with no real vulnerability) is required before any recall is published.
6. **No curation toward detectable bugs.** Real exploits are often logic/economic/oracle bugs
   static analysis cannot catch; a MISS is a published result.
7. **No Cairo rate** goes into README/MULTICHAIN/grant/paper text until a dated independent result exists.

## v0 seed result (2026-12-10)

`smoke` tier: 2 contracts, both compile under the fork, both detected at the class level
(access_control, l1_l2_messaging). This validates the pipeline — compile → scan → class-map via
the live adapter taxonomy → tier-separated report. It establishes a working, reproducible harness,
**not** a recall rate. `independent_recall` is intentionally empty until the porting roadmap lands
`native-2x`/`onchain` contracts.

## v0.1 ported result (2026-12-10) — `2026-12-10_ported-dvd.json`

Porting roadmap step P1 (Damn Vulnerable DeFi Cairo, `credence0x` @ `0c807a2`, MIT). The repo has
exactly **2** challenge contracts at that SHA (not the ~15 of the Solidity original). Both port
to Cairo 2.20 (a syntax + storage-representation port, **not byte-for-byte** — some edits were our
choices; see `PROVENANCE.md`) and both are **MISSED** by Caracal at the class level — as expected,
because they are logic/economic bugs (flash-loan accounting, spot-oracle manipulation) that static
analysis does not model (honesty rule 6). The `ported` tier reports detection **counts only** and
never folds into the independent figure.

The run also executes a **wrong-label control** over the compiled contracts (a class-level matcher
check in the spirit of `evmbench_matcher_null_control`). It shows the matcher is not perfectly
specific — under a wrong label the ported contracts would be mis-credited — so the match stays
PROVISIONAL and **no recall is published**; read its `per_contract` list in the result JSON rather
than the aggregate at this size. This is **not** the negatives null control the plan requires
(contracts with no real vulnerability), which is still **outstanding**. Note also that a few of
the findings are **port-induced** (see `PROVENANCE.md`): for `ported` entries an edit of ours
could turn a MISS into a false HIT, so P2–P4 ports must be compiler-forced changes only. Reaching
a recall figure needs P2–P4 (class-diverse, independent contracts) plus the negatives null control
on an adequately sized set.
