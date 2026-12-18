# OZ-overlay detector-liveness (clause 3 of the selection rule)

The independent clean negatives `NEG-016`..`NEG-020` assert that a mapped caracal detector is
SILENT on an unmodified OpenZeppelin v0.20.0 file. Silence only means *clean* if the detector would
otherwise FIRE on that exact function — otherwise silence could just mean the code was never
analysed. `inject_and_scan.py` proves the detector is live: on a throwaway copy of a fetched OZ
checkout it inserts the vulnerable form into each claimed function and checks the mapped slug fires.

## Run

```bash
python inject_and_scan.py /path/to/a/fetched/oz-v0.20.0/checkout
```

(the pinned caracal 0.3.0 fork on `PATH` or `$CARACAL_BIN`). It mutates a copy only.

## Injection → expected fire

| claimed file | injected vulnerable form | detector that must fire |
|--------------|--------------------------|-------------------------|
| votes.cairo (NEG-016) | `pedersen(block_timestamp)` in `transfer_voting_units` | `block-values-for-randomness` @ :316 |
| timelock_controller.cairo (NEG-017) | `pedersen(get_block_timestamp())` in `schedule` | `block-values-for-randomness` @ :653 |
| multisig.cairo (NEG-018) | `pedersen(get_block_number())` in `submit` | `block-values-for-randomness` @ :335 |
| governor_votes.cairo (NEG-019) | statement-position duplicate `get_past_votes(...)` in `get_votes` | `unused-return` @ :65 |
| security.cairo ReentrancyMock (NEG-020) | move the `counter` write AFTER the external call in `count_and_call` | `reentrancy-benign` @ :139-140 |

All five fire (verified 2026-12-12). The unmodified files are silent for those slugs in the scoring
scan (`results/cairo-curated/2026-12-12_negatives-null-control-v5.json`), so the silence is genuine.

Note: the NEG-019 injection is a dropped **dispatcher** return, and that is what it proves live — it
is not a general "all discarded returns fire" claim. The scan's discarded-return behaviour is mixed
(observations, not a rule): `unused-return` FIRES on the discarded `TraceImpl::push` at
`votes.cairo:318/:322`, but is SILENT on the discarded calls at `timelock_controller.cairo:659`,
`multisig.cairo:427` (which instead fire `reentrancy-events`) and `governor_votes_quorum_fraction.cairo:208`.
The NEG-019 liveness therefore covers the `get_votes` dispatcher call specifically.
