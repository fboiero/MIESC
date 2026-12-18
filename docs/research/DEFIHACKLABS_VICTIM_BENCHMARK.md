# Victim-contract DeFiHackLabs benchmark

## Motivation

The earlier arena (`benchmarks/results/v6.0.0_arena_defihacklabs_20260811.md`) scored attack PoCs against regex labels. The repaired arena scored victim source, but with keyword-inferred classes. This benchmark uses hand-assigned root-cause classes on the victim contracts themselves.

## Pinned corpus

- Repository: https://github.com/SunWeb3Sec/DeFiHackLabs, commit `2c99b565ae24ea2006adf181da20c4419b3edc30`.
- 225 PoCs expose both a parseable `Vulnerable Contract` address and a `createSelectFork` block. They are listed in `benchmarks/ground_truth/defihacklabs_victim_candidates.json` (poc, chain, chain id, block, victim address, reported loss).
- Build: `python benchmarks/build_datasets.py --defihacklabs-victims`. This fetches exactly the pinned commit and writes the manifest. With `ETHERSCAN_API_KEY` (or `--api-key`) it also downloads verified source through Etherscan V2 into `benchmarks/datasets/defihacklabs_victims/<id>/`, following proxies to their implementation.

## Labels

58 labels in `benchmarks/ground_truth/defihacklabs_victim_labels.json`, six root-cause classes:

| Class | Labels |
|---|---|
| access_control | 8 |
| reentrancy | 10 |
| price_oracle_manipulation | 10 |
| input_validation | 12 |
| arithmetic_rounding | 6 |
| business_logic | 12 |

Confidence: `high` means the PoC source itself states the root cause; `medium` means the class was recalled from public post-mortems and is consistent with the PoC mechanics, but was not re-derived from the victim source.

DHL-052 to DHL-058 (2025-04 to 2025-07 incidents) were added from PoCs whose header states the root cause, so all seven are `high` confidence. The matrix was not regenerated: it still needs `ETHERSCAN_API_KEY` for victim source.

## Scoring

`benchmarks/defihacklabs_victim_eval.py` scans each victim directory with MIESC and maps findings with `evaluate_exploits.classify_finding`. A hit is a finding category in `CLASS_MATCH` for the label class. `business_logic` has an empty match set, so its recall is 0 by construction and it is reported as out of static scope. Recall is hits / evaluable victims with a Wilson 95% CI (`evaluate_exploits.wilson_ci`). Victims without downloaded source are `no_source` and excluded from the denominator.

## Results

Not yet run. Source download requires an Etherscan API key that was not available when this benchmark was built, so no victim source was scanned and no recall figure exists. Run `python benchmarks/build_datasets.py --defihacklabs-victims`, then `python benchmarks/defihacklabs_victim_eval.py --out benchmarks/results/defihacklabs_victims.json`, and paste the per-class table here.

| Class | Labeled | Evaluable | Hits | Recall | Wilson 95% CI |
|---|---|---|---|---|---|

## Limits

- Labels were assigned by a single annotator, so there is no inter-rater agreement.
- Most labels are medium confidence and were not re-derived from victim source.
- The sample is a convenience sample of the 225 PoCs that expose a victim address, not a random draw.
- Roughly half of attacked addresses are unverified or EOAs (see the repaired arena), so evaluable n will be below 58.
- Proxies are resolved to the implementation at download time, which may differ from the code live at the fork block.
- `CLASS_MATCH` rests on a coarse keyword classifier and can inflate or deflate recall.
- Per-class n is 6 to 10, so Wilson intervals are wide.
- Business-logic and many oracle incidents are protocol-specific and outside what a static scan can flag.
- A hit means a finding of the right category exists somewhere in the contract, not that it points at the exploited line.
