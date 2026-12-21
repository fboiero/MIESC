# Confidence prior fit — SmartBugs-curated

Findings: 564 (214 TP), 5-fold CV by contract hash.
Labels are category-level (finding category == contract's directory).
Scores come from the production confidence annotator on `smartbugs-detector` output.

| priors | held-out ECE |
|---|---|
| hand-set | 0.1591 |
| fitted | 0.1152 |

## Precision / recall at min-confidence (held-out)

| min-confidence | hand-set P | hand-set R | fitted P | fitted R |
|---|---|---|---|---|
| 0.0 | 0.3794 | 1.0 | 0.3794 | 1.0 |
| 0.5 | 0.4089 | 0.7757 | 0.6593 | 0.4159 |
| 0.7 | None | 0.0 | None | 0.0 |

## Per-detector held-out calibration

| detector | n | mean prior | held-out precision | abs error |
|---|---|---|---|---|
| smartbugs_detector::denial of service - array length modification in loop | 2 | 0.376 | 0.5 | 0.124 |
| smartbugs_detector::denial of service - array push in loop | 4 | 0.3835 | 0.5 | 0.1165 |
| smartbugs_detector::denial of service - transfer in loop | 16 | 0.2898 | 0.0625 | 0.2273 |
| smartbugs_detector::denial of service vulnerability | 5 | 0.3916 | 0.4 | 0.0084 |
| smartbugs_detector::front-running - erc20 approve | 4 | 0.3891 | 0.25 | 0.1391 |
| smartbugs_detector::front-running - hash puzzle | 1 | 0.3767 | 1.0 | 0.6233 |
| smartbugs_detector::front-running - transaction order dependence | 1 | 0.3996 | 1.0 | 0.6004 |
| smartbugs_detector::front-running vulnerability | 3 | 0.3834 | 1.0 | 0.6166 |
| smartbugs_detector::integer overflow/underflow | 232 | 0.1113 | 0.0905 | 0.0208 |
| smartbugs_detector::missing access control | 29 | 0.5028 | 0.5517 | 0.0489 |
| smartbugs_detector::reentrancy vulnerability | 54 | 0.5573 | 0.5926 | 0.0352 |
| smartbugs_detector::reentrancy vulnerability - modifier external call | 1 | 0.3753 | 1.0 | 0.6247 |
| smartbugs_detector::short address attack vulnerability | 16 | 0.2147 | 0.0625 | 0.1522 |
| smartbugs_detector::timestamp dependency | 13 | 0.4627 | 0.5385 | 0.0758 |
| smartbugs_detector::tx.origin authentication | 3 | 0.3863 | 0.6667 | 0.2804 |
| smartbugs_detector::unbounded array growth dos | 5 | 0.3874 | 0.4 | 0.0126 |
| smartbugs_detector::unchecked low-level call | 103 | 0.6883 | 0.7282 | 0.0398 |
| smartbugs_detector::weak randomness source | 72 | 0.538 | 0.625 | 0.087 |

## Reliability bins — hand_set

| bin | n | mean confidence | precision |
|---|---|---|---|
| 0.4-0.5 | 158 | 0.4662 | 0.3038 |
| 0.5-0.6 | 225 | 0.54 | 0.3333 |
| 0.6-0.7 | 181 | 0.6 | 0.5028 |

## Reliability bins — fitted

| bin | n | mean confidence | precision |
|---|---|---|---|
| 0.0-0.1 | 200 | 0.082 | 0.09 |
| 0.1-0.2 | 53 | 0.1287 | 0.0943 |
| 0.2-0.3 | 44 | 0.2684 | 0.6591 |
| 0.3-0.4 | 51 | 0.3492 | 0.6471 |
| 0.4-0.5 | 81 | 0.4422 | 0.4938 |
| 0.5-0.6 | 93 | 0.5371 | 0.7419 |
| 0.6-0.7 | 42 | 0.6176 | 0.4762 |
