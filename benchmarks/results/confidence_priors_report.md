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
