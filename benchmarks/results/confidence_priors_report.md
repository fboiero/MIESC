# Confidence prior fit — SmartBugs-curated

Findings: 564 (214 TP), 5-fold CV by contract hash.
Labels are category-level (finding category == contract's directory). Only `smartbugs_detector` is fit.

| priors | held-out ECE |
|---|---|
| hand-set | 0.2928 |
| fitted | 0.077 |

## Precision / recall at min-confidence (held-out)

| min-confidence | hand-set P | hand-set R | fitted P | fitted R |
|---|---|---|---|---|
| 0.0 | 0.3794 | 1.0 | 0.3794 | 1.0 |
| 0.5 | 0.3794 | 1.0 | 0.6009 | 0.5981 |
| 0.7 | None | 0.0 | 0.65 | 0.243 |

## Reliability bins — hand_set

| bin | n | mean confidence | precision |
|---|---|---|---|
| 0.6-0.7 | 564 | 0.6722 | 0.3794 |

## Reliability bins — fitted

| bin | n | mean confidence | precision |
|---|---|---|---|
| 0.0-0.1 | 43 | 0.09 | 0.1628 |
| 0.1-0.2 | 190 | 0.1144 | 0.0789 |
| 0.2-0.3 | 20 | 0.2135 | 0.05 |
| 0.3-0.4 | 29 | 0.361 | 0.4138 |
| 0.4-0.5 | 69 | 0.4284 | 0.7391 |
| 0.5-0.6 | 74 | 0.5549 | 0.5541 |
| 0.6-0.7 | 59 | 0.6364 | 0.5932 |
| 0.7-0.8 | 80 | 0.7092 | 0.65 |
