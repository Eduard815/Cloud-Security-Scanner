# Evaluation eval-set-k8s-v3

Set sha256 `c361011446622d51da9977eb36af5c50a86e00b4d73a087ca1bfb36023bcd5cf`, policy bundle `bundle-e0dd0f2ade8b`.

Overall (coverage rules excluded): cases 84, TP 40, FP 0, FN 0, precision 1.000, recall 1.000, F1 1.000, status agreement 84/84.

## Confusion matrix (rows: expected, columns: detected)

| expected \ detected | PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR |
|---|---|---|---|---|---|
| PASS | 22 | 0 | 0 | 0 | 0 |
| FAIL | 0 | 40 | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 9 | 0 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 13 | 0 |
| ERROR | 0 | 0 | 0 | 0 | 0 |

## Per rule

| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |
|---|---|---|---|---|---|---|---|---|
| K8S-01 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-02 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-03 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-04 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-05 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| K8S-06 | 6 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-07 | 7 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 | 7/7 |
| K8S-08 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-09 | 5 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-10 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-11 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-12 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| K8S-13 | 6 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-14 | 4 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| K8S-15 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-16 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |

Coverage evaluations (excluded from precision/recall): 

## Mismatches

None.
